package ana

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
)

const maxBatchItems = 65536

const (
	synFlood            = "syn_flood"
	udpFlood            = "udp_flood"
	icmpFlood           = "icmp_flood"
	dnsReflection       = "dns_reflection"
	ntpReflection       = "ntp_reflection"
	memcachedReflection = "memcached_reflection"
)

type Config struct {
	BehaviorConfig
	HostScan                 uint64  `json:"host_scan"`
	PortScan                 uint64  `json:"port_scan"`
	ScanMinFailures          uint64  `json:"scan_min_failures"`
	SYNPacketsPerSecond      float64 `json:"syn_pps"`
	UDPPacketsPerSecond      float64 `json:"udp_pps"`
	ICMPPacketsPerSecond     float64 `json:"icmp_pps"`
	ReflectionBytesPerSecond float64 `json:"reflection_bytes_per_second"`
	ReflectionRatio          float64 `json:"reflection_ratio"`
	BaselineWarmup           int     `json:"baseline_warmup_windows"`
	BaselineAlpha            float64 `json:"baseline_alpha"`
	BaselineMultiplier       float64 `json:"baseline_multiplier"`
	BaselineRetention        int64   `json:"baseline_retention_s"`
	MaxBaselineKeys          int     `json:"max_baseline_keys"`
	AuthFailures             int     `json:"auth_failures"`
	AuthWindow               int64   `json:"auth_window_s"`
	MaxAuthKeys              int     `json:"max_auth_keys"`
}

func DefaultConfig() Config {
	return Config{
		BehaviorConfig: defaultBehavior(),
		HostScan:       64, PortScan: 32,
		SYNPacketsPerSecond: 10000, UDPPacketsPerSecond: 50000, ICMPPacketsPerSecond: 10000,
		ReflectionBytesPerSecond: 1000000, ReflectionRatio: 5,
		BaselineWarmup: 3, BaselineAlpha: 0.2, BaselineMultiplier: 3, BaselineRetention: 600,
		MaxBaselineKeys: 8192, AuthFailures: 8, AuthWindow: 60, MaxAuthKeys: 8192,
	}
}

// Batch 是本模块的封口窗口输入，不是数据面的传输协议。
type Batch struct {
	Start        int64             `json:"start_unix_s"`
	Duration     int64             `json:"duration_s"`
	Sketches     []json.RawMessage `json:"sketches"`
	SYNTargets   []netip.Addr      `json:"syn_targets"`
	Traffic      []Traffic         `json:"traffic"`
	AuthFailures []AuthFailure     `json:"auth_failures"`
	DNS          []DNSQuery        `json:"dns_queries"`
	Outbound     []Outbound        `json:"outbound_sessions"`
	Minutes      []TrafficMinute   `json:"traffic_minutes"`
	Identities   []IdentityEvent   `json:"identity_events"`
}

type Traffic struct {
	Kind          string     `json:"kind"`
	Target        netip.Addr `json:"dst_ip"`
	Packets       uint64     `json:"packets,omitempty"`
	RequestBytes  uint64     `json:"request_bytes,omitempty"`
	ResponseBytes uint64     `json:"response_bytes,omitempty"`
}

type Finding struct {
	Kind        string     `json:"kind"`
	Start       int64      `json:"start_unix_s"`
	Duration    int64      `json:"duration_s"`
	Source      netip.Addr `json:"src_ip,omitempty"`
	Target      netip.Addr `json:"dst_ip,omitempty"`
	Service     string     `json:"service,omitempty"`
	TimestampNS int64      `json:"ts_unix_ns,omitempty"`
	Count       uint64     `json:"count,omitempty"`
	Failures    uint64     `json:"failures,omitempty"`
	Rate        float64    `json:"rate,omitempty"`
	Ratio       float64    `json:"ratio,omitempty"`
	Partial     bool       `json:"partial,omitempty"`
	Domain      string     `json:"domain,omitempty"`
	Scope       string     `json:"scope,omitempty"`
	Key         string     `json:"key,omitempty"`
	Reference   string     `json:"reference,omitempty"`
	Baseline    float64    `json:"baseline_bytes,omitempty"`
	CV          *float64   `json:"interval_cv,omitempty"`
}

type Result struct {
	Findings              []Finding
	UntrackedAuthFailures int
	UntrackedBaselineKeys int
	UntrackedHeartbeat    int
	UntrackedHistory      int
}

type trafficKey struct {
	kind   string
	target netip.Addr
}

type baseline struct {
	rate    float64
	samples int
	last    int64
}

// Engine 由一个消费者按窗口顺序调用。
type Engine struct {
	config    Config
	end       int64
	baselines map[trafficKey]baseline
	auth      map[authKey][]int64
	beats     map[peer]*heartbeat
	history   map[historyKey]*history
}

func New(config Config) (*Engine, error) {
	for _, rate := range []float64{
		config.SYNPacketsPerSecond, config.UDPPacketsPerSecond, config.ICMPPacketsPerSecond,
		config.ReflectionBytesPerSecond, config.ReflectionRatio,
		config.BaselineAlpha, config.BaselineMultiplier,
	} {
		if rate <= 0 || math.IsNaN(rate) || math.IsInf(rate, 0) {
			return nil, fmt.Errorf("速率、放大倍数与基线参数须为正有限数")
		}
	}
	if config.HostScan == 0 || config.PortScan == 0 || config.ReflectionRatio < 1 ||
		config.BaselineAlpha > 1 || config.BaselineMultiplier < 1 ||
		config.BaselineWarmup < 1 || config.BaselineRetention < 1 ||
		config.MaxBaselineKeys < 1 || config.MaxBaselineKeys > maxBatchItems ||
		config.AuthWindow < 1 || config.AuthWindow > math.MaxInt64/second ||
		config.AuthFailures < 1 || config.AuthFailures > 10000 ||
		config.MaxAuthKeys < 1 || config.MaxAuthKeys > maxBatchItems ||
		config.MaxAuthKeys > 1000000/config.AuthFailures {
		return nil, fmt.Errorf("扫描、放大、基线或认证阈值超出范围")
	}
	if err := config.BehaviorConfig.validate(); err != nil {
		return nil, err
	}
	return &Engine{
		config: config, baselines: make(map[trafficKey]baseline), auth: make(map[authKey][]int64),
		beats: make(map[peer]*heartbeat), history: make(map[historyKey]*history),
	}, nil
}

func validIP(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == ""
}

func (e *Engine) Analyze(batch Batch) (Result, error) {
	if batch.Start < e.end || batch.Duration < 1 || batch.Duration > 60 ||
		batch.Start > math.MaxInt64/second-batch.Duration {
		return Result{}, fmt.Errorf("窗口无效、重叠或乱序")
	}
	if len(batch.Sketches) > 8 || len(batch.SYNTargets) > maxBatchItems ||
		len(batch.Traffic) > maxBatchItems || len(batch.AuthFailures) > maxBatchItems {
		return Result{}, fmt.Errorf("窗口输入条数超限")
	}
	merged, err := mergeSketches(batch)
	if err != nil {
		return Result{}, err
	}
	counters, err := combineTraffic(batch, merged)
	if err != nil {
		return Result{}, err
	}
	if err := validateAuth(batch); err != nil {
		return Result{}, err
	}
	if err := validateBehavior(batch); err != nil {
		return Result{}, err
	}

	e.end = batch.Start + batch.Duration
	var result Result
	for src, counts := range merged.sources {
		if counts.Failures < e.config.ScanMinFailures {
			continue
		}
		for _, scan := range []struct {
			kind             string
			count, threshold uint64
		}{
			{"host_scan", counts.IPs.cardinality(), e.config.HostScan},
			{"port_scan", counts.Ports.cardinality(), e.config.PortScan},
		} {
			if scan.count >= scan.threshold {
				result.Findings = append(result.Findings, Finding{
					Kind: scan.kind, Start: batch.Start, Duration: batch.Duration,
					Source: src, Count: scan.count, Failures: counts.Failures,
					Partial: merged.partial || counts.Partial,
				})
			}
		}
	}
	e.detectTraffic(batch, counters, &result)
	e.detectAuth(batch, &result)
	e.detectDNS(batch, &result)
	e.detectHeartbeat(batch, &result)
	e.detectHistory(batch, &result)
	slices.SortFunc(result.Findings, compareFindings)
	return result, nil
}

func combineTraffic(batch Batch, merged *mergedSketch) (map[trafficKey]Traffic, error) {
	all := make(map[trafficKey]Traffic)
	for _, target := range batch.SYNTargets {
		if !validIP(target) || len(batch.Sketches) == 0 {
			return nil, fmt.Errorf("SYN 候选地址无效或没有摘要")
		}
		key := trafficKey{synFlood, target}
		if _, ok := all[key]; !ok {
			all[key] = Traffic{Packets: merged.synCount(target)}
		}
	}
	for _, signal := range batch.Traffic {
		if !validIP(signal.Target) {
			return nil, fmt.Errorf("流量计数目的地址无效")
		}
		switch signal.Kind {
		case udpFlood, icmpFlood:
			if signal.RequestBytes != 0 || signal.ResponseBytes != 0 {
				return nil, fmt.Errorf("%s 只接受包数", signal.Kind)
			}
		case dnsReflection, ntpReflection, memcachedReflection:
			if signal.Packets != 0 {
				return nil, fmt.Errorf("%s 只接受请求和响应字节", signal.Kind)
			}
		default:
			return nil, fmt.Errorf("不支持的流量计数类型: %q", signal.Kind)
		}
		key := trafficKey{signal.Kind, signal.Target}
		sum := all[key]
		sum.Packets = saturatingAdd(sum.Packets, signal.Packets)
		sum.RequestBytes = saturatingAdd(sum.RequestBytes, signal.RequestBytes)
		sum.ResponseBytes = saturatingAdd(sum.ResponseBytes, signal.ResponseBytes)
		all[key] = sum
	}
	return all, nil
}

func (e *Engine) detectTraffic(batch Batch, counters map[trafficKey]Traffic, result *Result) {
	for key, base := range e.baselines {
		if batch.Start-base.last >= e.config.BaselineRetention {
			delete(e.baselines, key)
		}
	}
	keys := make([]trafficKey, 0, len(counters))
	for key := range counters {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b trafficKey) int {
		if order := strings.Compare(a.kind, b.kind); order != 0 {
			return order
		}
		return a.target.Compare(b.target)
	})
	for _, key := range keys {
		signal := counters[key]
		count, floor := signal.Packets, e.config.ReflectionBytesPerSecond
		learn := true
		var ratio float64
		switch key.kind {
		case synFlood:
			floor = e.config.SYNPacketsPerSecond
		case udpFlood:
			floor = e.config.UDPPacketsPerSecond
		case icmpFlood:
			floor = e.config.ICMPPacketsPerSecond
		default:
			count = signal.ResponseBytes
			learn = count != 0
			if signal.RequestBytes != 0 {
				ratio = float64(count) / float64(signal.RequestBytes)
			}
		}
		rate := float64(count) / float64(batch.Duration)
		base, tracked := e.baselines[key]
		warm := base.samples >= e.config.BaselineWarmup
		overRatio := signal.ResponseBytes == 0 || ratio >= e.config.ReflectionRatio
		alert := overRatio && rate >= floor && (!warm || rate >= base.rate*e.config.BaselineMultiplier)
		if alert {
			result.Findings = append(result.Findings, Finding{
				Kind: key.kind, Start: batch.Start, Duration: batch.Duration, Target: key.target,
				Count: count, Rate: rate, Ratio: ratio,
			})
		}
		if !learn {
			continue
		}
		if !tracked && len(e.baselines) == e.config.MaxBaselineKeys {
			result.UntrackedBaselineKeys++
			continue
		}
		if !tracked {
			base.rate = rate
		} else if !alert || !warm {
			base.rate += e.config.BaselineAlpha * (rate - base.rate)
		}
		if !warm {
			base.samples++
		}
		base.last = e.end
		e.baselines[key] = base
	}
}

func compareFindings(a, b Finding) int {
	if a.Start < b.Start {
		return -1
	}
	if a.Start > b.Start {
		return 1
	}
	if order := strings.Compare(a.Kind, b.Kind); order != 0 {
		return order
	}
	if a.TimestampNS < b.TimestampNS {
		return -1
	}
	if a.TimestampNS > b.TimestampNS {
		return 1
	}
	if order := a.Source.Compare(b.Source); order != 0 {
		return order
	}
	if order := a.Target.Compare(b.Target); order != 0 {
		return order
	}
	for _, fields := range [][2]string{
		{a.Service, b.Service}, {a.Domain, b.Domain}, {a.Scope, b.Scope}, {a.Key, b.Key}, {a.Reference, b.Reference},
	} {
		if order := strings.Compare(fields[0], fields[1]); order != 0 {
			return order
		}
	}
	return 0
}
