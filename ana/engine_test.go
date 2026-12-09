package ana

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

var (
	source  = netip.MustParseAddr("198.51.100.2")
	target  = netip.MustParseAddr("192.0.2.10")
	target6 = netip.MustParseAddr("2001:db8::42")
)

func analyze(t *testing.T, e *Engine, batch Batch) Result {
	t.Helper()
	got, err := e.Analyze(batch)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func engine(t *testing.T, config Config) *Engine {
	t.Helper()
	e, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func encodedRegisters(indexes ...int) string {
	var regs registers
	for _, i := range indexes {
		regs[i] = 1
	}
	return hex.EncodeToString(regs[:])
}

func fixture(start int64, rows []map[uint16]uint64, ips, ports string, fails int) map[string]any {
	return map[string]any{
		"version": 1, "kind": "traffic_sketch", "start_unix_s": start, "duration_s": 1,
		"hash": map[string]any{"name": "fmix64-chain", "seed": uint64(0x50524f4245543237)},
		"hll": map[string]any{
			"precision": 8, "sources": 1, "emitted": 1, "min_spread": 0, "evicted": 0,
			"items": []map[string]any{{
				"src_ip": source, "packets": 10, "failures": fails, "partial": false,
				"dst_ips": 1000, "dst_ports": 1000, "dst_ip_hll": ips, "dst_port_hll": ports,
			}},
		},
		"cms": map[string]any{
			"key": "dst_ip", "depth": 4, "width": 1024,
			"syn": map[string]any{"total": 500, "rows": rows},
		},
	}
}

func marshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestT27ScanAndSYNMerge(t *testing.T) {
	// 列号取自 T27 compare_traffic.py 的参考实现。
	a := fixture(60, []map[uint16]uint64{{584: 70, 273: 151}, {111: 80, 718: 151}, {662: 125, 139: 151}, {189: 140, 584: 151}},
		encodedRegisters(1, 2, 3), encodedRegisters(40, 41), 2)
	b := fixture(60, []map[uint16]uint64{{584: 100}, {111: 91}, {662: 40}, {189: 28}},
		encodedRegisters(3, 4), encodedRegisters(41, 42), 3)
	b["hll"].(map[string]any)["evicted"] = 1
	conf := DefaultConfig()
	conf.HostScan, conf.PortScan, conf.ScanMinFailures = 4, 3, 4
	conf.SYNPacketsPerSecond = 150
	for _, data := range []map[string]any{a, b} {
		got := analyze(t, engine(t, conf), Batch{Start: 60, Duration: 1, Sketches: []json.RawMessage{marshal(t, data)}, SYNTargets: []netip.Addr{target}})
		if len(got.Findings) != 0 {
			t.Fatalf("单分片误报: %+v", got)
		}
	}
	combined := analyze(t, engine(t, conf), Batch{
		Start: 60, Duration: 1, Sketches: []json.RawMessage{marshal(t, a), marshal(t, b)},
		SYNTargets: []netip.Addr{target, target6, target},
	})
	want := []Finding{
		{Kind: "host_scan", Start: 60, Duration: 1, Source: source, Count: 4, Failures: 5, Partial: true},
		{Kind: "port_scan", Start: 60, Duration: 1, Source: source, Count: 3, Failures: 5, Partial: true},
		{Kind: synFlood, Start: 60, Duration: 1, Target: target, Count: 165, Rate: 165},
		{Kind: synFlood, Start: 60, Duration: 1, Target: target6, Count: 151, Rate: 151},
	}
	if !reflect.DeepEqual(combined.Findings, want) {
		t.Fatalf("合并结果 %+v，预期 %+v", combined.Findings, want)
	}
}

func TestRejectBadSketch(t *testing.T) {
	conf := DefaultConfig()
	for _, tc := range []struct {
		name, want string
		edit       func(map[string]any)
	}{
		{"version", "摘要格式", func(m map[string]any) { m["version"] = 2 }},
		{"window", "窗口或哈希", func(m map[string]any) { m["start_unix_s"] = 2 }},
		{"source count", "源条数", func(m map[string]any) { m["hll"].(map[string]any)["emitted"] = 0 }},
		{"bad rank", "秩超限", func(m map[string]any) {
			m["hll"].(map[string]any)["items"].([]map[string]any)[0]["dst_ip_hll"] = "3a" + strings.Repeat("00", 255)
		}},
		{"cms row", "行数错误", func(m map[string]any) {
			m["cms"].(map[string]any)["syn"] = map[string]any{"rows": []map[uint16]uint64{{}}}
		}},
		{"cms column", "列超限", func(m map[string]any) {
			m["cms"].(map[string]any)["syn"] = map[string]any{"rows": []map[uint16]uint64{{1024: 1}, {}, {}, {}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixture(1, []map[uint16]uint64{{}, {}, {}, {}}, encodedRegisters(), encodedRegisters(), 0)
			tc.edit(m)
			e := engine(t, conf)
			_, err := e.Analyze(Batch{Start: 1, Duration: 1, Sketches: []json.RawMessage{marshal(t, m)}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("预期错误 %q，实际 %v", tc.want, err)
			}
			analyze(t, e, Batch{Start: 1, Duration: 1})
		})
	}
	if got := saturatingAdd(math.MaxUint64, 1); got != math.MaxUint64 {
		t.Fatalf("饱和计数回绕: %d", got)
	}
}

func TestFloodAndReflectionThresholds(t *testing.T) {
	config := DefaultConfig()
	config.UDPPacketsPerSecond = 100
	config.ICMPPacketsPerSecond = 100
	config.ReflectionBytesPerSecond = 100
	config.ReflectionRatio = 5
	e := engine(t, config)
	batch := Batch{Start: 100, Duration: 2, Traffic: []Traffic{
		{Kind: udpFlood, Target: target, Packets: 120},
		{Kind: udpFlood, Target: target, Packets: 80},
		{Kind: icmpFlood, Target: target6, Packets: 200},
		{Kind: dnsReflection, Target: target, RequestBytes: 40},
		{Kind: dnsReflection, Target: target, ResponseBytes: 200},
		{Kind: ntpReflection, Target: target, RequestBytes: 20, ResponseBytes: 200},
		{Kind: memcachedReflection, Target: target6, RequestBytes: 10, ResponseBytes: 200},
		{Kind: icmpFlood, Target: target, Packets: 199},
		{Kind: memcachedReflection, Target: target, RequestBytes: 50, ResponseBytes: 200},
		{Kind: ntpReflection, Target: target6, ResponseBytes: 800},
		{Kind: dnsReflection, Target: target6, RequestBytes: 5, ResponseBytes: 199},
	}}
	want := []Finding{
		{Kind: dnsReflection, Start: 100, Duration: 2, Target: target, Count: 200, Rate: 100, Ratio: 5},
		{Kind: icmpFlood, Start: 100, Duration: 2, Target: target6, Count: 200, Rate: 100},
		{Kind: memcachedReflection, Start: 100, Duration: 2, Target: target6, Count: 200, Rate: 100, Ratio: 20},
		{Kind: ntpReflection, Start: 100, Duration: 2, Target: target, Count: 200, Rate: 100, Ratio: 10},
		{Kind: udpFlood, Start: 100, Duration: 2, Target: target, Count: 200, Rate: 100},
	}
	if got := analyze(t, e, batch).Findings; !reflect.DeepEqual(got, want) {
		t.Fatalf("探测结果 %+v，预期 %+v", got, want)
	}
}

func TestReflectionBaselineSkipsRequestOnlyWindows(t *testing.T) {
	config := DefaultConfig()
	config.ReflectionBytesPerSecond = 100
	config.BaselineWarmup = 2
	config.BaselineAlpha = 1
	for _, kind := range []string{dnsReflection, ntpReflection, memcachedReflection} {
		t.Run(kind, func(t *testing.T) {
			e := engine(t, config)
			for i, window := range []struct {
				responseBytes uint64
				findings      int
			}{
				{0, 0}, {0, 0}, {0, 0},
				{100, 1}, {100, 1}, {100, 0},
				{0, 0}, {100, 0},
			} {
				got := analyze(t, e, Batch{Start: int64(i), Duration: 1, Traffic: []Traffic{
					{Kind: kind, Target: target, RequestBytes: 20, ResponseBytes: window.responseBytes},
				}})
				if len(got.Findings) != window.findings {
					t.Fatalf("窗口 %d：预期 %d 条告警，实际 %+v", i, window.findings, got.Findings)
				}
			}
		})
	}
}

func TestBaselineWarmupAndExpiry(t *testing.T) {
	c := DefaultConfig()
	c.UDPPacketsPerSecond, c.BaselineWarmup, c.BaselineRetention, c.BaselineMultiplier = 100, 2, 5, 2
	c.MaxBaselineKeys = 1
	e := engine(t, c)
	for i, tc := range []struct {
		start   int64
		packets uint64
		want    bool
	}{
		{1, 90, false}, {2, 90, false}, {3, 110, false}, {4, 190, true}, {5, 190, true}, {11, 110, true},
	} {
		batch := Batch{Start: tc.start, Duration: 1, Traffic: []Traffic{{Kind: udpFlood, Target: target, Packets: tc.packets}}}
		if i == 0 {
			batch.Traffic = append(batch.Traffic, Traffic{Kind: udpFlood, Target: target6, Packets: 1})
		}
		got := analyze(t, e, batch)
		if (len(got.Findings) > 0) != tc.want || (got.UntrackedBaselineKeys == 1) != (i == 0) {
			t.Fatalf("窗口 %d：结果 %+v，预期告警 %v", tc.start, got, tc.want)
		}
	}
}

func TestAuthSlidingWindow(t *testing.T) {
	c := DefaultConfig()
	c.AuthFailures, c.AuthWindow, c.MaxAuthKeys = 3, 10, 2
	e := engine(t, c)
	makeFailure := func(s int64, service string, ip netip.Addr) AuthFailure {
		return AuthFailure{TimestampNS: s * second, Source: source, Target: ip, Service: service}
	}
	first := analyze(t, e, Batch{Start: 100, Duration: 5, AuthFailures: []AuthFailure{
		makeFailure(101, "ssh", target), makeFailure(102, "ssh", target), makeFailure(103, "rdp", target), makeFailure(104, "ssh", target6),
	}})
	if len(first.Findings) != 0 || first.UntrackedAuthFailures != 1 {
		t.Fatal(first)
	}
	secondResult := analyze(t, e, Batch{Start: 105, Duration: 5, AuthFailures: []AuthFailure{
		makeFailure(105, "ssh", target), makeFailure(106, "ssh", target), makeFailure(107, "rdp", target),
	}})
	if len(secondResult.Findings) != 1 || secondResult.Findings[0].TimestampNS != 105*second ||
		secondResult.Findings[0].Service != "ssh" || secondResult.Findings[0].Count != 3 {
		t.Fatal(secondResult)
	}
	third := analyze(t, e, Batch{Start: 110, Duration: 10, AuthFailures: []AuthFailure{
		makeFailure(115, "ssh", target), makeFailure(116, "ssh", target), makeFailure(117, "ssh", target),
	}})
	if len(third.Findings) != 1 || third.Findings[0].TimestampNS != 117*second {
		t.Fatal(third)
	}
	fourth := analyze(t, e, Batch{Start: 130, Duration: 5, AuthFailures: []AuthFailure{
		makeFailure(130, "http", target6), makeFailure(130, "http", target6), makeFailure(130, "http", target6),
	}})
	if len(fourth.Findings) != 1 || fourth.Findings[0].Target != target6 || fourth.UntrackedAuthFailures != 0 {
		t.Fatal(fourth)
	}
}

func TestRejectInvalidBatch(t *testing.T) {
	e := engine(t, DefaultConfig())
	analyze(t, e, Batch{Start: 1, Duration: 1})
	for _, batch := range []Batch{
		{Start: 1, Duration: 1}, {Start: 2, Duration: 0},
		{Start: 2, Duration: 1, SYNTargets: []netip.Addr{target}},
		{Start: 2, Duration: 1, Traffic: []Traffic{{Kind: udpFlood, Target: target, ResponseBytes: 1}}},
		{Start: 2, Duration: 1, Traffic: []Traffic{{Kind: "other", Target: target}}},
		{Start: 2, Duration: 1, AuthFailures: []AuthFailure{{TimestampNS: 3 * second, Source: source, Target: target, Service: "ssh"}}},
		{Start: 2, Duration: 1, AuthFailures: []AuthFailure{{TimestampNS: 2 * second, Source: source, Target: target, Service: "other"}}},
	} {
		if _, err := e.Analyze(batch); err == nil {
			t.Errorf("接受无效批次: %+v", batch)
		}
	}
	analyze(t, e, Batch{Start: 2, Duration: 1})
	for _, change := range []func(*Config){
		func(c *Config) { c.HostScan = 0 }, func(c *Config) { c.AuthFailures = 0 }, func(c *Config) { c.BaselineAlpha = math.NaN() },
	} {
		config := DefaultConfig()
		change(&config)
		if _, err := New(config); err == nil {
			t.Errorf("接受无效配置: %+v", config)
		}
	}
}
