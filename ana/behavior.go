// author : devin_ai

package ana

import (
	"fmt"
	"math"
	"net/netip"
)

// BehaviorConfig 配置近线检测阈值。 / Nearline detector thresholds.
type BehaviorConfig struct {
	DGAMinLabel    int     `json:"dga_min_label"`
	DGAEntropy     float64 `json:"dga_min_entropy"`
	DGARare        float64 `json:"dga_min_rare_bigram_ratio"`
	TunnelMinLabel int     `json:"dns_tunnel_min_label"`
	TunnelEntropy  float64 `json:"dns_tunnel_min_entropy"`
	TXTPerSecond   float64 `json:"dns_tunnel_txt_per_second"`
	BeatIntervals  int     `json:"heartbeat_intervals"`
	BeatMinSeconds int64   `json:"heartbeat_min_interval_s"`
	BeatMaxSeconds int64   `json:"heartbeat_max_interval_s"`
	BeatMaxCV      float64 `json:"heartbeat_max_cv"`
	BeatKeys       int     `json:"heartbeat_max_keys"`
	HistoryKeys    int     `json:"history_max_keys"`
	HistoryRatio   float64 `json:"history_ratio"`
	HistoryBytes   uint64  `json:"history_min_change_bytes"`
	HistorySamples int     `json:"history_min_hour_samples"`
}

func defaultBehavior() BehaviorConfig {
	return BehaviorConfig{
		DGAMinLabel: 12, DGAEntropy: 3.2, DGARare: 0.7,
		TunnelMinLabel: 30, TunnelEntropy: 3.5, TXTPerSecond: 10,
		BeatIntervals: 5, BeatMinSeconds: 2, BeatMaxSeconds: 300, BeatMaxCV: 0.1, BeatKeys: 8192,
		HistoryKeys: 1024, HistoryRatio: 3, HistoryBytes: 1 << 20, HistorySamples: 10,
	}
}

func (c BehaviorConfig) validate() error {
	values := []struct{ v, min, max float64 }{
		{c.DGAEntropy, 0, 6}, {c.DGARare, 0, 1}, {c.TunnelEntropy, 0, 6},
		{c.TXTPerSecond, 0, maxBatchItems}, {c.BeatMaxCV, 0, 1}, {c.HistoryRatio, 1, math.MaxFloat64},
	}
	for _, item := range values {
		if !(item.v > item.min && item.v <= item.max) {
			return fmt.Errorf("invalid behavior detector threshold")
		}
	}
	if c.DGAMinLabel < 2 || c.DGAMinLabel > 63 || c.TunnelMinLabel < 2 || c.TunnelMinLabel > 63 ||
		c.BeatIntervals < 2 || c.BeatIntervals > 128 || c.BeatMinSeconds < 1 ||
		c.BeatMaxSeconds < c.BeatMinSeconds || c.BeatMaxSeconds > 86400 ||
		c.BeatKeys < 1 || c.BeatKeys > 1000000/c.BeatIntervals ||
		c.HistoryKeys < 1 || c.HistoryKeys > 4096 || c.HistoryBytes == 0 ||
		c.HistorySamples < 1 || c.HistorySamples > 60 {
		return fmt.Errorf("invalid behavior detector capacity, duration or threshold")
	}
	return nil
}

// DNSQuery 是去重的 DNS 请求投影。 / Projection of a deduplicated DNS query.
type DNSQuery struct {
	Source netip.Addr `json:"src_ip"`
	Name   string     `json:"name"`
	Domain string     `json:"registrable_domain"`
	Type   uint16     `json:"qtype"`
}

// Outbound 表示一次外联会话建立。 / A newly established outbound session.
type Outbound struct {
	TimestampNS int64      `json:"ts_unix_ns"`
	Source      netip.Addr `json:"src_ip"`
	Target      netip.Addr `json:"dst_ip"`
}

// TrafficMinute 是完整 UTC 分钟的计数。 / Counter for a complete UTC minute.
type TrafficMinute struct {
	Start int64  `json:"start_unix_s"`
	Scope string `json:"scope"`
	Key   string `json:"key"`
	Bytes uint64 `json:"bytes"`
}

func validateBehavior(batch Batch) error {
	if len(batch.DNS) > maxBatchItems || len(batch.Outbound) > maxBatchItems || len(batch.Minutes) > maxBatchItems {
		return fmt.Errorf("behavior input exceeds window capacity")
	}
	for i, q := range batch.DNS {
		if !q.valid() {
			return fmt.Errorf("invalid DNS query %d", i+1)
		}
	}
	previous := batch.Start * second
	for i, event := range batch.Outbound {
		if event.TimestampNS < previous || event.TimestampNS >= (batch.Start+batch.Duration)*second ||
			!validIP(event.Source) || !validIP(event.Target) || event.Source.Unmap() == event.Target.Unmap() {
			return fmt.Errorf("invalid or unordered outbound session %d", i+1)
		}
		previous = event.TimestampNS
	}
	minuteKeys := make(map[historyKey]struct{}, len(batch.Minutes))
	for i, m := range batch.Minutes {
		if (m.Scope != "link" && m.Scope != "asset") || len(m.Key) == 0 || len(m.Key) > 256 ||
			m.Start < 0 || m.Start%60 != 0 || m.Start < batch.Start-59 || m.Start > batch.Start+batch.Duration-60 {
			return fmt.Errorf("invalid or out-of-window traffic minute %d", i+1)
		}
		key := historyKey{m.Scope, m.Key}
		if _, ok := minuteKeys[key]; ok {
			return fmt.Errorf("duplicate traffic minute %d", i+1)
		}
		minuteKeys[key] = struct{}{}
	}
	return nil
}
