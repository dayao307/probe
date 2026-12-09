// author : devin_ai

package ana

import (
	"net/netip"
	"testing"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDNSDetectors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TXTPerSecond = 2
	e := engine(t, cfg)
	client := addr("192.0.2.1")
	other := addr("192.0.2.2")
	got := analyze(t, e, Batch{Start: 10, Duration: 1, DNS: []DNSQuery{
		{client, "K9Z4X8Q0V7W1.co.uk.", "k9z4x8q0v7w1.co.uk", 1},
		{client, "a4b8c2d6e1f0g9h5i3j7k8l4m2n6o1p.payload.example", "payload.example", 1},
		{client, "a.chat.example", "chat.example", 16},
		{client, "b.chat.example", "chat.example", 16},
		{other, "b.chat.example", "chat.example", 16},
		{client, "assets.applicationdevelopment.example", "applicationdevelopment.example", 1},
		{client, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.net", "example.net", 1},
		{client, "aaaaaaaaaaaaaaa.example", "aaaaaaaaaaaaaaa.example", 1},
	}})
	f := got.Findings
	if len(f) != 3 || f[0].Kind != "dga" || f[0].Domain != "k9z4x8q0v7w1.co.uk" ||
		f[1].Kind != "dns_tunnel" || f[1].Domain != "chat.example" || f[1].Rate != 2 ||
		f[2].Kind != "dns_tunnel" || f[2].Domain != "payload.example" {
		t.Fatalf("unexpected DNS findings: %+v", f)
	}
}

func TestHeartbeatTracksIntervalsAcrossWindows(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BeatKeys, cfg.BeatIntervals, cfg.BeatMaxSeconds = 2, 3, 20
	e := engine(t, cfg)
	a, b, c, d := addr("192.0.2.1"), addr("198.51.100.1"), addr("198.51.100.2"), addr("198.51.100.3")
	if got := analyze(t, e, Batch{Start: 0, Duration: 20, Outbound: []Outbound{
		{0, a, b}, {0, a, c}, {0, a, d}, {5 * second, a, c}, {10 * second, a, b}, {19 * second, a, c},
	}}); len(got.Findings) != 0 || got.UntrackedHeartbeat != 1 {
		t.Fatalf("unexpected warmup: %+v", got)
	}
	got := analyze(t, e, Batch{Start: 20, Duration: 30, Outbound: []Outbound{
		{20 * second, a, b}, {20 * second, a, b}, {22 * second, a, c},
		{30 * second, a, b}, {40 * second, a, b}, {41 * second, a, c},
		{42 * second, a, c},
	}})
	if len(got.Findings) != 1 || got.Findings[0].TimestampNS != 30*second ||
		got.Findings[0].Kind != "c2_heartbeat" || *got.Findings[0].CV != 0 {
		t.Fatalf("unexpected heartbeat findings: %+v", got)
	}
	got = analyze(t, e, Batch{Start: 70, Duration: 60, Outbound: []Outbound{
		{70 * second, a, d}, {80 * second, a, d}, {90 * second, a, d}, {100 * second, a, d},
	}})
	if len(got.Findings) != 1 || got.Findings[0].Target != d {
		t.Fatalf("expired peers not reclaimed: %+v", got)
	}
}

func TestHistoryUsesScopeAndWeeklyReference(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HistorySamples, cfg.HistoryBytes, cfg.HistoryKeys = 2, 10, 2
	e := engine(t, cfg)
	const week = hoursPerWeek * 3600
	minute := func(start int64, link, asset uint64) Batch {
		return Batch{Start: start + 59, Duration: 1, Minutes: []TrafficMinute{
			{start, "link", "edge", link}, {start, "asset", "edge", asset},
		}}
	}
	analyze(t, e, minute(0, 100, 10))
	analyze(t, e, minute(60, 120, 11))
	surge := analyze(t, e, minute(120, 119, 100)).Findings
	if len(surge) != 1 || surge[0].Kind != "traffic_spike" || surge[0].Scope != "asset" ||
		surge[0].Reference != "previous_minute" || surge[0].Baseline != 11 {
		t.Fatalf("unexpected sequential findings: %+v", surge)
	}
	b := minute(week, 0, 42)
	b.Minutes = append(b.Minutes, TrafficMinute{week, "link", "other", 100})
	got := analyze(t, e, b)
	if len(got.Findings) != 1 || got.UntrackedHistory != 1 || got.Findings[0].Kind != "traffic_drop" ||
		got.Findings[0].Reference != "previous_week_hour" || got.Findings[0].Baseline != 113 {
		t.Fatalf("unexpected weekly findings: %+v", got)
	}
	if got := analyze(t, e, minute(2*week, 100, 42)); len(got.Findings) != 0 {
		t.Fatalf("under-sampled hour must not serve as weekly baseline: %+v", got)
	}
}

func TestHeartbeatReclaimsPeerExpiredWithinWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BeatKeys, cfg.BeatIntervals, cfg.BeatMaxSeconds = 1, 2, 20
	e := engine(t, cfg)
	client, old, next := addr("192.0.2.1"), addr("198.51.100.1"), addr("198.51.100.2")
	analyze(t, e, Batch{Start: 0, Duration: 1, Outbound: []Outbound{{0, client, old}}})
	got := analyze(t, e, Batch{Start: 1, Duration: 30, Outbound: []Outbound{
		{20 * second, client, next}, {21 * second, client, next},
		{23 * second, client, next}, {25 * second, client, next},
	}})
	if got.UntrackedHeartbeat != 1 || len(got.Findings) != 1 ||
		got.Findings[0].Target != next || got.Findings[0].TimestampNS != 25*second {
		t.Fatalf("unexpected findings or stale capacity drops: %+v", got)
	}
}

func TestBehaviorInputValidation(t *testing.T) {
	ip := addr("192.0.2.1")
	for _, c := range []Batch{
		{DNS: []DNSQuery{{ip, "fakeexample.com", "example.com", 1}}},
		{DNS: []DNSQuery{{ip, "a..example.com", "example.com", 1}}},
		{DNS: []DNSQuery{{ip, "_x.example.com", "example.com", 0}}},
		{Outbound: []Outbound{{60 * second, ip, addr("198.51.100.1")}}},
		{Outbound: []Outbound{{0, ip, ip}}},
		{Minutes: []TrafficMinute{{1, "link", "x", 1}}},
		{Minutes: []TrafficMinute{{0, "link", "x", 1}, {0, "link", "x", 2}}},
		{Outbound: make([]Outbound, maxBatchItems+1)},
	} {
		c.Duration = 60
		e := engine(t, DefaultConfig())
		if _, err := e.Analyze(c); err == nil {
			t.Errorf("accepted invalid behavior input")
		}
		analyze(t, e, Batch{Start: 0, Duration: 60})
	}
	for _, update := range []func(*Config){
		func(c *Config) { c.BeatIntervals = 1 },
		func(c *Config) { c.DGARare = 2 },
	} {
		c := DefaultConfig()
		update(&c)
		if _, err := New(c); err == nil {
			t.Error("accepted invalid behavior config")
		}
	}
}
