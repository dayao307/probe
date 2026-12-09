// author : devin_ai

package ana

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type identityRecorder struct {
	stores, publishes int
	rows, delta       []IPUser
	storeErr, pubErr  error
}

func (r *identityRecorder) Store(_ context.Context, rows []IPUser) error {
	r.stores++
	if r.storeErr != nil {
		return r.storeErr
	}
	r.rows = append(r.rows, rows...)
	return nil
}

func (r *identityRecorder) Publish(_ context.Context, delta []IPUser) error {
	r.publishes++
	if r.pubErr != nil {
		return r.pubErr
	}
	r.delta = slices.Clone(delta)
	return nil
}

func identityMap(t *testing.T, keys int) *IdentityMap {
	t.Helper()
	m, err := NewIdentityMap(100, keys)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestIdentityJoinsLeasesAndRevokesOnReassignment(t *testing.T) {
	ip, other := addr("192.0.2.1"), addr("2001:db8::1")
	const mac = "02:00:00:00:00:a1"
	const next = "02:00:00:00:00:B2"
	m := identityMap(t, 8)
	b := Batch{Start: 10, Duration: 10, Identities: []IdentityEvent{
		{TimestampNS: 10 * second, Source: "dhcp", IP: ip, MAC: mac, Lease: 40},
		{TimestampNS: 11 * second, Source: "auth", MAC: mac, Account: "alice"},
		{TimestampNS: 12 * second, Source: "auth", IP: ip, MAC: next, Account: "not the lease owner"},
		{TimestampNS: 13 * second, Source: "dhcp", IP: ip, MAC: mac, Lease: 60},
		{TimestampNS: 14 * second, Source: "auth", MAC: next, Account: "bob"},
		{TimestampNS: 15 * second, Source: "dhcp", IP: other, MAC: next, Lease: 10},
		{TimestampNS: 16 * second, Source: "radius", IP: other, Account: "carol"},
		{TimestampNS: 17 * second, Source: "dhcp", IP: ip, MAC: "02:00:00:00:00:c1", Lease: 60},
	}}
	if err := m.Validate(b); err != nil {
		t.Fatal(err)
	}
	if dropped, err := m.Observe(b); dropped != 0 || err != nil {
		t.Fatalf("unexpected capacity drops: %d, %v", dropped, err)
	}
	sink := &identityRecorder{}
	if err := m.Flush(context.Background(), sink, 20*second); err != nil {
		t.Fatal(err)
	}
	if len(sink.rows) != 5 || len(sink.delta) != 2 ||
		sink.rows[0].Account != "alice" || sink.rows[0].ExpiresNS != 50*second ||
		sink.rows[1].ExpiresNS != 73*second ||
		sink.rows[2].Account != "bob" || sink.rows[2].ExpiresNS != 25*second ||
		sink.delta[0].Account != "" || sink.delta[0].ExpiresNS != 17*second ||
		sink.delta[1].Account != "carol" || sink.delta[1].ExpiresNS != 25*second {
		t.Fatalf("unexpected rows %+v, delta %+v", sink.rows, sink.delta)
	}
	if _, err := m.Observe(Batch{Start: 200, Duration: 10}); err != nil {
		t.Fatal(err)
	}
	if err := m.Flush(context.Background(), sink, 210*second); err != nil {
		t.Fatal(err)
	}
	if len(m.ips)+len(m.macs)+len(m.leased) != 0 || sink.publishes != 1 {
		t.Fatalf("expired state was not reclaimed or empty delta published")
	}
}

func TestIdentityFlushRetriesWithoutStoringTwice(t *testing.T) {
	m := identityMap(t, 1)
	b := Batch{Start: 1, Duration: 2, Identities: []IdentityEvent{
		{TimestampNS: second, Source: "auth", IP: addr("192.0.2.2"), Account: "first"},
		{TimestampNS: second, Source: "auth", IP: addr("192.0.2.2"), Account: "corrected"},
		{TimestampNS: 2 * second, Source: "auth", IP: addr("192.0.2.3"), Account: "untracked"},
	}}
	if err := m.Validate(b); err != nil {
		t.Fatal(err)
	}
	if dropped, err := m.Observe(b); dropped != 1 || err != nil {
		t.Fatalf("dropped %d, want 1, error: %v", dropped, err)
	}
	fail := errors.New("not available")
	sink := &identityRecorder{storeErr: fail, pubErr: fail}
	ctx := context.Background()
	if err := m.Flush(ctx, sink, 3*second); !errors.Is(err, fail) || sink.publishes != 0 {
		t.Fatalf("expected to stop before publishing: %v", err)
	}
	sink.storeErr = nil
	if err := m.Flush(ctx, sink, 4*second); !errors.Is(err, fail) || sink.publishes != 1 {
		t.Fatalf("expected publish failure: %v", err)
	}
	sink.pubErr = nil
	if err := m.Flush(ctx, sink, 5*second); err != nil {
		t.Fatal(err)
	}
	if sink.stores != 2 || sink.publishes != 2 || len(sink.rows) != 1 || len(sink.delta) != 1 ||
		sink.delta[0].Account != "corrected" {
		t.Fatalf("unexpected retry: %+v", sink)
	}
}

func TestIdentityDoesNotTransferUnverifiedAuthAcrossLeaseGap(t *testing.T) {
	ip := addr("192.0.2.7")
	const mac = "02:00:00:00:00:01"
	m := identityMap(t, 1)
	if _, err := m.Observe(Batch{Start: 1, Duration: 10, Identities: []IdentityEvent{
		{TimestampNS: second, Source: "dhcp", IP: ip, MAC: mac, Lease: 2},
		{TimestampNS: 3 * second, Source: "auth", IP: ip, Account: "unverified lease owner"},
		{TimestampNS: 4 * second, Source: "dhcp", IP: ip, MAC: mac, Lease: 10},
	}}); err != nil {
		t.Fatal(err)
	}
	sink := &identityRecorder{}
	if err := m.Flush(context.Background(), sink, 10*second); err != nil {
		t.Fatal(err)
	}
	if len(sink.rows) != 2 || len(sink.delta) != 1 || sink.delta[0].Account != "" {
		t.Fatalf("unverified auth carried across lease gap: %+v", sink)
	}
}

func TestInvalidIdentityInput(t *testing.T) {
	ip := addr("192.0.2.1")
	for _, ev := range []IdentityEvent{
		{TimestampNS: second, Source: "radius", MAC: "02:00:00:00:00:01", Account: "a"},
		{TimestampNS: second, Source: "auth", IP: addr("224.0.0.1"), Account: "a"},
		{TimestampNS: second, Source: "auth", IP: ip, MAC: "invalid", Account: "a"},
		{TimestampNS: second, Source: "dhcp", IP: ip, MAC: "02:00:00:00:00:01"},
		{TimestampNS: second, Source: "logoff", IP: ip},
		{TimestampNS: second, Source: "auth", IP: ip, Account: strings.Repeat("a", 257)},
		{TimestampNS: 2 * second, Source: "auth", IP: ip, Account: "a"},
	} {
		if err := identityMap(t, 1).Validate(Batch{Start: 1, Duration: 1, Identities: []IdentityEvent{ev}}); err == nil {
			t.Errorf("accepted invalid event %+v", ev)
		}
	}
	if _, err := NewIdentityMap(0, 1); err == nil {
		t.Error("accepted zero TTL")
	}
}

func TestIdentityQueueCountsActualChanges(t *testing.T) {
	m := identityMap(t, 1)
	m.stored = make([]IPUser, maxPending)
	ip := addr("192.0.2.7")
	batch := Batch{Start: 1, Duration: 10, Identities: []IdentityEvent{
		{TimestampNS: second, Source: "dhcp", IP: ip, MAC: "02:00:00:00:00:01", Lease: 10},
		{TimestampNS: 2 * second, Source: "auth", IP: ip, Account: "alice"},
	}}
	if err := m.Validate(batch); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Observe(batch); err == nil || !strings.Contains(err.Error(), "pending capacity exceeded") {
		t.Fatalf("unexpected queue result: %v", err)
	}
	if owner := m.ips[ip]; owner.leaseEnd != 11*second || owner.binding.Account != "" || len(m.pending) != 0 {
		t.Fatalf("no-change event was rejected or overflow mutated state: %+v", owner)
	}
}

func TestIdentityReclaimsExpiredCapacityBeforeNextFlush(t *testing.T) {
	m := identityMap(t, 1)
	first, next := addr("192.0.2.1"), addr("192.0.2.2")
	for _, batch := range []Batch{
		{Start: 1, Duration: 1, Identities: []IdentityEvent{
			{TimestampNS: second, Source: "auth", IP: first, MAC: "02:00:00:00:00:01", Account: "alice"},
		}},
		{Start: 101, Duration: 1, Identities: []IdentityEvent{
			{TimestampNS: 101 * second, Source: "radius", IP: next, MAC: "02:00:00:00:00:02", Account: "bob"},
		}},
	} {
		if dropped, err := m.Observe(batch); dropped != 0 || err != nil {
			t.Fatalf("failed to reclaim expired capacity: drops=%d, err=%v", dropped, err)
		}
	}
	if _, exists := m.ips[first]; exists || len(m.macs) != 1 || m.ips[next].binding.Account != "bob" {
		t.Fatal("expired auth blocked the new IP or MAC")
	}
}

func TestIdentityRetainsNewOwnerCredentialUntilDHCPAck(t *testing.T) {
	m := identityMap(t, 8)
	ip := addr("192.0.2.1")
	const oldMAC = "02:00:00:00:00:01"
	const newMAC = "02:00:00:00:00:02"
	batch := Batch{Start: 1, Duration: 9, Identities: []IdentityEvent{
		{TimestampNS: second, Source: "dhcp", IP: ip, MAC: oldMAC, Lease: 40},
		{TimestampNS: 2 * second, Source: "auth", IP: ip, MAC: oldMAC, Account: "alice"},
		{TimestampNS: 3 * second, Source: "auth", IP: ip, MAC: newMAC, Account: "bob"},
		{TimestampNS: 4 * second, Source: "dhcp", IP: ip, MAC: newMAC, Lease: 20},
	}}
	if dropped, err := m.Observe(batch); dropped != 0 || err != nil {
		t.Fatalf("unexpected drops=%d, err=%v", dropped, err)
	}
	if len(m.pending) != 2 || m.pending[0].Account != "alice" || m.pending[1].Account != "bob" ||
		m.pending[1].AtNS != 4*second || m.pending[1].ExpiresNS != 24*second {
		t.Fatalf("expected reassignment only after DHCP ACK, got %+v", m.pending)
	}
}
