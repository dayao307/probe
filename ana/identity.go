// author : devin_ai

package ana

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxIdentityKeys = 2_000_000
	maxPending      = 65536
)

// IdentityEvent 是经可信适配方验证的认证成功或 DHCP ACK。 / Trusted projection of an authentication success or a DHCP ACK.
type IdentityEvent struct {
	TimestampNS int64      `json:"ts_unix_ns"`
	Source      string     `json:"source"`
	IP          netip.Addr `json:"ip,omitempty"`
	MAC         string     `json:"client_mac,omitempty"`
	Account     string     `json:"account,omitempty"`
	Lease       int64      `json:"lease_s,omitempty"`
}

type macAddress [6]byte

func parseMAC(s string) (macAddress, bool) {
	var mac macAddress
	if len(s) != 17 {
		return mac, false
	}
	for i := range mac {
		a, b := hexNibble(s[3*i]), hexNibble(s[3*i+1])
		if a < 0 || b < 0 || (i < 5 && s[3*i+2] != ':') {
			return macAddress{}, false
		}
		mac[i] = byte(a*16 + b)
	}
	return mac, mac != macAddress{} && mac[0]&1 == 0
}

func hexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

func validIdentityIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return validIP(ip) && !ip.IsUnspecified() && !ip.IsMulticast() && ip.String() != "255.255.255.255"
}

// IPUser 是映射变更；空账号表示撤销。 / A binding change; an empty account is a revocation.
type IPUser struct {
	IP        netip.Addr `json:"ip"`
	Account   string     `json:"account"`
	AtNS      int64      `json:"ts_unix_ns"`
	ExpiresNS int64      `json:"expires_unix_ns"`
	Source    string     `json:"source"`
}

// IdentitySink 持久化完整历史并发布逐 IP 增量。 / Stores history and publishes per-IP deltas.
type IdentitySink interface {
	Store(context.Context, []IPUser) error
	Publish(context.Context, []IPUser) error
}

type credential struct {
	account string
	expiry  int64
}

type ipOwner struct {
	leaseMAC, authMAC macAddress
	leaseEnd          int64
	auth              credential
	binding           IPUser
}

type historyID struct {
	ip netip.Addr
	at int64
}

// IdentityMap 由单个消费者顺序调用。 / Collect and flush from a single consumer.
type IdentityMap struct {
	ttl       int64
	limit     int
	ips       map[netip.Addr]ipOwner
	macs      map[macAddress]credential
	leased    map[macAddress]netip.Addr
	watermark int64
	pending   []IPUser
	index     map[historyID]int
	stored    []IPUser
}

// NewIdentityMap 创建有界关联状态。 / Creates bounded identity state.
func NewIdentityMap(ttlSeconds int64, maxKeys int) (*IdentityMap, error) {
	if ttlSeconds < 1 || ttlSeconds > 7*86400 || maxKeys < 1 || maxKeys > maxIdentityKeys {
		return nil, fmt.Errorf("invalid IP-account lifetime or capacity")
	}
	return &IdentityMap{
		ttl: ttlSeconds * second, limit: maxKeys, ips: make(map[netip.Addr]ipOwner),
		macs: make(map[macAddress]credential), leased: make(map[macAddress]netip.Addr),
		index: make(map[historyID]int),
	}, nil
}

// Validate 检查输入窗口且不改变关联。 / Checks a window without mutating identity state.
func (m *IdentityMap) Validate(batch Batch) error {
	if len(batch.Identities) == 0 {
		return nil
	}
	if batch.Start < 0 || batch.Duration < 1 || batch.Duration > 60 || batch.Start > math.MaxInt64/second-batch.Duration {
		return fmt.Errorf("invalid identity event window")
	}
	if len(batch.Identities) > maxBatchItems {
		return fmt.Errorf("identity event window exceeds capacity")
	}
	previous := batch.Start * second
	for i, ev := range batch.Identities {
		bad := func() error { return fmt.Errorf("invalid identity event %d", i+1) }
		if ev.TimestampNS < previous || ev.TimestampNS >= (batch.Start+batch.Duration)*second {
			return bad()
		}
		_, knownMAC := parseMAC(ev.MAC)
		if ev.MAC != "" && !knownMAC {
			return bad()
		}
		if ev.IP.IsValid() && !validIdentityIP(ev.IP) {
			return bad()
		}
		switch ev.Source {
		case "auth", "radius":
			if ev.Lease != 0 || len(ev.Account) == 0 || len(ev.Account) > 256 ||
				!utf8.ValidString(ev.Account) || strings.TrimSpace(ev.Account) != ev.Account ||
				strings.ContainsAny(ev.Account, "\x00\r\n") ||
				(!ev.IP.IsValid() && (ev.Source == "radius" || !knownMAC)) {
				return bad()
			}
		case "dhcp":
			if !ev.IP.IsValid() || !knownMAC || ev.Account != "" || ev.Lease < 1 || ev.Lease > math.MaxInt64/second {
				return bad()
			}
		default:
			return bad()
		}
		previous = ev.TimestampNS
	}
	return nil
}

func expiration(at, ttl int64) int64 {
	if at > math.MaxInt64-ttl {
		return math.MaxInt64
	}
	return at + ttl
}

func (m *IdentityMap) append(change IPUser) error {
	id := historyID{change.IP, change.AtNS}
	if i, ok := m.index[id]; ok {
		m.pending[i] = change
		return nil
	}
	if len(m.pending)+len(m.stored) >= maxPending {
		return fmt.Errorf("IP-account pending capacity exceeded")
	}
	m.index[id] = len(m.pending)
	m.pending = append(m.pending, change)
	return nil
}

// Observe 应用于验证后的有序事件；写入队列满时保留已接收的前缀。 / Applies validated events, keeping the accepted prefix if the queue fills.
func (m *IdentityMap) Observe(batch Batch) (int, error) {
	m.watermark = (batch.Start + batch.Duration) * second
	dropped := 0
	var nextSweep int64
	for _, ev := range batch.Identities {
		if (len(m.ips) == m.limit || len(m.macs) == m.limit) && ev.TimestampNS >= nextSweep {
			nextSweep = m.pruneExpired(ev.TimestampNS)
		}
		ip := ev.IP.Unmap()
		mac, hasMAC := parseMAC(ev.MAC)
		if !ip.IsValid() && hasMAC {
			if candidate := m.leased[mac]; m.ips[candidate].leaseEnd > ev.TimestampNS {
				ip = candidate
			}
		}
		owner, exists := m.ips[ip]
		if ip.IsValid() && !exists && len(m.ips) == m.limit {
			dropped++
			continue
		}
		previousLeaseMAC := owner.leaseMAC
		if ev.Source == "dhcp" {
			// 租约换主时只保留该 MAC 的身份。 / A changed lease keeps only the new MAC's identity.
			if owner.authMAC != mac && (owner.leaseMAC != mac || owner.leaseEnd <= ev.TimestampNS) {
				owner.auth, owner.authMAC = m.macs[mac], mac
			}
			if known := m.macs[mac]; known.expiry > owner.auth.expiry {
				owner.auth, owner.authMAC = known, mac
			}
			owner.leaseMAC, owner.leaseEnd = mac, expiration(ev.TimestampNS, ev.Lease*second)
		} else {
			if ip.IsValid() && owner.leaseEnd > ev.TimestampNS && hasMAC && owner.leaseMAC != mac {
				// 租约仍属旧客户端；只保存经验证的 MAC 身份。 / Keep only the verified MAC credential until reassignment.
				ip = netip.Addr{}
			}
			owner.auth = credential{ev.Account, expiration(ev.TimestampNS, m.ttl)}
			owner.authMAC = mac
		}
		change := IPUser{IP: ip, AtNS: ev.TimestampNS, ExpiresNS: owner.auth.expiry, Source: ev.Source, Account: owner.auth.account}
		if owner.leaseEnd > ev.TimestampNS {
			change.ExpiresNS = min(change.ExpiresNS, owner.leaseEnd)
		}
		if change.ExpiresNS <= ev.TimestampNS || change.Account == "" {
			change.Account, change.ExpiresNS = "", ev.TimestampNS
		}
		if ip.IsValid() && (change.Account != owner.binding.Account || change.ExpiresNS != owner.binding.ExpiresNS) {
			if change.Account != "" || (owner.binding.Account != "" && owner.binding.ExpiresNS > ev.TimestampNS) {
				if err := m.append(change); err != nil {
					return dropped, err
				}
			}
			owner.binding = change
		}
		if ev.Source == "dhcp" {
			if previousLeaseMAC != mac && m.leased[previousLeaseMAC] == ip {
				delete(m.leased, previousLeaseMAC)
			}
			m.leased[mac] = ip
		} else if hasMAC {
			if _, known := m.macs[mac]; known || len(m.macs) < m.limit {
				m.macs[mac] = owner.auth
				nextSweep = min(nextSweep, owner.auth.expiry)
			} else {
				dropped++
			}
		}
		if ip.IsValid() {
			m.ips[ip] = owner
			nextSweep = min(nextSweep, max(owner.leaseEnd, owner.binding.ExpiresNS))
		}
	}
	return dropped, nil
}

func (m *IdentityMap) pruneExpired(nowNS int64) int64 {
	next := int64(math.MaxInt64)
	for ip, owner := range m.ips {
		expiry := max(owner.leaseEnd, owner.binding.ExpiresNS)
		if expiry <= nowNS {
			delete(m.ips, ip)
			if m.leased[owner.leaseMAC] == ip {
				delete(m.leased, owner.leaseMAC)
			}
		} else {
			next = min(next, expiry)
		}
	}
	for mac, credential := range m.macs {
		if credential.expiry <= nowNS {
			delete(m.macs, mac)
		} else {
			next = min(next, credential.expiry)
		}
	}
	return next
}

// Flush 先写历史再发布已持久化增量，失败时保留待重试数据。 / Persists history, then publishes it; retains failed batches.
func (m *IdentityMap) Flush(ctx context.Context, sink IdentitySink, nowNS int64) error {
	m.pruneExpired(min(nowNS, m.watermark))
	if len(m.pending) != 0 {
		if err := sink.Store(ctx, m.pending); err != nil {
			return fmt.Errorf("store IP-account history: %w", err)
		}
		m.stored = append(m.stored, m.pending...)
		clear(m.index)
		clear(m.pending)
		m.pending = m.pending[:0]
	}
	if len(m.stored) == 0 {
		return nil
	}
	last := make(map[netip.Addr]IPUser)
	for _, change := range m.stored {
		last[change.IP] = change
	}
	delta := make([]IPUser, 0, len(last))
	for _, change := range last {
		delta = append(delta, change)
	}
	slices.SortFunc(delta, func(a, b IPUser) int { return a.IP.Compare(b.IP) })
	if err := sink.Publish(ctx, delta); err != nil {
		return fmt.Errorf("publish IP-account delta: %w", err)
	}
	clear(m.stored)
	m.stored = m.stored[:0]
	return nil
}
