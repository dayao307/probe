// author : devin_ai

package ctlmon

import (
	"sort"
	"time"
)

// 设备告警类型（UI-SYS-06）/ Device alarm types (UI-SYS-06).
const (
	AlarmLinkDown       = "link_down"
	AlarmPacketLoss     = "packet_loss"
	AlarmDiskFull       = "disk_full"
	AlarmOutputDown     = "output_down"
	AlarmProcessRestart = "process_restart"
	AlarmProcessDown    = "process_down"
	AlarmTimeUnsync     = "time_unsync"
	AlarmLicense        = "license_expiry"
)

// 告警级别 / Alarm severities.
const (
	SevCritical = "critical"
	SevMajor    = "major"
	SevWarning  = "warning"
)

// Alarm 为一条设备告警；Active 为假表示已恢复。
// Alarm is one device alarm; Active false means it has cleared.
type Alarm struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	Instance  string `json:"instance,omitempty"`
	Detail    string `json:"detail"`
	Active    bool   `json:"active"`
	RaisedMS  int64  `json:"raised_ms"`
	ClearedMS int64  `json:"cleared_ms,omitempty"`
}

const maxPendingEvents = 1000

// AlarmBook 维护活动告警，并记录产生/恢复/级别变化事件，供发布到 Redis。
// AlarmBook tracks active alarms and records raise/clear/severity-change events for Redis.
type AlarmBook struct {
	active  map[string]*Alarm
	pending []Alarm
	dropped uint64
}

// NewAlarmBook 创建空告警簿。
// NewAlarmBook creates an empty alarm book.
func NewAlarmBook() *AlarmBook {
	return &AlarmBook{active: map[string]*Alarm{}}
}

// Raise 产生或更新告警；首次产生或级别变化时记录事件，仅详情变化时只更新。
// Raise creates or updates an alarm; an event is recorded on first raise or severity change.
func (b *AlarmBook) Raise(now time.Time, id, typ, severity, instance, detail string) {
	if a, ok := b.active[id]; ok {
		changed := a.Severity != severity
		a.Severity, a.Detail = severity, detail
		if changed {
			b.record(*a)
		}
		return
	}
	a := &Alarm{ID: id, Type: typ, Severity: severity, Instance: instance, Detail: detail, Active: true,
		RaisedMS: now.UnixMilli()}
	b.active[id] = a
	b.record(*a)
}

// RaiseEvent 同 Raise，但告警已活动时也记录一次事件（用于每次发生都需留痕的重复事件，如进程重启）。
// RaiseEvent is Raise, but also records an event when the alarm is already active (repeated occurrences).
func (b *AlarmBook) RaiseEvent(now time.Time, id, typ, severity, instance, detail string) {
	a, ok := b.active[id]
	repeat := ok && a.Severity == severity
	b.Raise(now, id, typ, severity, instance, detail)
	if repeat {
		ev := *a
		ev.RaisedMS = now.UnixMilli()
		b.record(ev)
	}
}

// Clear 恢复告警（不存在时无操作）。
// Clear resolves an alarm (no-op if absent).
func (b *AlarmBook) Clear(now time.Time, id string) {
	a, ok := b.active[id]
	if !ok {
		return
	}
	delete(b.active, id)
	a.Active, a.ClearedMS = false, now.UnixMilli()
	b.record(*a)
}

// Get 返回活动告警。
// Get returns an active alarm.
func (b *AlarmBook) Get(id string) (Alarm, bool) {
	a, ok := b.active[id]
	if !ok {
		return Alarm{}, false
	}
	return *a, true
}

func (b *AlarmBook) record(a Alarm) {
	if len(b.pending) >= maxPendingEvents {
		b.pending = b.pending[1:]
		b.dropped++
	}
	b.pending = append(b.pending, a)
}

// Active 按 ID 排序返回活动告警。
// Active returns active alarms sorted by ID.
func (b *AlarmBook) Active() []Alarm {
	out := make([]Alarm, 0, len(b.active))
	for _, a := range b.active {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Pending 返回尚未成功发布的事件。
// Pending returns events not yet published.
func (b *AlarmBook) Pending() []Alarm {
	return append([]Alarm(nil), b.pending...)
}

// Ack 丢弃前 n 条已发布事件。
// Ack drops the first n published events.
func (b *AlarmBook) Ack(n int) {
	if n > len(b.pending) {
		n = len(b.pending)
	}
	b.pending = b.pending[n:]
}
