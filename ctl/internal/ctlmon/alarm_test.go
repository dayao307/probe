package ctlmon

import (
	"testing"
	"time"
)

func TestAlarmBook(t *testing.T) {
	b := NewAlarmBook()
	now := time.UnixMilli(1000)
	b.Raise(now, "disk_full:/", AlarmDiskFull, SevMajor, "", "91%")
	b.Raise(now, "disk_full:/", AlarmDiskFull, SevMajor, "", "92%")
	if len(b.Pending()) != 1 {
		t.Fatal("详情变化不应产生事件")
	}
	if a, ok := b.Get("disk_full:/"); !ok || a.Detail != "92%" || !a.Active || a.RaisedMS != 1000 {
		t.Fatalf("告警未更新: %+v", a)
	}
	b.Raise(now, "disk_full:/", AlarmDiskFull, SevCritical, "", "99%")
	b.Raise(now, "time_unsync", AlarmTimeUnsync, SevMajor, "", "x")
	if len(b.Pending()) != 3 || len(b.Active()) != 2 || b.Active()[0].ID != "disk_full:/" {
		t.Fatalf("级别变化未记录: %+v", b.Pending())
	}
	b.Clear(time.UnixMilli(2000), "disk_full:/")
	b.Clear(now, "missing")
	p := b.Pending()
	if last := p[len(p)-1]; last.Active || last.ClearedMS != 2000 {
		t.Fatalf("恢复事件错误: %+v", last)
	}
	if _, ok := b.Get("disk_full:/"); ok {
		t.Fatal("恢复后仍为活动")
	}
	b.Ack(2)
	if len(b.Pending()) != 2 {
		t.Fatal("Ack 未丢弃已发布事件")
	}
	b.Ack(100)
	for i := 0; i < maxPendingEvents+5; i++ {
		b.Clear(now, "time_unsync")
		b.Raise(now, "time_unsync", AlarmTimeUnsync, SevMajor, "", "x")
	}
	if len(b.Pending()) != maxPendingEvents || b.dropped == 0 {
		t.Fatalf("事件上限未生效: %d %d", len(b.Pending()), b.dropped)
	}
}

func TestAlarmRaiseEvent(t *testing.T) {
	b := NewAlarmBook()
	now := time.UnixMilli(1000)
	b.RaiseEvent(now, "r", AlarmProcessRestart, SevWarning, "dp0", "1")
	b.RaiseEvent(time.UnixMilli(2000), "r", AlarmProcessRestart, SevWarning, "dp0", "2")
	b.RaiseEvent(now, "r", AlarmProcessRestart, SevMajor, "dp0", "3")
	p := b.Pending()
	if len(p) != 3 || p[1].Detail != "2" || p[1].RaisedMS != 2000 || p[2].Severity != SevMajor {
		t.Fatalf("重复事件未逐次记录: %+v", p)
	}
}
