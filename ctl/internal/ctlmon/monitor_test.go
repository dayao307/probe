package ctlmon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// redisHandler 模拟 MULTI/EXEC 排队与 probe-xdr-up 汇总。
func redisHandler(summary *string, fail *string) func([]string) string {
	var mu sync.Mutex
	inMulti := false
	return func(c []string) string {
		mu.Lock()
		defer mu.Unlock()
		if *fail != "" && c[0] == *fail {
			return "-ERR injected\r\n"
		}
		switch {
		case c[0] == "MULTI":
			inMulti = true
			return "+OK\r\n"
		case c[0] == "EXEC":
			inMulti = false
			if *fail == "EXEC-NIL" {
				return "*-1\r\n"
			}
			return "*0\r\n"
		case inMulti:
			return "+QUEUED\r\n"
		case c[0] == "HMGET":
			return *summary
		}
		return ":1\r\n"
	}
}

func bulk(vals ...string) string {
	s := fmt.Sprintf("*%d\r\n", len(vals))
	for _, v := range vals {
		if v == "" {
			s += "$-1\r\n"
		} else {
			s += fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)
		}
	}
	return s
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func TestMonitorCycle(t *testing.T) {
	ctl, calls := fakeSystemctl(t)
	t0 := time.Unix(1_800_000_000, 0)
	summary := bulk("", "", "", "")
	fail := ""
	rds := newFakeRedis(t, redisHandler(&summary, &fail))
	raw := fmt.Sprintf(`{"instances":[{"name":"dp0","stats_shm":"/dev/shm/x","unit":"probe-dp.service"}],
		"redis":{"addr":%q,"series_len":5},"systemctl":%q,"disk_paths":[%q],"license_expires":%q,
		"thresholds":{"stale_ms":2000,"start_grace_ms":1000,"restart_delay_ms":0,"down_grace_ms":5000,
		"process_alarm_ms":3000,"restart_hold_s":2,"link_idle_s":1,"loss_ratio":0.001,"loss_min_packets":100,
		"loss_window_s":1,"disk_high":0.9,"disk_low":0.85,"output_stall_s":1,"time_check":true,
		"time_max_error_ms":500,"license_warn_days":30}}`,
		rds.ln.Addr().String(), ctl, t.TempDir(), t0.Add(10*24*time.Hour).Format("2006-01-02"))
	cfg, err := ParseConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	m := New(cfg, "", discard)
	clock := &fakeClock{t: t0}
	m.now = clock.now
	var cur *Snapshot
	m.read = func(string) (*Snapshot, error) {
		if cur == nil {
			return nil, ErrNoSnapshot
		}
		return cur, nil
	}
	m.host.Adjtimex = func(tx *unix.Timex) (int, error) { tx.Status = staUnsync; return 0, nil }
	m.start = t0
	in := m.insts[0]
	in.wd.pidAlive = func(uint32) bool { return true }
	in.wd.startedAt = t0
	ctx := context.Background()
	snap := func(pid uint32, hb, pkts, drops, rx0 uint64) *Snapshot {
		s := sampleSnap()
		s.PID, s.Heartbeat, s.Seq, s.Packets, s.Drops, s.RingFull = pid, hb, hb*2, pkts, drops, 0
		s.Ports = []PortSnap{{IPackets: rx0, IBytes: rx0 * 64}, {}}
		s.Cores[1].Stalled = false
		s.StalledCores = 0
		return s
	}
	step := func(d time.Duration, s *Snapshot) {
		clock.t = t0.Add(d)
		cur = s
		m.watchOnce(ctx)
		m.collect(ctx)
	}
	step(0, snap(10, 1, 0, 0, 0))
	step(time.Second, snap(10, 2, 1000, 0, 1000))
	if in.wd.status != StatusUp || in.rates.PPS != 1000 || in.rates.PortBPS[0] != 512000 {
		t.Fatalf("速率错误: %s %+v", in.wd.status, in.rates)
	}
	summary = bulk("0", fmt.Sprint(t0.Unix()+1), "3", "connection refused")
	step(2*time.Second, snap(10, 3, 2000, 100, 2000))
	for _, id := range []string{"packet_loss:dp0", "link_down:dp0:1", AlarmTimeUnsync, AlarmLicense, AlarmOutputDown} {
		if _, ok := m.book.Get(id); !ok {
			t.Fatalf("缺少告警 %s: %+v", id, m.book.Active())
		}
	}
	if _, ok := m.book.Get("link_down:dp0:0"); ok {
		t.Fatal("有流量的端口不应告警")
	}
	if a, _ := m.book.Get(AlarmLicense); a.Severity != SevWarning {
		t.Fatalf("许可临期应为 warning: %+v", a)
	}
	for _, key := range []string{"probe:dp:dp0:stats", "probe:dp:dp0:ports", "probe:dp:dp0:cores",
		"probe:dp:dp0:series", "probe:device:status", "probe:device:processes", "probe:alarm:active", "probe:alarm:events"} {
		found := rds.has("HSET", key) || rds.has("LPUSH", key)
		if !found {
			t.Fatalf("未写 Redis 键 %s", key)
		}
	}
	if len(m.book.Pending()) != 0 || !m.redisUp {
		t.Fatal("发布成功后事件应被确认")
	}
	summary = bulk(fmt.Sprint(t0.Unix()+3), fmt.Sprint(t0.Unix()+1), "0", "")
	step(3*time.Second, snap(10, 4, 3000, 100, 3000))
	if _, ok := m.book.Get(AlarmOutputDown); ok {
		t.Fatal("上传恢复后输出告警应清除")
	}
	if _, ok := m.book.Get("packet_loss:dp0"); ok {
		t.Fatal("丢包恢复后应清除")
	}

	step(4*time.Second, nil)
	step(6*time.Second, nil)
	if _, ok := m.book.Get("process_down:dp0"); ok {
		t.Fatal("process_alarm_ms 内不应告警")
	}
	step(7500*time.Millisecond, nil)
	if a, ok := m.book.Get("process_down:dp0"); !ok || a.Severity != SevCritical {
		t.Fatal("进程停止未告警")
	}
	step(9500*time.Millisecond, nil)
	if !strings.Contains(readCalls(t, calls), "restart probe-dp.service") {
		t.Fatal("未通过 systemctl 拉起")
	}
	step(10*time.Second, snap(11, 1, 0, 0, 0))
	if _, ok := m.book.Get("process_down:dp0"); ok {
		t.Fatal("恢复后 process_down 应清除")
	}
	if _, ok := m.book.Get("process_restart:dp0"); !ok {
		t.Fatal("缺少重启告警")
	}
	step(12*time.Second, snap(11, 2, 0, 0, 0))
	if _, ok := m.book.Get("process_restart:dp0"); ok {
		t.Fatal("restart_hold_s 后重启告警应清除")
	}

	body := renderMetrics(m.view)
	for _, want := range []string{`probe_dp_up{instance="dp0"} 1`, `probe_dp_restarts_total{instance="dp0"} 1`,
		`probe_dp_port_rx_packets_total{instance="dp0",port="0"} 0`, `probe_alarm_active{id="time_unsync"`,
		`probe_host_time_synced 0`, `probe_ctl_redis_up 1`, `probe_dp_core_stalled{instance="dp0",lcore="2",role="detect"} 0`} {
		if !strings.Contains(body, want) {
			t.Fatalf("指标缺少 %q:\n%s", want, body)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# TYPE ") && strings.Count(body, line+"\n") != 1 {
			t.Fatalf("指标族重复: %s", line)
		}
	}
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()
	for path, want := range map[string]string{"/metrics": "probe_dp_up", "/healthz": `"dp0":"up"`} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s 缺少 %q: %s", path, want, b)
		}
	}

	fail = "HSET"
	step(13*time.Second, snap(11, 3, 0, 0, 0))
	fail = "EXEC-NIL"
	step(14*time.Second, snap(11, 4, 0, 0, 0))
	if m.redisUp || m.redisErrors != 2 {
		t.Fatalf("Redis 错误未计数: %v %d", m.redisUp, m.redisErrors)
	}
	fail = ""
	step(15*time.Second, snap(11, 5, 0, 0, 0))
	if !m.redisUp {
		t.Fatal("Redis 恢复后应为 up")
	}
}

func TestHostAlarms(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LicenseExpires = "2020-01-01"
	cfg.licenseAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	m := &Monitor{cfg: cfg, book: NewAlarmBook()}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.hostAlarms(now, HostStats{TimeSynced: true, Disks: []DiskStat{{Path: "/", Total: 100, Avail: 5}, {Path: "/x", Error: "e"}}})
	if a, ok := m.book.Get("disk_full:/"); !ok || a.Type != AlarmDiskFull {
		t.Fatal("磁盘满未告警")
	}
	if a, _ := m.book.Get(AlarmLicense); a.Severity != SevCritical {
		t.Fatal("许可过期应为 critical")
	}
	m.hostAlarms(now, HostStats{TimeSynced: true, Disks: []DiskStat{{Path: "/", Total: 100, Avail: 12}}})
	if _, ok := m.book.Get("disk_full:/"); !ok {
		t.Fatal("回差区间内不应清除")
	}
	m.cfg.licenseAt = now.Add(365 * 24 * time.Hour)
	m.hostAlarms(now, HostStats{TimeSynced: true, Disks: []DiskStat{{Path: "/", Total: 100, Avail: 50}}})
	if len(m.book.Active()) != 0 {
		t.Fatalf("应全部恢复: %+v", m.book.Active())
	}
	m.hostAlarms(now, HostStats{TimeSynced: true, TimeMaxErrUS: 600000})
	if _, ok := m.book.Get(AlarmTimeUnsync); !ok {
		t.Fatal("最大误差超限未告警")
	}
}

func listenNotify(t *testing.T, addr string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestSDNotify(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := sdNotify("READY=1"); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("probe-ctlmon-test-%d", os.Getpid())
	conn := listenNotify(t, "\x00"+name)
	t.Setenv("NOTIFY_SOCKET", "@"+name)
	if err := sdNotify("WATCHDOG=1"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := conn.Read(buf); string(buf[:n]) != "WATCHDOG=1" {
		t.Fatalf("抽象套接字通知错误: %q", buf[:n])
	}
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "missing"))
	if err := sdNotify("READY=1"); err == nil {
		t.Fatal("不存在的套接字未报错")
	}
}

func TestMonitorRun(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "notify")
	conn := listenNotify(t, sock)
	t.Setenv("NOTIFY_SOCKET", sock)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg, err := ParseConfig([]byte(`{"instances":[{"name":"dp0","stats_shm":"/nonexistent/dp-stats","unit":"probe-dp.service"}],
		"metrics_listen":"` + busy.Addr().String() + `","systemctl":"/bin/true","redis":{"addr":"127.0.0.1:1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := New(cfg, "", discard).Run(context.Background()); err == nil {
		t.Fatal("监听地址占用未报错")
	}
	cfg.MetricsListen = "127.0.0.1:0"
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := New(cfg, "", discard).Run(ctx); err != nil {
		t.Fatal(err)
	}
	var got []string
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	for len(got) < 2 {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		got = append(got, string(buf[:n]))
	}
	if strings.Join(got, ",") != "READY=1,WATCHDOG=1" {
		t.Fatalf("systemd 通知错误: %v", got)
	}
}

func TestLinkAlarmsRemovedPort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Instances = []InstanceConfig{{Name: "dp0", StatsSHM: "/dev/shm/x", Unit: "u.service"}}
	m := New(cfg, "", discard)
	in := m.insts[0]
	in.wd.status = StatusUp
	t0 := time.Unix(1000, 0)
	in.snap = &Snapshot{PID: 1, Ports: []PortSnap{{}, {}}}
	m.linkAlarms(t0, in)
	m.linkAlarms(t0.Add(time.Duration(cfg.Thresholds.LinkIdleS)*time.Second), in)
	if len(m.book.Active()) != 2 {
		t.Fatalf("两口均应告警: %+v", m.book.Active())
	}
	in.snap = &Snapshot{PID: 1, Ports: []PortSnap{{}}}
	m.linkAlarms(t0.Add(time.Duration(cfg.Thresholds.LinkIdleS+1)*time.Second), in)
	if _, ok := m.book.Get("link_down:dp0:1"); ok {
		t.Fatal("已移除端口的告警未恢复")
	}
}
