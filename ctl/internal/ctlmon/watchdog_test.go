package ctlmon

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var discard = slog.New(slog.NewJSONHandler(io.Discard, nil))

func fakeSystemctl(t *testing.T) (path, logFile string) {
	t.Helper()
	dir := t.TempDir()
	path, logFile = filepath.Join(dir, "systemctl"), filepath.Join(dir, "calls")
	writeFile(t, path, "#!/bin/sh\necho \"$@\" >> "+logFile+"\n")
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path, logFile
}

func readCalls(t *testing.T, path string) string {
	raw, _ := os.ReadFile(path)
	return string(raw)
}

func testThresholds() Thresholds {
	th := DefaultConfig().Thresholds
	th.StartGraceMS, th.RestartDelayMS = 1000, 0
	return th
}

func running(pid uint32, hb uint64) *Snapshot {
	return &Snapshot{PID: pid, Heartbeat: hb, State: StateRunning, Seq: hb * 2}
}

func TestWatchdogSystemd(t *testing.T) {
	ctl, calls := fakeSystemctl(t)
	w := newWatchdog(InstanceConfig{Name: "dp0", Unit: "probe-dp.service"}, testThresholds(), ctl, "", discard)
	w.pidAlive = func(uint32) bool { return true }
	ctx := context.Background()
	t0 := time.Unix(1000, 0)
	w.startedAt = t0
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	w.observe(ctx, at(0), nil)
	if w.status != StatusStarting {
		t.Fatalf("启动宽限内应为 starting: %s", w.status)
	}
	w.observe(ctx, at(500*time.Millisecond), running(10, 1))
	w.observe(ctx, at(time.Second), running(10, 2))
	if w.status != StatusUp || w.lastRecovery != 500*time.Millisecond {
		t.Fatalf("应恢复为 up: %s %v", w.status, w.lastRecovery)
	}
	w.observe(ctx, at(4*time.Second), running(10, 2))
	if w.status != StatusHang || !strings.Contains(readCalls(t, calls), "kill --signal=SIGABRT probe-dp.service") {
		t.Fatalf("挂死未发 SIGABRT: %s %q", w.status, readCalls(t, calls))
	}
	w.observe(ctx, at(5*time.Second), running(10, 2))
	w.observe(ctx, at(9500*time.Millisecond), running(10, 2))
	got := readCalls(t, calls)
	if strings.Count(got, "SIGABRT") != 1 || !strings.Contains(got, "reset-failed probe-dp.service") ||
		!strings.Contains(got, "restart probe-dp.service") {
		t.Fatalf("超过宽限未强制重启: %q", got)
	}
	w.observe(ctx, at(11*time.Second), running(11, 1))
	ev := w.drainEvents()
	if w.status != StatusUp || len(ev) != 1 || ev[0].OldPID != 10 || ev[0].NewPID != 11 ||
		!strings.Contains(ev[0].Reason, "forced restart") || w.lastRecovery != 7*time.Second || w.restarts != 1 {
		t.Fatalf("重启事件错误: %+v %+v", ev, w)
	}
	stalled := running(11, 2)
	stalled.StalledCores = 1
	w.observe(ctx, at(12*time.Second), stalled)
	stalled = running(11, 3)
	stalled.StalledCores = 1
	w.observe(ctx, at(14500*time.Millisecond), stalled)
	if w.status != StatusHang {
		t.Fatalf("持续卡死核应判挂死: %s", w.status)
	}
	stop := running(11, 4)
	stop.State = StateStop
	w.observe(ctx, at(15*time.Second), stop)
	if w.status != StatusDown {
		t.Fatalf("stopping 状态应为 down: %s", w.status)
	}
	w.systemctl = "/bin/false"
	w.runSystemctl(ctx, "restart", "x")
	if pidAlive(0) || !pidAlive(uint32(os.Getpid())) {
		t.Fatal("pidAlive 判断错误")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("等待超时")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestWatchdogExecRespawn(t *testing.T) {
	crash := filepath.Join(t.TempDir(), "crash")
	w := newWatchdog(InstanceConfig{Name: "dp0", Exec: []string{"/bin/sh", "-c", "echo boom; exit 3"}},
		testThresholds(), "/bin/true", crash, discard)
	ctx := context.Background()
	waitFor(t, func() bool { w.observe(ctx, time.Now(), nil); return w.starts >= 2 })
	logs, _ := filepath.Glob(filepath.Join(crash, "dp0-*.log"))
	if len(logs) == 0 {
		t.Fatal("未写崩溃日志")
	}
	raw, _ := os.ReadFile(logs[0])
	if !strings.Contains(string(raw), "exit status 3") || !strings.Contains(string(raw), "boom") {
		t.Fatalf("崩溃日志内容错误: %s", raw)
	}
	w.stop()
	for i := 0; i < maxCrashLogs+5; i++ {
		writeFile(t, filepath.Join(crash, "dp0-"+time.Unix(int64(i), 0).Format("150405")+".log"), "x")
	}
	pruneCrashLogs(crash, "dp0-")
	if logs, _ = filepath.Glob(filepath.Join(crash, "dp0-*.log")); len(logs) != maxCrashLogs {
		t.Fatalf("崩溃日志未裁剪: %d", len(logs))
	}

	bad := newWatchdog(InstanceConfig{Name: "dp1", Exec: []string{"/nonexistent/dp"}}, testThresholds(), "/bin/true", "", discard)
	bad.observe(ctx, time.Now(), nil)
	if !strings.HasPrefix(bad.lastExit, "start failed") || bad.child != nil {
		t.Fatalf("启动失败未记录: %q", bad.lastExit)
	}
}

func TestWatchdogExecHang(t *testing.T) {
	th := testThresholds()
	th.StartGraceMS = 0
	w := newWatchdog(InstanceConfig{Name: "dp0", Exec: []string{"/bin/sleep", "30"}}, th, "/bin/true",
		t.TempDir(), discard)
	ctx := context.Background()
	t0 := time.Now()
	w.observe(ctx, t0, nil)
	pid := uint32(w.child.cmd.Process.Pid)
	w.observe(ctx, t0.Add(100*time.Millisecond), running(pid, 1))
	if w.status != StatusUp {
		t.Fatalf("子进程应为 up: %s", w.status)
	}
	w.observe(ctx, t0.Add(3*time.Second), running(pid, 1))
	if w.status != StatusHang {
		t.Fatalf("应判挂死: %s", w.status)
	}
	<-w.child.done
	w.observe(ctx, t0.Add(3100*time.Millisecond), nil)
	if !strings.Contains(w.lastExit, "signal") || w.starts != 2 {
		t.Fatalf("SIGABRT 后未重启: %q starts=%d", w.lastExit, w.starts)
	}
	w.stop()

	ign := newWatchdog(InstanceConfig{Name: "dp1", Exec: []string{"/bin/sh", "-c", "trap '' ABRT; sleep 30"}},
		th, "/bin/true", "", discard)
	ign.observe(ctx, t0, nil)
	pid = uint32(ign.child.cmd.Process.Pid)
	ign.observe(ctx, t0.Add(100*time.Millisecond), running(pid, 1))
	ign.observe(ctx, t0.Add(3*time.Second), running(pid, 1))
	ign.observe(ctx, t0.Add(9*time.Second), running(pid, 1))
	select {
	case <-ign.child.done:
	case <-time.After(5 * time.Second):
		t.Fatal("忽略 SIGABRT 的子进程未被 SIGKILL")
	}
	ign.stop()
	if exitReason(nil, nil) != "unknown" || !strings.Contains(exitReason(nil, io.EOF), "wait failed") {
		t.Fatal("exitReason 兜底错误")
	}
}

func TestTailBuffer(t *testing.T) {
	var b tailBuffer
	_, _ = b.Write([]byte(strings.Repeat("a", crashTail)))
	_, _ = b.Write([]byte("end"))
	if s := b.String(); len(s) != crashTail || !strings.HasSuffix(s, "end") {
		t.Fatalf("尾部缓冲错误: %d", len(s))
	}
}

func TestWatchdogExecStartupHang(t *testing.T) {
	w := newWatchdog(InstanceConfig{Name: "dp0", Exec: []string{"/bin/sleep", "30"}}, testThresholds(),
		"/bin/true", t.TempDir(), discard)
	defer w.stop()
	ctx := context.Background()
	t0 := time.Now()
	w.observe(ctx, t0, nil)
	w.observe(ctx, t0.Add(2*time.Second), nil)
	if !w.abortedAt.IsZero() {
		t.Fatal("down_grace 内不应中止")
	}
	w.observe(ctx, t0.Add(6*time.Second), nil)
	select {
	case <-w.child.done:
	case <-time.After(5 * time.Second):
		t.Fatal("从未发布快照的子进程未被中止")
	}
	w.observe(ctx, t0.Add(6100*time.Millisecond), nil)
	if w.starts != 2 || !w.abortedAt.IsZero() {
		t.Fatalf("中止后未重新拉起: starts=%d", w.starts)
	}
	w.observe(ctx, t0.Add(6200*time.Millisecond), nil)
	if !w.abortedAt.IsZero() {
		t.Fatal("新拉起的子进程不应立即被中止")
	}
}

func TestPruneCrashLogsPrefix(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < maxCrashLogs+3; i++ {
		writeFile(t, filepath.Join(dir, "dp0-backup-"+strconv.Itoa(i)+".log"), "x")
	}
	writeFile(t, filepath.Join(dir, "dp0-123.log"), "x")
	pruneCrashLogs(dir, "dp0-")
	if _, err := os.Stat(filepath.Join(dir, "dp0-123.log")); err != nil {
		t.Fatal("同前缀其他实例的日志挤掉了本实例日志")
	}
	if logs, _ := filepath.Glob(filepath.Join(dir, "dp0-backup-*.log")); len(logs) != maxCrashLogs+3 {
		t.Fatalf("误删其他实例日志: %d", len(logs))
	}
}
