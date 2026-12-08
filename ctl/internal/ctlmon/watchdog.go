// author : devin_ai

package ctlmon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// 进程状态 / Process status.
const (
	StatusUp       = "up"
	StatusStarting = "starting"
	StatusDown     = "down"
	StatusHang     = "hang"
)

const (
	crashTail     = 64 << 10
	maxCrashLogs  = 50
	stopTimeout   = 10 * time.Second
	systemctlTO   = 5 * time.Second
	childKillWait = 5 * time.Second
)

// RestartEvent 为一次观察到的数据面重启。
// RestartEvent is one observed data-plane restart.
type RestartEvent struct {
	At     time.Time
	Reason string
	OldPID uint32
	NewPID uint32
}

// tailBuffer 只保留最后 crashTail 字节输出，供崩溃日志使用。
// tailBuffer keeps the last crashTail bytes of child output for crash logs.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > crashTail {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-crashTail:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

type child struct {
	cmd     *exec.Cmd
	started time.Time
	done    chan struct{}
	output  *tailBuffer
	err     error
}

// watchdog 监视一个数据面实例：exec 模式由 probe-ctl 拉起并重启子进程；systemd 模式依赖
// Restart=always，挂死时发 SIGABRT 留 core，超过宽限仍未恢复则 systemctl restart。
// watchdog supervises one data-plane instance: in exec mode probe-ctl spawns and restarts the
// child; in systemd mode it relies on Restart=always, sends SIGABRT on a hang to keep a core dump,
// and runs systemctl restart if recovery exceeds the grace period.
type watchdog struct {
	cfg       InstanceConfig
	th        Thresholds
	systemctl string
	crashDir  string
	log       *slog.Logger
	pidAlive  func(uint32) bool

	child     *child
	respawnAt time.Time
	lastExit  string
	starts    uint64

	pid          uint32
	heartbeat    uint64
	lastChange   time.Time
	stalledSince time.Time
	startedAt    time.Time
	failedAt     time.Time
	abortedAt    time.Time
	forcedAt     time.Time

	status       string
	restarts     uint64
	lastRecovery time.Duration
	events       []RestartEvent
}

func newWatchdog(cfg InstanceConfig, th Thresholds, systemctl, crashDir string, log *slog.Logger) *watchdog {
	return &watchdog{cfg: cfg, th: th, systemctl: systemctl, crashDir: crashDir, log: log,
		pidAlive: pidAlive, status: StatusStarting}
}

func pidAlive(pid uint32) bool {
	if pid == 0 {
		return false
	}
	err := unix.Kill(int(pid), 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func (w *watchdog) execMode() bool { return len(w.cfg.Exec) > 0 }

// spawn 启动 exec 模式子进程。
// spawn starts the exec-mode child.
func (w *watchdog) spawn(now time.Time) {
	out := &tailBuffer{}
	cmd := exec.Command(w.cfg.Exec[0], w.cfg.Exec[1:]...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c := &child{cmd: cmd, started: now, done: make(chan struct{}), output: out}
	if err := cmd.Start(); err != nil {
		w.log.Error("start data plane failed", "instance", w.cfg.Name, "error", err)
		w.lastExit = "start failed: " + err.Error()
		w.respawnAt = now.Add(w.th.restartDelay())
		return
	}
	go func() {
		c.err = cmd.Wait()
		close(c.done)
	}()
	w.child, w.startedAt, w.abortedAt = c, now, time.Time{}
	w.starts++
	w.log.Info("data plane started", "instance", w.cfg.Name, "pid", cmd.Process.Pid)
}

func (w *watchdog) reapChild(now time.Time) {
	c := w.child
	if c == nil {
		return
	}
	select {
	case <-c.done:
	default:
		return
	}
	w.child = nil
	reason := exitReason(c.cmd.ProcessState, c.err)
	w.lastExit = reason
	if w.failedAt.IsZero() {
		w.failedAt = now
	}
	w.respawnAt = now.Add(w.th.restartDelay())
	w.log.Warn("data plane exited", "instance", w.cfg.Name, "pid", c.cmd.Process.Pid, "reason", reason)
	w.writeCrashLog(now, c, reason)
}

func exitReason(ps *os.ProcessState, err error) string {
	if ps == nil {
		if err != nil {
			return "wait failed: " + err.Error()
		}
		return "unknown"
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		r := "signal " + ws.Signal().String()
		if ws.CoreDump() {
			r += " (core dumped)"
		}
		return r
	}
	return fmt.Sprintf("exit status %d", ps.ExitCode())
}

func (w *watchdog) writeCrashLog(now time.Time, c *child, reason string) {
	if w.crashDir == "" {
		return
	}
	if err := os.MkdirAll(w.crashDir, 0o700); err != nil {
		w.log.Warn("create crash dir failed", "error", err)
		return
	}
	header, _ := json.Marshal(map[string]any{
		"instance": w.cfg.Name, "pid": c.cmd.Process.Pid, "reason": reason,
		"started_ms": c.started.UnixMilli(), "exited_ms": now.UnixMilli(), "argv": w.cfg.Exec,
	})
	name := filepath.Join(w.crashDir, fmt.Sprintf("%s-%d.log", w.cfg.Name, now.UnixMilli()))
	body := append(append(header, '\n'), c.output.String()...)
	if err := os.WriteFile(name, body, 0o600); err != nil {
		w.log.Warn("write crash log failed", "error", err)
		return
	}
	pruneCrashLogs(w.crashDir, w.cfg.Name+"-")
}

func pruneCrashLogs(dir, prefix string) {
	all, _ := filepath.Glob(filepath.Join(dir, prefix+"*.log"))
	var matches []string
	for _, m := range all {
		ts := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), prefix), ".log")
		if _, err := strconv.ParseInt(ts, 10, 64); err == nil {
			matches = append(matches, m)
		}
	}
	if len(matches) <= maxCrashLogs {
		return
	}
	sort.Strings(matches)
	for _, m := range matches[:len(matches)-maxCrashLogs] {
		_ = os.Remove(m)
	}
}

// observe 依据一次快照读取结果推进状态机，必要时执行重启动作。
// observe advances the state machine from one snapshot read and takes restart actions if needed.
func (w *watchdog) observe(ctx context.Context, now time.Time, snap *Snapshot) {
	if w.execMode() {
		w.reapChild(now)
		if w.child == nil && !now.Before(w.respawnAt) && ctx.Err() == nil {
			w.spawn(now)
		}
	}
	if snap != nil && (snap.Heartbeat != w.heartbeat || snap.PID != w.pid) {
		if w.pid != 0 && snap.PID != w.pid {
			reason := w.lastExit
			if reason == "" {
				reason = "pid changed"
			}
			w.restarts++
			ev := RestartEvent{At: now, Reason: reason, OldPID: w.pid, NewPID: snap.PID}
			w.events = append(w.events, ev)
			w.lastExit = ""
			w.log.Warn("data plane restart observed", "instance", w.cfg.Name, "old_pid", ev.OldPID,
				"new_pid", ev.NewPID, "reason", reason)
		}
		w.heartbeat, w.pid, w.lastChange = snap.Heartbeat, snap.PID, now
	}
	healthy, hung := w.evaluate(now, snap)
	if healthy {
		if !w.failedAt.IsZero() {
			w.lastRecovery = now.Sub(w.failedAt)
			w.log.Info("data plane recovered", "instance", w.cfg.Name, "pid", w.pid,
				"recovery_ms", w.lastRecovery.Milliseconds())
		}
		w.failedAt, w.abortedAt, w.status = time.Time{}, time.Time{}, StatusUp
		return
	}
	if w.failedAt.IsZero() {
		w.failedAt = now
	}
	w.status = StatusDown
	if hung {
		w.status = StatusHang
	}
	if !w.startedAt.IsZero() && now.Sub(w.startedAt) < w.th.startGrace() && !hung {
		w.status = StatusStarting
		return
	}
	if hung && now.Sub(w.startedAt) >= w.th.startGrace() {
		w.handleHang(ctx, now)
	} else if w.execMode() && w.child != nil && now.Sub(w.failedAt) >= w.th.downGrace() &&
		now.Sub(w.startedAt) >= w.th.downGrace() {
		// 子进程存活但始终未发布健康快照（如启动即挂死）：同样中止后由 reap 重新拉起。
		w.handleHang(ctx, now)
	}
	if !w.execMode() && now.Sub(w.failedAt) >= w.th.downGrace() && now.Sub(w.forcedAt) >= w.th.downGrace() {
		w.forcedAt, w.startedAt = now, now
		w.lastExit = "forced restart after " + w.status
		w.runSystemctl(ctx, "reset-failed", w.cfg.Unit)
		w.runSystemctl(ctx, "restart", w.cfg.Unit)
	}
}

// evaluate 判定健康与挂死：心跳 stale_ms 内有变化、状态 running、进程存活、且无持续卡死核。
// evaluate decides health/hang: heartbeat changed within stale_ms, state running, process alive,
// and no core stalled for longer than stale_ms.
func (w *watchdog) evaluate(now time.Time, snap *Snapshot) (healthy, hung bool) {
	if snap == nil || snap.State != StateRunning || !w.pidAlive(snap.PID) {
		return false, false
	}
	if w.execMode() && (w.child == nil || uint32(w.child.cmd.Process.Pid) != snap.PID) {
		return false, false
	}
	if snap.StalledCores == 0 {
		w.stalledSince = time.Time{}
	} else if w.stalledSince.IsZero() {
		w.stalledSince = now
	}
	stale := now.Sub(w.lastChange) > w.th.stale()
	stalled := !w.stalledSince.IsZero() && now.Sub(w.stalledSince) > w.th.stale()
	if stale || stalled {
		return false, true
	}
	return true, false
}

func (w *watchdog) handleHang(ctx context.Context, now time.Time) {
	if w.abortedAt.IsZero() {
		w.abortedAt = now
		w.lastExit = "hang (heartbeat stale or core stalled)"
		w.log.Error("data plane hang detected, sending SIGABRT", "instance", w.cfg.Name, "pid", w.pid)
		if w.execMode() {
			if w.child != nil {
				_ = w.child.cmd.Process.Signal(syscall.SIGABRT)
			}
		} else {
			w.runSystemctl(ctx, "kill", "--signal=SIGABRT", w.cfg.Unit)
		}
		return
	}
	if w.execMode() && w.child != nil && now.Sub(w.abortedAt) > childKillWait {
		_ = syscall.Kill(-w.child.cmd.Process.Pid, syscall.SIGKILL)
	}
}

func (w *watchdog) runSystemctl(ctx context.Context, args ...string) {
	cctx, cancel := context.WithTimeout(ctx, systemctlTO)
	defer cancel()
	out, err := exec.CommandContext(cctx, w.systemctl, args...).CombinedOutput()
	if err != nil {
		w.log.Error("systemctl failed", "args", strings.Join(args, " "), "error", err,
			"output", strings.TrimSpace(string(out)))
		return
	}
	w.log.Info("systemctl done", "args", strings.Join(args, " "))
}

// drainEvents 取出新的重启事件。
// drainEvents returns and clears new restart events.
func (w *watchdog) drainEvents() []RestartEvent {
	ev := w.events
	w.events = nil
	return ev
}

// stop 在退出时优雅停止 exec 模式子进程（SIGTERM，超时后 SIGKILL 进程组）。
// stop gracefully stops the exec-mode child on shutdown (SIGTERM, then SIGKILL the group).
func (w *watchdog) stop() {
	c := w.child
	if c == nil {
		return
	}
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(stopTimeout):
		_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
		<-c.done
	}
	w.child = nil
}
