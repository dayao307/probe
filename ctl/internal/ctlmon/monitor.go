// author : devin_ai

package ctlmon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	watchPeriod   = 200 * time.Millisecond
	redisTimeout  = 2 * time.Second
	maxAlarmEvent = 1000
	shutdownTO    = 5 * time.Second
)

type rates struct {
	PPS     float64   `json:"pps"`
	PortPPS []float64 `json:"port_pps"`
	PortBPS []float64 `json:"port_bps"`
	CorePPS []float64 `json:"core_pps"`
}

type instState struct {
	cfg     InstanceConfig
	wd      *watchdog
	snap    *Snapshot
	snapErr string

	prev       *Snapshot
	prevAt     time.Time
	rates      rates
	lossBase   *Snapshot
	lossBaseAt time.Time
	rxPID      uint32
	rxLast     []uint64
	rxChange   []time.Time
	restartEnd time.Time
}

type instView struct {
	Name         string
	Status       string
	Snap         *Snapshot
	Rates        rates
	Restarts     uint64
	LastRecovery time.Duration
	HeartbeatAge time.Duration
}

type view struct {
	insts       []instView
	host        HostStats
	alarms      []Alarm
	redisOn     bool
	redisUp     bool
	redisErrors uint64
	alarmDrops  uint64
}

// Monitor 为 probe-ctl monitor 守护循环：200 ms 看门狗，每 interval_ms 采集统计、评估告警并写 Redis。
// Monitor is the probe-ctl monitor loop: a 200 ms watchdog plus, every interval_ms, stats
// collection, alarm evaluation and Redis publishing.
type Monitor struct {
	cfg   Config
	log   *slog.Logger
	redis *Redis
	host  *HostSampler
	book  *AlarmBook
	insts []*instState
	now   func() time.Time
	read  func(string) (*Snapshot, error)
	start time.Time

	redisUp     bool
	redisErrors uint64

	mu   sync.Mutex
	view view
}

// New 创建监视器；redisPassword 来自环境变量。
// New creates a monitor; redisPassword comes from the environment.
func New(cfg Config, redisPassword string, log *slog.Logger) *Monitor {
	m := &Monitor{cfg: cfg, log: log, host: NewHostSampler(cfg.DataplaneCPUs), book: NewAlarmBook(),
		now: time.Now, read: ReadSHM}
	if cfg.Redis.Addr != "" {
		m.redis = NewRedis(cfg.Redis.Addr, redisPassword, cfg.Redis.DB, cfg.Redis.TLS, redisTimeout)
	}
	for _, in := range cfg.Instances {
		m.insts = append(m.insts, &instState{cfg: in,
			wd: newWatchdog(in, cfg.Thresholds, cfg.Systemctl, cfg.CrashDir, log)})
	}
	return m
}

// Run 运行到 ctx 取消；exec 模式子进程在退出时被优雅停止。
// Run runs until ctx is cancelled; exec-mode children are stopped gracefully on exit.
func (m *Monitor) Run(ctx context.Context) error {
	var srv *http.Server
	if m.cfg.MetricsListen != "" {
		ln, err := net.Listen("tcp", m.cfg.MetricsListen)
		if err != nil {
			return fmt.Errorf("listen metrics: %w", err)
		}
		srv = &http.Server{Handler: m.Handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				m.log.Error("metrics server stopped", "error", err)
			}
		}()
		m.log.Info("metrics listening", "addr", ln.Addr().String())
	}
	// exec 模式子进程继承 probe-ctl 的 RLIMIT_CORE；放开软上限以保留 core dump（DP-REL-02）。
	var lim unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_CORE, &lim) == nil && lim.Cur < lim.Max {
		lim.Cur = lim.Max
		_ = unix.Setrlimit(unix.RLIMIT_CORE, &lim)
	}
	m.start = m.now()
	for _, in := range m.insts {
		if !in.wd.execMode() {
			in.wd.startedAt = m.start
		}
	}
	_ = sdNotify("READY=1")
	ticker := time.NewTicker(watchPeriod)
	defer ticker.Stop()
	next := m.start
	for {
		m.watchOnce(ctx)
		if now := m.now(); !now.Before(next) {
			m.collect(ctx)
			next = now.Add(ms(m.cfg.IntervalMS))
		}
		_ = sdNotify("WATCHDOG=1")
		select {
		case <-ctx.Done():
			for _, in := range m.insts {
				in.wd.stop()
			}
			if srv != nil {
				sctx, cancel := context.WithTimeout(context.Background(), shutdownTO)
				_ = srv.Shutdown(sctx)
				cancel()
			}
			if m.redis != nil {
				_ = m.redis.Close()
			}
			return nil
		case <-ticker.C:
		}
	}
}

func (m *Monitor) watchOnce(ctx context.Context) {
	now := m.now()
	for _, in := range m.insts {
		snap, err := m.read(in.cfg.StatsSHM)
		in.snapErr = ""
		if err != nil {
			snap = nil
			if !errors.Is(err, ErrNoSnapshot) {
				in.snapErr = err.Error()
			}
		}
		in.snap = snap
		in.wd.observe(ctx, now, snap)
	}
}

func (m *Monitor) collect(ctx context.Context) {
	now := m.now()
	host := m.host.Sample(m.cfg.DiskPaths)
	for _, in := range m.insts {
		m.updateRates(now, in)
		m.processAlarms(now, in)
		m.linkAlarms(now, in)
		m.lossAlarm(now, in)
	}
	m.hostAlarms(now, host)
	if m.redis != nil {
		rctx, cancel := context.WithTimeout(ctx, redisTimeout)
		m.outputAlarm(rctx, now)
		err := m.publish(rctx, now, host)
		cancel()
		if err != nil {
			m.redisErrors++
			if m.redisUp || m.redisErrors == 1 {
				m.log.Warn("redis publish failed", "error", err)
			}
		}
		m.redisUp = err == nil
	}
	v := view{host: host, alarms: m.book.Active(), redisOn: m.redis != nil, redisUp: m.redisUp,
		redisErrors: m.redisErrors, alarmDrops: m.book.dropped}
	for _, in := range m.insts {
		iv := instView{Name: in.cfg.Name, Status: in.wd.status, Snap: in.snap, Rates: in.rates,
			Restarts: in.wd.restarts, LastRecovery: in.wd.lastRecovery}
		if !in.wd.lastChange.IsZero() {
			iv.HeartbeatAge = now.Sub(in.wd.lastChange)
		}
		v.insts = append(v.insts, iv)
	}
	m.mu.Lock()
	m.view = v
	m.mu.Unlock()
}

func perSecond(cur, prev uint64, dt float64) float64 {
	if cur < prev || dt <= 0 {
		return 0
	}
	return float64(cur-prev) / dt
}

func (m *Monitor) updateRates(now time.Time, in *instState) {
	s := in.snap
	if s == nil {
		in.rates, in.prev = rates{}, nil
		return
	}
	p := in.prev
	if p != nil && p.PID == s.PID && len(p.Ports) == len(s.Ports) && len(p.Cores) == len(s.Cores) &&
		s.Seq != p.Seq {
		dt := now.Sub(in.prevAt).Seconds()
		r := rates{PPS: perSecond(s.Packets, p.Packets, dt)}
		for i := range s.Ports {
			r.PortPPS = append(r.PortPPS, perSecond(s.Ports[i].IPackets, p.Ports[i].IPackets, dt))
			r.PortBPS = append(r.PortBPS, 8*perSecond(s.Ports[i].IBytes, p.Ports[i].IBytes, dt))
		}
		for i := range s.Cores {
			r.CorePPS = append(r.CorePPS, perSecond(s.Cores[i].Packets, p.Cores[i].Packets, dt))
		}
		in.rates = r
	} else if p == nil || p.PID != s.PID {
		in.rates = rates{}
	}
	if p == nil || s.Seq != p.Seq {
		in.prev, in.prevAt = s, now
	}
}

func (m *Monitor) processAlarms(now time.Time, in *instState) {
	th := m.cfg.Thresholds
	name := in.cfg.Name
	for _, ev := range in.wd.drainEvents() {
		m.book.RaiseEvent(now, AlarmProcessRestart+":"+name, AlarmProcessRestart, SevWarning, name,
			fmt.Sprintf("pid %d -> %d: %s", ev.OldPID, ev.NewPID, ev.Reason))
		in.restartEnd = now.Add(time.Duration(th.RestartHoldS) * time.Second)
	}
	if !in.restartEnd.IsZero() && !now.Before(in.restartEnd) {
		m.book.Clear(now, AlarmProcessRestart+":"+name)
		in.restartEnd = time.Time{}
	}
	id := AlarmProcessDown + ":" + name
	wd := in.wd
	if wd.status == StatusUp {
		m.book.Clear(now, id)
	} else if !wd.failedAt.IsZero() && now.Sub(wd.failedAt) >= ms(th.ProcessAlarmMS) {
		detail := wd.status
		if wd.lastExit != "" {
			detail += ": " + wd.lastExit
		}
		m.book.Raise(now, id, AlarmProcessDown, SevCritical, name, detail)
	}
}

// linkAlarms 为链路中断告警的适配实现：T20 快照尚无链路状态，以端口收包计数停滞 link_idle_s 判定。
// linkAlarms adapts link-down alarms: the T20 snapshot lacks link state, so a port whose RX
// counter does not move for link_idle_s is reported.
func (m *Monitor) linkAlarms(now time.Time, in *instState) {
	idle := time.Duration(m.cfg.Thresholds.LinkIdleS) * time.Second
	s := in.snap
	if idle == 0 || s == nil || in.wd.status != StatusUp {
		return
	}
	if in.rxPID != s.PID || len(in.rxLast) != len(s.Ports) {
		for i := len(s.Ports); i < len(in.rxLast); i++ {
			m.book.Clear(now, fmt.Sprintf("%s:%s:%d", AlarmLinkDown, in.cfg.Name, i))
		}
		in.rxPID, in.rxLast, in.rxChange = s.PID, make([]uint64, len(s.Ports)), make([]time.Time, len(s.Ports))
		for i, p := range s.Ports {
			in.rxLast[i], in.rxChange[i] = p.IPackets, now
		}
	}
	for i, p := range s.Ports {
		id := fmt.Sprintf("%s:%s:%d", AlarmLinkDown, in.cfg.Name, i)
		if p.IPackets != in.rxLast[i] {
			in.rxLast[i], in.rxChange[i] = p.IPackets, now
		}
		if now.Sub(in.rxChange[i]) >= idle {
			m.book.Raise(now, id, AlarmLinkDown, SevMajor, in.cfg.Name,
				fmt.Sprintf("port %d received no packets for %ds (link state pending T20 interface)", i,
					int(now.Sub(in.rxChange[i]).Seconds())))
		} else {
			m.book.Clear(now, id)
		}
	}
}

func lossTotals(s *Snapshot) (lost, seen uint64) {
	for _, p := range s.Ports {
		lost += p.IMissed + p.RxNoMbuf
		seen += p.IPackets + p.IMissed + p.RxNoMbuf
	}
	return lost + s.Drops, seen
}

// lossAlarm 按窗口计算分级丢包率（网卡 imissed/rx_nombuf + 软件丢包，DP-REL-04）。
// lossAlarm computes the windowed loss ratio (NIC imissed/rx_nombuf + software drops, DP-REL-04).
func (m *Monitor) lossAlarm(now time.Time, in *instState) {
	th := m.cfg.Thresholds
	s := in.snap
	if s == nil {
		return
	}
	base := in.lossBase
	if base == nil || base.PID != s.PID || len(base.Ports) != len(s.Ports) {
		in.lossBase, in.lossBaseAt = s, now
		return
	}
	if now.Sub(in.lossBaseAt) < time.Duration(th.LossWindowS)*time.Second {
		return
	}
	l1, s1 := lossTotals(s)
	l0, s0 := lossTotals(base)
	in.lossBase, in.lossBaseAt = s, now
	if l1 < l0 || s1 < s0 {
		return
	}
	lost, seen := l1-l0, s1-s0
	id := AlarmPacketLoss + ":" + in.cfg.Name
	ratio := 0.0
	if seen > 0 {
		ratio = float64(lost) / float64(seen)
	}
	switch {
	case seen >= th.LossMinPackets && ratio > th.LossRatio:
		m.book.Raise(now, id, AlarmPacketLoss, SevMajor, in.cfg.Name,
			fmt.Sprintf("loss ratio %.6f (%d/%d) over %ds", ratio, lost, seen, th.LossWindowS))
	case ratio < th.LossRatio/2:
		m.book.Clear(now, id)
	}
}

func (m *Monitor) hostAlarms(now time.Time, host HostStats) {
	th := m.cfg.Thresholds
	for _, d := range host.Disks {
		if d.Error != "" || d.Total == 0 {
			continue
		}
		id := AlarmDiskFull + ":" + d.Path
		if r := d.UsedRatio(); r >= th.DiskHigh {
			m.book.Raise(now, id, AlarmDiskFull, SevMajor, "", fmt.Sprintf("%s used %.1f%%", d.Path, r*100))
		} else if r < th.DiskLow {
			m.book.Clear(now, id)
		}
	}
	if th.TimeCheck && host.TimeError == "" {
		if !host.TimeSynced || host.TimeMaxErrUS > int64(th.TimeMaxErrorMS)*1000 {
			m.book.Raise(now, AlarmTimeUnsync, AlarmTimeUnsync, SevMajor, "",
				fmt.Sprintf("clock synchronized=%t max_error_us=%d", host.TimeSynced, host.TimeMaxErrUS))
		} else {
			m.book.Clear(now, AlarmTimeUnsync)
		}
	}
	if !m.cfg.licenseAt.IsZero() {
		left := m.cfg.licenseAt.Sub(now)
		switch {
		case left <= 0:
			m.book.Raise(now, AlarmLicense, AlarmLicense, SevCritical, "", "license expired on "+m.cfg.LicenseExpires)
		case left <= time.Duration(th.LicenseWarnDays)*24*time.Hour:
			m.book.Raise(now, AlarmLicense, AlarmLicense, SevWarning, "",
				fmt.Sprintf("license expires on %s (%d days left)", m.cfg.LicenseExpires, int(left.Hours()/24)))
		default:
			m.book.Clear(now, AlarmLicense)
		}
	}
}

// outputAlarm 读取 probe-xdr-up 写入 Redis 的汇总：有待传文件、最近失败晚于最近成功、且
// output_stall_s 内无成功上传时判定输出中断。
// outputAlarm reads the probe-xdr-up summary in Redis: pending files, last error after last
// success and no success within output_stall_s means output is down.
func (m *Monitor) outputAlarm(ctx context.Context, now time.Time) {
	stall := time.Duration(m.cfg.Thresholds.OutputStallS) * time.Second
	if stall == 0 || m.cfg.Redis.XDRUpPrefix == "" {
		return
	}
	replies, err := m.redis.Pipeline(ctx, [][]string{{"HMGET", m.cfg.Redis.XDRUpPrefix + ":summary",
		"last_success_at", "last_error_at", "pending_files", "last_error"}})
	if err != nil || len(replies) != 1 || len(replies[0].Array) != 4 {
		return
	}
	f := replies[0].Array
	if f[0].Nil && f[1].Nil {
		return
	}
	num := func(r Reply) int64 { n, _ := strconv.ParseInt(r.Str, 10, 64); return n }
	success, failure, pending := num(f[0]), num(f[1]), num(f[2])
	since := time.Unix(success, 0)
	if success == 0 {
		since = m.start
	}
	if pending > 0 && failure > success && now.Sub(since) >= stall {
		m.book.Raise(now, AlarmOutputDown, AlarmOutputDown, SevMajor, "",
			fmt.Sprintf("xdr upload failing for %ds, %d files pending: %s", int(now.Sub(since).Seconds()),
				pending, f[3].Str))
	} else if failure <= success || pending == 0 {
		m.book.Clear(now, AlarmOutputDown)
	}
}

func u(v uint64) string { return strconv.FormatUint(v, 10) }

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// publish 以一次流水线写入秒级统计、设备状态和告警；活动告警集合用 MULTI/EXEC 原子替换。
// publish writes per-second stats, device status and alarms in one pipeline; the active alarm set
// is replaced atomically with MULTI/EXEC.
func (m *Monitor) publish(ctx context.Context, now time.Time, host HostStats) error {
	p := m.cfg.Redis.Prefix
	interval := ms(m.cfg.IntervalMS)
	ttl := strconv.Itoa(int((10*interval + 30*time.Second).Seconds()))
	seriesTTL := strconv.Itoa(int((time.Duration(m.cfg.Redis.SeriesLen)*interval + time.Minute).Seconds()))
	nowMS := strconv.FormatInt(now.UnixMilli(), 10)
	var cmds [][]string
	procs := []string{"HSET", p + ":device:processes"}
	for _, in := range m.insts {
		wd := in.wd
		procs = append(procs, in.cfg.Name, mustJSON(map[string]any{
			"status": wd.status, "pid": wd.pid, "restarts": wd.restarts, "starts": wd.starts,
			"last_recovery_ms": wd.lastRecovery.Milliseconds(), "last_exit": wd.lastExit,
			"snapshot_error": in.snapErr, "updated_ms": now.UnixMilli(),
		}))
		s := in.snap
		if s == nil {
			continue
		}
		key := p + ":dp:" + in.cfg.Name
		cmds = append(cmds, []string{"HSET", key + ":stats",
			"status", wd.status, "pid", u(uint64(s.PID)), "mode", s.Mode, "state", u(uint64(s.State)),
			"heartbeat", u(s.Heartbeat), "updated_ns", u(s.UpdatedNS), "uptime_ms", u(s.UptimeMS),
			"config_version", u(uint64(s.ConfigVersion)), "min_config_version", u(uint64(s.MinConfigVersion)),
			"packets", u(s.Packets), "drops", u(s.Drops), "ring_full", u(s.RingFull),
			"processing_drops", u(s.ProcessingDrops()), "mempool_exhausted", u(s.MempoolExhausted),
			"events", u(s.Events), "cfg_switches", u(s.CfgSwitches), "cfg_failures", u(s.CfgFailures),
			"cfg_pending", u(s.CfgPending), "requests", u(s.Requests),
			"overload_level", u(uint64(s.OverloadLevel)), "overload_signals", u(uint64(s.OverloadSignals)),
			"overload_transitions", u(s.OverloadTransitions), "stalled_cores", u(uint64(s.StalledCores)),
			"finished_cores", u(uint64(s.FinishedCores)), "pps", strconv.FormatFloat(in.rates.PPS, 'f', 1, 64),
			"restarts", u(wd.restarts), "collected_ms", nowMS,
		}, []string{"EXPIRE", key + ":stats", ttl})
		cmds = append(cmds, []string{"DEL", key + ":ports", key + ":cores"})
		if len(s.Ports) > 0 {
			ports := []string{"HSET", key + ":ports"}
			for i, pt := range s.Ports {
				ports = append(ports, strconv.Itoa(i), mustJSON(map[string]any{
					"ipackets": u(pt.IPackets), "ibytes": u(pt.IBytes), "imissed": u(pt.IMissed),
					"ierrors": u(pt.IErrors), "rx_nombuf": u(pt.RxNoMbuf),
					"pps": at(in.rates.PortPPS, i), "bps": at(in.rates.PortBPS, i),
				}))
			}
			cmds = append(cmds, ports, []string{"EXPIRE", key + ":ports", ttl})
		}
		if len(s.Cores) > 0 {
			cores := []string{"HSET", key + ":cores"}
			for i, c := range s.Cores {
				cores = append(cores, strconv.Itoa(int(c.Lcore)), mustJSON(map[string]any{
					"role": c.Role, "config_version": c.ConfigVersion, "heartbeat": u(c.Heartbeat),
					"packets": u(c.Packets), "drops": u(c.Drops), "ring_full": u(c.RingFull),
					"finished": c.Finished, "stalled": c.Stalled, "pps": at(in.rates.CorePPS, i),
				}))
			}
			cmds = append(cmds, cores, []string{"EXPIRE", key + ":cores", ttl})
		}
		cmds = append(cmds,
			[]string{"LPUSH", key + ":series", mustJSON(map[string]any{
				"ts_ms": now.UnixMilli(), "packets": u(s.Packets), "drops": u(s.Drops),
				"ring_full": u(s.RingFull), "pps": in.rates.PPS, "port_pps": in.rates.PortPPS,
				"port_bps": in.rates.PortBPS, "overload_level": s.OverloadLevel,
			})},
			[]string{"LTRIM", key + ":series", "0", strconv.Itoa(m.cfg.Redis.SeriesLen - 1)},
			[]string{"EXPIRE", key + ":series", seriesTTL})
	}
	cmds = append(cmds, []string{"HSET", p + ":device:status", "cpus", mustJSON(host.CPUs),
		"memory", mustJSON(map[string]uint64{"total_bytes": host.MemTotal, "available_bytes": host.MemAvailable}),
		"disks", mustJSON(host.Disks), "temperatures", mustJSON(host.Temps),
		"uptime_s", strconv.FormatFloat(host.UptimeSec, 'f', 0, 64), "time_synced", strconv.FormatBool(host.TimeSynced),
		"updated_ms", nowMS},
		[]string{"EXPIRE", p + ":device:status", ttl})
	cmds = append(cmds, []string{"MULTI"}, []string{"DEL", p + ":device:processes"}, procs,
		[]string{"EXPIRE", p + ":device:processes", ttl}, []string{"DEL", p + ":alarm:active"})
	if active := m.book.Active(); len(active) > 0 {
		hset := []string{"HSET", p + ":alarm:active"}
		for _, a := range active {
			hset = append(hset, a.ID, mustJSON(a))
		}
		cmds = append(cmds, hset, []string{"EXPIRE", p + ":alarm:active", ttl})
	}
	cmds = append(cmds, []string{"EXEC"})
	pending := m.book.Pending()
	if len(pending) > 0 {
		push := []string{"LPUSH", p + ":alarm:events"}
		for _, a := range pending {
			push = append(push, mustJSON(a))
		}
		cmds = append(cmds, push, []string{"LTRIM", p + ":alarm:events", "0", strconv.Itoa(maxAlarmEvent - 1)})
	}
	replies, err := m.redis.Pipeline(ctx, cmds)
	if err != nil {
		return err
	}
	for i, r := range replies {
		if r.Err != "" {
			return fmt.Errorf("redis %s: %s", cmds[i][0], r.Err)
		}
		if cmds[i][0] == "EXEC" && r.Nil {
			return errors.New("redis EXEC aborted")
		}
	}
	m.book.Ack(len(pending))
	return nil
}

func at(v []float64, i int) float64 {
	if i < len(v) {
		return v[i]
	}
	return 0
}
