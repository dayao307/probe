// author : devin_ai

package ctlmon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

type family struct {
	name, typ, help string
	lines           []string
}

// promSet 按指标族聚合样本，保证同名样本连续输出（Prometheus 文本格式 0.0.4）。
// promSet groups samples per family so each family is contiguous (Prometheus text format 0.0.4).
type promSet struct {
	order []*family
	byKey map[string]*family
}

func newPromSet() *promSet { return &promSet{byKey: map[string]*family{}} }

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func (p *promSet) add(name, typ, help string, value float64, labels ...string) {
	f, ok := p.byKey[name]
	if !ok {
		f = &family{name: name, typ: typ, help: help}
		p.byKey[name] = f
		p.order = append(p.order, f)
	}
	var b strings.Builder
	b.WriteString(name)
	if len(labels) > 0 {
		b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `%s="%s"`, labels[i], labelEscaper.Replace(labels[i+1]))
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(strconv.FormatFloat(value, 'g', -1, 64))
	f.lines = append(f.lines, b.String())
}

func (p *promSet) String() string {
	var b strings.Builder
	for _, f := range p.order {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.typ)
		for _, l := range f.lines {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func b2f(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

// renderMetrics 生成指标文本；64 位计数在 Prometheus 中为 float64（> 2^53 损失精度），精确值见 Redis。
// renderMetrics renders metrics; 64-bit counters become float64 in Prometheus (lossy above 2^53),
// exact values are in Redis.
func renderMetrics(v view) string {
	p := newPromSet()
	const c, g = "counter", "gauge"
	for _, in := range v.insts {
		i := in.Name
		p.add("probe_dp_up", g, "Data plane healthy (heartbeat fresh, no stalled core).", b2f(in.Status == StatusUp), "instance", i)
		p.add("probe_dp_status", g, "Watchdog status of the data plane.", 1, "instance", i, "status", in.Status)
		p.add("probe_dp_restarts_total", c, "Observed data-plane restarts.", float64(in.Restarts), "instance", i)
		p.add("probe_dp_last_recovery_seconds", g, "Duration of the last failure until healthy again.", in.LastRecovery.Seconds(), "instance", i)
		p.add("probe_dp_heartbeat_age_seconds", g, "Time since the management heartbeat last changed.", in.HeartbeatAge.Seconds(), "instance", i)
		s := in.Snap
		if s == nil {
			continue
		}
		p.add("probe_dp_info", g, "Data plane identity.", 1, "instance", i, "mode", s.Mode, "pid", strconv.Itoa(int(s.PID)))
		p.add("probe_dp_uptime_seconds", g, "Data plane uptime.", float64(s.UptimeMS)/1000, "instance", i)
		p.add("probe_dp_packets_total", c, "Packets processed by final-stage cores.", float64(s.Packets), "instance", i)
		p.add("probe_dp_packets_per_second", g, "Processed packet rate.", in.Rates.PPS, "instance", i)
		p.add("probe_dp_drops_total", c, "Software drops (all stages).", float64(s.Drops), "instance", i)
		p.add("probe_dp_ring_full_drops_total", c, "Drops due to full inter-stage rings.", float64(s.RingFull), "instance", i)
		p.add("probe_dp_processing_drops_total", c, "Software drops excluding ring-full drops.", float64(s.ProcessingDrops()), "instance", i)
		p.add("probe_dp_mempool_exhausted_total", c, "Mempool exhaustion events.", float64(s.MempoolExhausted), "instance", i)
		p.add("probe_dp_events_total", c, "Events produced.", float64(s.Events), "instance", i)
		p.add("probe_dp_config_version", g, "Current configuration version.", float64(s.ConfigVersion), "instance", i)
		p.add("probe_dp_config_switches_total", c, "Successful configuration switches.", float64(s.CfgSwitches), "instance", i)
		p.add("probe_dp_config_failures_total", c, "Rejected configuration switches.", float64(s.CfgFailures), "instance", i)
		p.add("probe_dp_overload_level", g, "Overload degradation level (0 = normal).", float64(s.OverloadLevel), "instance", i)
		p.add("probe_dp_overload_transitions_total", c, "Overload level transitions.", float64(s.OverloadTransitions), "instance", i)
		p.add("probe_dp_stalled_cores", g, "Cores whose heartbeat is stalled.", float64(s.StalledCores), "instance", i)
		for n, pt := range s.Ports {
			l := []string{"instance", i, "port", strconv.Itoa(n)}
			p.add("probe_dp_port_rx_packets_total", c, "Port received packets.", float64(pt.IPackets), l...)
			p.add("probe_dp_port_rx_bytes_total", c, "Port received bytes.", float64(pt.IBytes), l...)
			p.add("probe_dp_port_rx_missed_total", c, "Port packets dropped by hardware (imissed).", float64(pt.IMissed), l...)
			p.add("probe_dp_port_rx_errors_total", c, "Port receive errors.", float64(pt.IErrors), l...)
			p.add("probe_dp_port_rx_nombuf_total", c, "Port drops due to mbuf shortage.", float64(pt.RxNoMbuf), l...)
			p.add("probe_dp_port_rx_packets_per_second", g, "Port receive packet rate.", at(in.Rates.PortPPS, n), l...)
			p.add("probe_dp_port_rx_bits_per_second", g, "Port receive bit rate.", at(in.Rates.PortBPS, n), l...)
		}
		for n, co := range s.Cores {
			l := []string{"instance", i, "lcore", strconv.Itoa(int(co.Lcore)), "role", co.Role}
			p.add("probe_dp_core_packets_total", c, "Per-core packets.", float64(co.Packets), l...)
			p.add("probe_dp_core_drops_total", c, "Per-core drops.", float64(co.Drops), l...)
			p.add("probe_dp_core_ring_full_drops_total", c, "Per-core ring-full drops.", float64(co.RingFull), l...)
			p.add("probe_dp_core_packets_per_second", g, "Per-core packet rate (load indicator).", at(in.Rates.CorePPS, n), l...)
			p.add("probe_dp_core_stalled", g, "Core heartbeat stalled.", b2f(co.Stalled), l...)
		}
	}
	h := v.host
	for _, cpu := range h.CPUs {
		p.add("probe_host_cpu_usage_ratio", g, "CPU busy ratio since the previous sample.", cpu.Usage, "cpu", strconv.Itoa(cpu.CPU), "role", cpu.Role)
	}
	p.add("probe_host_memory_total_bytes", g, "Total memory.", float64(h.MemTotal))
	p.add("probe_host_memory_available_bytes", g, "Available memory.", float64(h.MemAvailable))
	for _, d := range h.Disks {
		p.add("probe_host_disk_total_bytes", g, "Filesystem size.", float64(d.Total), "path", d.Path)
		p.add("probe_host_disk_avail_bytes", g, "Filesystem space available.", float64(d.Avail), "path", d.Path)
	}
	for _, t := range h.Temps {
		p.add("probe_host_temperature_celsius", g, "Thermal zone temperature.", t.Celsius, "zone", t.Zone, "type", t.Type)
	}
	p.add("probe_host_uptime_seconds", g, "Host uptime.", h.UptimeSec)
	p.add("probe_host_time_synced", g, "Kernel clock reports synchronized.", b2f(h.TimeSynced))
	for _, a := range v.alarms {
		p.add("probe_alarm_active", g, "Active device alarms.", 1, "id", a.ID, "type", a.Type, "severity", a.Severity)
	}
	p.add("probe_alarm_active_count", g, "Number of active device alarms.", float64(len(v.alarms)))
	p.add("probe_alarm_events_dropped_total", c, "Alarm events dropped before reaching Redis.", float64(v.alarmDrops))
	if v.redisOn {
		p.add("probe_ctl_redis_up", g, "Last Redis publish succeeded.", b2f(v.redisUp))
		p.add("probe_ctl_redis_errors_total", c, "Failed Redis publishes.", float64(v.redisErrors))
	}
	return p.String()
}

// Handler 提供 /metrics（Prometheus）与 /healthz（JSON 进程状态）。
// Handler serves /metrics (Prometheus) and /healthz (JSON process status).
func (m *Monitor) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		body := renderMetrics(m.view)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		status := map[string]string{}
		for _, in := range m.view.insts {
			status[in.Name] = in.Status
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"instances": status})
	})
	return mux
}
