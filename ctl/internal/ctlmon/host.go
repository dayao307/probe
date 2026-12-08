// author : devin_ai

package ctlmon

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	staUnsync = 0x40
	timeError = 5
)

// CPUStat 为单个 CPU 在两次采样间的使用率。
// CPUStat is one CPU's usage between two samples.
type CPUStat struct {
	CPU   int     `json:"cpu"`
	Role  string  `json:"role"`
	Usage float64 `json:"usage"`
}

// DiskStat 为挂载点容量。
// DiskStat is the capacity of a mount point.
type DiskStat struct {
	Path  string `json:"path"`
	Total uint64 `json:"total_bytes"`
	Avail uint64 `json:"avail_bytes"`
	Error string `json:"error,omitempty"`
}

// UsedRatio 返回已用比例（按非特权用户可用空间计算）。
// UsedRatio returns the used fraction based on space available to unprivileged users.
func (d DiskStat) UsedRatio() float64 {
	if d.Total == 0 {
		return 0
	}
	return 1 - float64(d.Avail)/float64(d.Total)
}

// TempStat 为一个温度传感器读数。
// TempStat is one thermal-zone reading.
type TempStat struct {
	Zone    string  `json:"zone"`
	Type    string  `json:"type"`
	Celsius float64 `json:"celsius"`
}

// HostStats 为设备状态采样（UI-SYS-01）。
// HostStats is one device-status sample (UI-SYS-01).
type HostStats struct {
	CPUs         []CPUStat  `json:"cpus"`
	MemTotal     uint64     `json:"mem_total_bytes"`
	MemAvailable uint64     `json:"mem_available_bytes"`
	Disks        []DiskStat `json:"disks"`
	Temps        []TempStat `json:"temperatures"`
	UptimeSec    float64    `json:"uptime_s"`
	TimeSynced   bool       `json:"time_synced"`
	TimeMaxErrUS int64      `json:"time_max_error_us"`
	TimeError    string     `json:"time_error,omitempty"`
}

type cpuTimes struct{ busy, total uint64 }

// HostSampler 读取 /proc 与 /sys；根目录可替换以便测试。
// HostSampler reads /proc and /sys; roots are replaceable for tests.
type HostSampler struct {
	ProcRoot string
	SysRoot  string
	Adjtimex func(*unix.Timex) (int, error)
	DPCPUs   map[int]bool
	prev     map[int]cpuTimes
}

// NewHostSampler 返回读取真实系统的采样器。
// NewHostSampler returns a sampler of the real system.
func NewHostSampler(dpCPUs []int) *HostSampler {
	set := map[int]bool{}
	for _, c := range dpCPUs {
		set[c] = true
	}
	return &HostSampler{ProcRoot: "/proc", SysRoot: "/sys", Adjtimex: unix.Adjtimex, DPCPUs: set}
}

// Sample 采集一次主机状态；单项读取失败只留空该项。
// Sample collects host status once; a failed source just leaves its fields empty.
func (h *HostSampler) Sample(disks []string) HostStats {
	var st HostStats
	st.CPUs = h.cpu()
	st.MemTotal, st.MemAvailable = h.mem()
	for _, p := range disks {
		d := DiskStat{Path: p}
		var fs unix.Statfs_t
		if err := unix.Statfs(p, &fs); err != nil {
			d.Error = err.Error()
		} else {
			d.Total, d.Avail = fs.Blocks*uint64(fs.Bsize), fs.Bavail*uint64(fs.Bsize)
		}
		st.Disks = append(st.Disks, d)
	}
	st.Temps = h.temps()
	if raw, err := os.ReadFile(filepath.Join(h.ProcRoot, "uptime")); err == nil {
		if f := strings.Fields(string(raw)); len(f) > 0 {
			st.UptimeSec, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if h.Adjtimex != nil {
		var tx unix.Timex
		state, err := h.Adjtimex(&tx)
		if err != nil {
			st.TimeError = err.Error()
		} else {
			st.TimeSynced = state != timeError && tx.Status&staUnsync == 0
			st.TimeMaxErrUS = int64(tx.Maxerror)
		}
	}
	return st
}

func (h *HostSampler) cpu() []CPUStat {
	raw, err := os.ReadFile(filepath.Join(h.ProcRoot, "stat"))
	if err != nil {
		return nil
	}
	cur := map[int]cpuTimes{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" {
			continue
		}
		id, err := strconv.Atoi(f[0][3:])
		if err != nil {
			continue
		}
		var t cpuTimes
		for i, v := range f[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			// user nice system idle iowait irq softirq steal：idle(3) 与 iowait(4) 计为空闲。
			if i < 8 {
				t.total += n
				if i != 3 && i != 4 {
					t.busy += n
				}
			}
		}
		cur[id] = t
	}
	var out []CPUStat
	for id, t := range cur {
		role := "control"
		if h.DPCPUs[id] {
			role = "dataplane"
		}
		s := CPUStat{CPU: id, Role: role}
		if p, ok := h.prev[id]; ok && t.total > p.total && t.busy >= p.busy {
			s.Usage = float64(t.busy-p.busy) / float64(t.total-p.total)
		}
		out = append(out, s)
	}
	h.prev = cur
	sort.Slice(out, func(i, j int) bool { return out[i].CPU < out[j].CPU })
	return out
}

func (h *HostSampler) mem() (total, avail uint64) {
	raw, err := os.ReadFile(filepath.Join(h.ProcRoot, "meminfo"))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			avail = n * 1024
		}
	}
	return total, avail
}

func (h *HostSampler) temps() []TempStat {
	zones, _ := filepath.Glob(filepath.Join(h.SysRoot, "class", "thermal", "thermal_zone*"))
	var out []TempStat
	for _, z := range zones {
		raw, err := os.ReadFile(filepath.Join(z, "temp"))
		if err != nil {
			continue
		}
		milli, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			continue
		}
		typ, _ := os.ReadFile(filepath.Join(z, "type"))
		out = append(out, TempStat{Zone: filepath.Base(z), Type: strings.TrimSpace(string(typ)),
			Celsius: float64(milli) / 1000})
	}
	return out
}
