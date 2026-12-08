package ctlmon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHostSampler(t *testing.T) {
	root := t.TempDir()
	proc, sys := filepath.Join(root, "proc"), filepath.Join(root, "sys")
	writeFile(t, filepath.Join(proc, "stat"), "cpu  1 1 1 1\ncpu0 100 0 100 700 100 0 0 0 0 0\ncpu1 0 0 0 1000 0 0 0 0\ncpux 1 2 3 4\nintr 1\n")
	writeFile(t, filepath.Join(proc, "meminfo"), "MemTotal:       1000 kB\nMemFree: 1 kB\nMemAvailable:    250 kB\n\n")
	writeFile(t, filepath.Join(proc, "uptime"), "12345.67 100.0\n")
	writeFile(t, filepath.Join(sys, "class/thermal/thermal_zone0/temp"), "45500\n")
	writeFile(t, filepath.Join(sys, "class/thermal/thermal_zone0/type"), "cpu-thermal\n")
	writeFile(t, filepath.Join(sys, "class/thermal/thermal_zone1/temp"), "bad\n")
	h := NewHostSampler([]int{1})
	h.ProcRoot, h.SysRoot = proc, sys
	h.Adjtimex = func(tx *unix.Timex) (int, error) { tx.Maxerror = 1500; return 0, nil }
	st := h.Sample([]string{root, filepath.Join(root, "missing")})
	if len(st.CPUs) != 2 || st.CPUs[0].Usage != 0 || st.CPUs[1].Role != "dataplane" || st.CPUs[0].Role != "control" {
		t.Fatalf("首次 CPU 采样错误: %+v", st.CPUs)
	}
	if st.MemTotal != 1000*1024 || st.MemAvailable != 250*1024 || st.UptimeSec != 12345.67 {
		t.Fatalf("内存/运行时间错误: %+v", st)
	}
	if len(st.Temps) != 1 || st.Temps[0].Celsius != 45.5 || st.Temps[0].Type != "cpu-thermal" {
		t.Fatalf("温度错误: %+v", st.Temps)
	}
	if st.Disks[0].Total == 0 || st.Disks[0].UsedRatio() < 0 || st.Disks[1].Error == "" || (DiskStat{}).UsedRatio() != 0 {
		t.Fatalf("磁盘错误: %+v", st.Disks)
	}
	if !st.TimeSynced || st.TimeMaxErrUS != 1500 {
		t.Fatalf("时间同步错误: %+v", st)
	}
	writeFile(t, filepath.Join(proc, "stat"), "cpu0 200 0 200 800 100 0 0 0\ncpu1 0 0 0 2000 0 0 0 0\n")
	h.Adjtimex = func(tx *unix.Timex) (int, error) { tx.Status = staUnsync; return 0, nil }
	st = h.Sample(nil)
	if st.CPUs[0].Usage != 2.0/3 || st.CPUs[1].Usage != 0 || st.TimeSynced {
		t.Fatalf("增量 CPU/未同步错误: %+v %v", st.CPUs, st.TimeSynced)
	}
	h.Adjtimex = func(*unix.Timex) (int, error) { return timeError, nil }
	if h.Sample(nil).TimeSynced {
		t.Fatal("TIME_ERROR 应判为未同步")
	}
	h.Adjtimex = func(*unix.Timex) (int, error) { return 0, errors.New("denied") }
	h.ProcRoot, h.SysRoot = filepath.Join(root, "none"), filepath.Join(root, "none")
	if st = h.Sample(nil); st.TimeError == "" || st.CPUs != nil || st.MemTotal != 0 {
		t.Fatalf("缺失数据源应留空: %+v", st)
	}
}
