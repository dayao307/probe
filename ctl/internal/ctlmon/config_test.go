package ctlmon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimalConfig = `{"instances":[{"name":"dp0","stats_shm":"/dev/shm/dp-stats","unit":"probe-dp.service"}]}`

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte(minimalConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Thresholds.StaleMS != 2000 || cfg.IntervalMS != 1000 || cfg.Redis.Prefix != "probe" {
		t.Fatalf("缺省值错误: %+v", cfg)
	}
	cfg, err = ParseConfig([]byte(`{"instances":[{"name":"dp0","stats_shm":"/dev/shm/a","exec":["/usr/bin/probe-dp","-c","x"]}],
		"redis":{"addr":"127.0.0.1:6379","prefix":"p","series_len":10},"license_expires":"2027-01-31","crash_dir":"/var/log/probe"}`))
	if err != nil || cfg.licenseAt.IsZero() {
		t.Fatalf("完整配置被拒绝: %v", err)
	}
	inst := `{"name":"dp0","stats_shm":"/dev/shm/a","unit":"u"}`
	for _, bad := range []string{
		`{}`, `{"instances":[]}`, `{"unknown":1,"instances":[` + inst + `]}`, `not json`,
		`{"instances":[{"name":"bad name","stats_shm":"/a","unit":"u"}]}`,
		`{"instances":[` + inst + `,` + inst + `]}`,
		`{"instances":[{"name":"a","stats_shm":"rel","unit":"u"}]}`,
		`{"instances":[{"name":"a","stats_shm":"/a"}]}`,
		`{"instances":[{"name":"a","stats_shm":"/a","unit":"u","exec":["/b"]}]}`,
		`{"instances":[{"name":"a","stats_shm":"/a","exec":["b"]}]}`,
		`{"instances":[` + inst + `],"metrics_listen":"bad"}`,
		`{"instances":[` + inst + `],"systemctl":"systemctl"}`,
		`{"instances":[` + inst + `],"disk_paths":["/a/../b"]}`,
		`{"instances":[` + inst + `],"redis":{"addr":"nohost"}}`,
		`{"instances":[` + inst + `],"redis":{"prefix":""}}`,
		`{"instances":[` + inst + `],"license_expires":"31/01/2027"}`,
		`{"instances":[` + inst + `],"interval_ms":10}`,
		`{"instances":[` + inst + `],"thresholds":{"disk_low":0.95,"disk_high":0.9}}`,
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Fatalf("无效配置被接受: %s", bad)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "monitor.json")
	if err := os.WriteFile(path, []byte(minimalConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("未拒绝缺失文件")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", maxConfigBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("未拒绝超大配置")
	}
}
