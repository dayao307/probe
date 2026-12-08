// author : devin_ai

package ctlmon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const maxConfigBytes = 1 << 20

// InstanceConfig 描述一个被监视的数据面实例；unit（systemd）与 exec（probe-ctl 自行拉起）二选一。
// InstanceConfig describes one supervised data-plane instance; exactly one of unit (systemd) or
// exec (spawned by probe-ctl) is set.
type InstanceConfig struct {
	Name     string   `json:"name"`
	StatsSHM string   `json:"stats_shm"`
	Unit     string   `json:"unit,omitempty"`
	Exec     []string `json:"exec,omitempty"`
}

// RedisConfig 为统计写入目标；密码从环境变量 PROBE_CTL_REDIS_PASSWORD 读取，不写入配置文件。
// RedisConfig is the stats sink; the password comes from PROBE_CTL_REDIS_PASSWORD, not the file.
type RedisConfig struct {
	Addr        string `json:"addr"`
	DB          int    `json:"db"`
	TLS         bool   `json:"tls"`
	Prefix      string `json:"prefix"`
	XDRUpPrefix string `json:"xdrup_prefix"`
	SeriesLen   int    `json:"series_len"`
}

// Thresholds 为看门狗与告警阈值（毫秒/秒/比例），缺省值见 DefaultConfig。
// Thresholds holds watchdog and alarm thresholds; defaults are in DefaultConfig.
type Thresholds struct {
	StaleMS         int     `json:"stale_ms"`
	StartGraceMS    int     `json:"start_grace_ms"`
	RestartDelayMS  int     `json:"restart_delay_ms"`
	DownGraceMS     int     `json:"down_grace_ms"`
	ProcessAlarmMS  int     `json:"process_alarm_ms"`
	RestartHoldS    int     `json:"restart_hold_s"`
	LinkIdleS       int     `json:"link_idle_s"`
	LossRatio       float64 `json:"loss_ratio"`
	LossMinPackets  uint64  `json:"loss_min_packets"`
	LossWindowS     int     `json:"loss_window_s"`
	DiskHigh        float64 `json:"disk_high"`
	DiskLow         float64 `json:"disk_low"`
	OutputStallS    int     `json:"output_stall_s"`
	TimeCheck       bool    `json:"time_check"`
	TimeMaxErrorMS  int     `json:"time_max_error_ms"`
	LicenseWarnDays int     `json:"license_warn_days"`
}

func ms(v int) time.Duration                     { return time.Duration(v) * time.Millisecond }
func (t Thresholds) stale() time.Duration        { return ms(t.StaleMS) }
func (t Thresholds) startGrace() time.Duration   { return ms(t.StartGraceMS) }
func (t Thresholds) restartDelay() time.Duration { return ms(t.RestartDelayMS) }
func (t Thresholds) downGrace() time.Duration    { return ms(t.DownGraceMS) }

// Config 为 monitor 命令的 JSON 配置。
// Config is the JSON configuration of the monitor command.
type Config struct {
	Instances      []InstanceConfig `json:"instances"`
	Redis          RedisConfig      `json:"redis"`
	MetricsListen  string           `json:"metrics_listen"`
	Systemctl      string           `json:"systemctl"`
	CrashDir       string           `json:"crash_dir"`
	DiskPaths      []string         `json:"disk_paths"`
	DataplaneCPUs  []int            `json:"dataplane_cpus"`
	LicenseExpires string           `json:"license_expires"`
	IntervalMS     int              `json:"interval_ms"`
	Thresholds     Thresholds       `json:"thresholds"`

	licenseAt time.Time
}

// DefaultConfig 返回缺省配置：心跳 2 s 判挂死（实现方案 3.15），重启延迟 1 s，保证 10 s 内恢复。
// DefaultConfig returns defaults: 2 s stale heartbeat means hang, 1 s restart delay, so recovery
// fits within 10 s.
func DefaultConfig() Config {
	return Config{
		Redis:         RedisConfig{Prefix: "probe", XDRUpPrefix: "probe:xdrup", SeriesLen: 300},
		MetricsListen: "127.0.0.1:9469",
		Systemctl:     "/usr/bin/systemctl",
		DiskPaths:     []string{"/"},
		IntervalMS:    1000,
		Thresholds: Thresholds{
			StaleMS: 2000, StartGraceMS: 10000, RestartDelayMS: 1000, DownGraceMS: 5000,
			ProcessAlarmMS: 3000, RestartHoldS: 300, LinkIdleS: 60, LossRatio: 0.001,
			LossMinPackets: 1000, LossWindowS: 10, DiskHigh: 0.90, DiskLow: 0.85, OutputStallS: 300,
			TimeCheck: true, TimeMaxErrorMS: 500, LicenseWarnDays: 30,
		},
	}
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

func cleanAbs(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }

// LoadConfig 读取并校验配置；未知字段报错。
// LoadConfig reads and validates the configuration; unknown fields are rejected.
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open monitor config: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read monitor config: %w", err)
	}
	if len(raw) > maxConfigBytes {
		return Config{}, errors.New("monitor config too large")
	}
	return ParseConfig(raw)
}

// ParseConfig 解析并校验 JSON 配置。
// ParseConfig parses and validates JSON configuration.
func ParseConfig(raw []byte) (Config, error) {
	cfg := DefaultConfig()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode monitor config: %w", err)
	}
	return cfg, cfg.validate()
}

func (c *Config) validate() error {
	if len(c.Instances) == 0 || len(c.Instances) > 8 {
		return errors.New("monitor config needs 1..8 instances")
	}
	seen := map[string]bool{}
	for _, in := range c.Instances {
		if !namePattern.MatchString(in.Name) || seen[in.Name] {
			return fmt.Errorf("instance name %q invalid or duplicated", in.Name)
		}
		seen[in.Name] = true
		if !cleanAbs(in.StatsSHM) {
			return fmt.Errorf("instance %s: stats_shm must be a clean absolute path", in.Name)
		}
		if (in.Unit == "") == (len(in.Exec) == 0) {
			return fmt.Errorf("instance %s: set exactly one of unit or exec", in.Name)
		}
		if len(in.Exec) > 0 && !cleanAbs(in.Exec[0]) {
			return fmt.Errorf("instance %s: exec[0] must be a clean absolute path", in.Name)
		}
	}
	if c.MetricsListen != "" {
		if _, _, err := net.SplitHostPort(c.MetricsListen); err != nil {
			return fmt.Errorf("metrics_listen: %w", err)
		}
	}
	if !cleanAbs(c.Systemctl) || (c.CrashDir != "" && !cleanAbs(c.CrashDir)) {
		return errors.New("systemctl and crash_dir must be clean absolute paths")
	}
	for _, p := range c.DiskPaths {
		if !cleanAbs(p) {
			return fmt.Errorf("disk path %q must be a clean absolute path", p)
		}
	}
	if c.Redis.Addr != "" {
		if _, _, err := net.SplitHostPort(c.Redis.Addr); err != nil {
			return fmt.Errorf("redis.addr: %w", err)
		}
	}
	if c.Redis.Prefix == "" || c.Redis.SeriesLen < 1 || c.Redis.SeriesLen > 86400 {
		return errors.New("redis.prefix must be set and series_len in 1..86400")
	}
	if c.LicenseExpires != "" {
		t, err := time.Parse("2006-01-02", c.LicenseExpires)
		if err != nil {
			return fmt.Errorf("license_expires must be YYYY-MM-DD: %w", err)
		}
		c.licenseAt = t
	}
	t := c.Thresholds
	if c.IntervalMS < 100 || c.IntervalMS > 10000 || t.StaleMS < 200 || t.RestartDelayMS < 0 ||
		t.StartGraceMS < 0 || t.DownGraceMS < 1000 || t.LossWindowS < 1 || t.LossRatio <= 0 ||
		t.DiskLow <= 0 || t.DiskHigh > 1 || t.DiskLow >= t.DiskHigh || t.RestartHoldS < 0 ||
		t.LinkIdleS < 0 || t.OutputStallS < 0 || t.TimeMaxErrorMS < 0 || t.LicenseWarnDays < 0 {
		return errors.New("monitor thresholds out of range")
	}
	return nil
}
