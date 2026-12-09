package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	modeOffline = "offline"
	modeRetro   = "retro"

	engineModeAuto     = "auto"
	engineModeNative   = "native"
	engineModeSuricata = "suricata"

	nativeExitUnsupported = 2
)

// RuleCheckResult 对应 probe-offline-replay --check 输出的规则兼容性报告。
type RuleCheckResult struct {
	Engine           string   `json:"engine"`
	Mode             string   `json:"mode"`
	RuleCount        int      `json:"rule_count"`
	UnsupportedCount int      `json:"unsupported_count"`
	Reason           string   `json:"reason"`
	TargetSIDs       []uint32 `json:"target_sids"`
}

// RuleChecker 检查规则快照是否可由自研引擎执行或需切换 Suricata。
type RuleChecker func(ctx context.Context, mode, rulesPath string) (RuleCheckResult, error)

// EngineRouterConfig 控制自研回扫与 Suricata 7 兼容引擎的选择与构造。
type EngineRouterConfig struct {
	Mode           string
	EngineMode     string
	NativeBinary   string
	SuricataBinary string
	SuricataConfig string
	RulesFile      string
	CheckTimeout   time.Duration
	Checker        RuleChecker
	Now            func() time.Time
}

func nativeRuleChecker(binary string) RuleChecker {
	return func(ctx context.Context, mode, rulesPath string) (RuleCheckResult, error) {
		cmd := exec.CommandContext(ctx, binary, "--check", "--mode="+mode, rulesPath)
		var stdout bytes.Buffer
		stderr := &boundedBuffer{max: maxStderrCapture}
		cmd.Stdout = &stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != nativeExitUnsupported {
				detail := strings.TrimSpace(stderr.buf.String())
				if detail != "" {
					return RuleCheckResult{}, fmt.Errorf("检查规则兼容性失败: %w: %s", err, detail)
				}
				return RuleCheckResult{}, fmt.Errorf("检查规则兼容性失败: %w", err)
			}
		}
		var report RuleCheckResult
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &report); err != nil {
			return RuleCheckResult{}, fmt.Errorf("解析规则兼容性报告失败: %w", err)
		}
		if report.Engine != engineModeNative && report.Engine != engineModeSuricata {
			return RuleCheckResult{}, fmt.Errorf("规则兼容性报告返回未知引擎 %q", report.Engine)
		}
		return report, nil
	}
}

func newNativeReplayFunc(binary, mode, rulesPath string) replayFunc {
	return func(ctx context.Context, pcap string, result io.Writer) error {
		cmd := exec.CommandContext(ctx, binary, "--mode="+mode, rulesPath, pcap)
		cmd.Stdout, cmd.Stderr = result, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("执行自研回扫引擎: %w", err)
		}
		return nil
	}
}

func sidSet(sids []uint32) map[uint32]struct{} {
	set := make(map[uint32]struct{}, len(sids))
	for _, sid := range sids {
		set[sid] = struct{}{}
	}
	return set
}

func runRuleCheck(ctx context.Context, cfg EngineRouterConfig) (RuleCheckResult, error) {
	checker := cfg.Checker
	if checker == nil {
		checker = nativeRuleChecker(cfg.NativeBinary)
	}
	checkCtx := ctx
	var cancel context.CancelFunc
	if cfg.CheckTimeout > 0 {
		checkCtx, cancel = context.WithTimeout(ctx, cfg.CheckTimeout)
		defer cancel()
	}
	return checker(checkCtx, cfg.Mode, cfg.RulesFile)
}

// BuildReplayFunc 根据运行模式与规则兼容性自动选择自研引擎或 Suricata 7 兼容引擎。
func BuildReplayFunc(ctx context.Context, cfg EngineRouterConfig, log *slog.Logger) (replayFunc, string, error) {
	if cfg.Mode != modeOffline && cfg.Mode != modeRetro {
		return nil, "", fmt.Errorf("不支持的回扫模式 %q（仅支持 offline 或 retro）", cfg.Mode)
	}
	if cfg.EngineMode == "" {
		cfg.EngineMode = engineModeAuto
	}
	switch cfg.EngineMode {
	case engineModeNative:
		return newNativeReplayFunc(cfg.NativeBinary, cfg.Mode, cfg.RulesFile), engineModeNative, nil
	case engineModeSuricata:
		var allowed map[uint32]struct{}
		if cfg.Mode == modeOffline && (cfg.Checker != nil || strings.TrimSpace(cfg.NativeBinary) != "") {
			report, err := runRuleCheck(ctx, cfg)
			if err != nil {
				return nil, "", err
			}
			allowed = sidSet(report.TargetSIDs)
		}
		runner, err := NewSuricataRunner(SuricataConfig{
			Binary:      cfg.SuricataBinary,
			ConfigFile:  cfg.SuricataConfig,
			RulesFile:   cfg.RulesFile,
			DetectMode:  cfg.Mode,
			AllowedSIDs: allowed,
			Now:         cfg.Now,
		})
		if err != nil {
			return nil, "", err
		}
		return runner.Replay, engineModeSuricata, nil
	case engineModeAuto:
		report, err := runRuleCheck(ctx, cfg)
		if err != nil {
			return nil, "", err
		}
		if report.Engine == engineModeNative {
			log.Info("使用自研离线回扫引擎",
				"mode", cfg.Mode, "rules", cfg.RulesFile, "rule_count", report.RuleCount)
			return newNativeReplayFunc(cfg.NativeBinary, cfg.Mode, cfg.RulesFile), engineModeNative, nil
		}
		log.Info("规则含自研引擎未支持特性，自动改用 Suricata 7 兼容引擎",
			"mode", cfg.Mode, "rules", cfg.RulesFile,
			"rule_count", report.RuleCount, "unsupported_count", report.UnsupportedCount,
			"reason", report.Reason)
		var allowed map[uint32]struct{}
		if cfg.Mode == modeOffline {
			allowed = sidSet(report.TargetSIDs)
		}
		runner, err := NewSuricataRunner(SuricataConfig{
			Binary:      cfg.SuricataBinary,
			ConfigFile:  cfg.SuricataConfig,
			RulesFile:   cfg.RulesFile,
			DetectMode:  cfg.Mode,
			AllowedSIDs: allowed,
			Now:         cfg.Now,
		})
		if err != nil {
			return nil, "", err
		}
		return runner.Replay, engineModeSuricata, nil
	default:
		return nil, "", fmt.Errorf("不支持的引擎策略 %q（仅支持 auto、native 或 suricata）", cfg.EngineMode)
	}
}

// parseShardTimestamp 解析 T26 分片文件名 probe-<实例>-<打开时刻ns>-<序号>.pcapng 中的时间戳。
func parseShardTimestamp(name string) (time.Time, bool) {
	ext := filepath.Ext(name)
	if ext != ".pcapng" && ext != ".pcap" {
		return time.Time{}, false
	}
	base := strings.TrimSuffix(name, ext)
	parts := strings.Split(base, "-")
	if len(parts) != 4 || parts[0] != "probe" {
		return time.Time{}, false
	}
	if _, err := strconv.ParseUint(parts[1], 10, 16); err != nil {
		return time.Time{}, false
	}
	ns, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || ns <= 0 {
		return time.Time{}, false
	}
	if _, err := strconv.ParseUint(parts[3], 10, 32); err != nil {
		return time.Time{}, false
	}
	return time.Unix(0, ns).UTC(), true
}

// parseTimeFlag 解析 RFC3339 或 Unix 秒级时间戳参数。
func parseTimeFlag(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), nil
	}
	if sec, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(sec, 0).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("无法解析时间参数 %q（支持 RFC3339 或 Unix 秒）", raw)
}

func inTimeRange(path string, entry fs.DirEntry, since, until time.Time) (bool, error) {
	if since.IsZero() && until.IsZero() {
		return true, nil
	}
	ts, ok := parseShardTimestamp(filepath.Base(path))
	if !ok {
		info, err := entry.Info()
		if err != nil {
			return false, fmt.Errorf("读取 PCAP 时间属性: %w", err)
		}
		ts = info.ModTime().UTC()
	}
	if !since.IsZero() && ts.Before(since) {
		return false, nil
	}
	if !until.IsZero() && ts.After(until) {
		return false, nil
	}
	return true, nil
}
