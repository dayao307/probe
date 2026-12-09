package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(ctx, os.Args[1:], logger); err != nil {
		logger.Error("离线调度退出", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	flags := flag.NewFlagSet("probe-offline", flag.ContinueOnError)
	binary := flags.String("engine", "probe-offline-replay", "自研回扫可执行文件")
	suricataBin := flags.String("suricata", defaultSuricataBinary, "Suricata 7 可执行文件路径")
	suricataCfg := flags.String("suricata-config", "", "可选 Suricata 7 YAML 配置文件（留空使用内置最小离线配置）")
	mode := flags.String("mode", modeOffline, "回扫模式：offline（T3 规则回扫）或 retro（新规则回扫）")
	engineMode := flags.String("engine-mode", engineModeAuto, "引擎选择策略：auto（自动回退 Suricata）、native 或 suricata")
	rules := flags.String("rules", "", "已发布的规则快照路径")
	captures := flags.String("pcap-dir", "", "已归档策略 PCAP 目录")
	output := flags.String("output-dir", "", "本地告警结果目录（每个规则版本独立配置）")
	sinceRaw := flags.String("since", "", "可选回扫起始时间（RFC3339 或 Unix 秒，用于新规则回扫筛选 PCAP）")
	untilRaw := flags.String("until", "", "可选回扫截止时间（RFC3339 或 Unix 秒，用于新规则回扫筛选 PCAP）")
	interval := flags.Duration("interval", 15*time.Minute, "调度间隔")
	timeout := flags.Duration("timeout", 10*time.Minute, "单个 PCAP 回扫超时")
	once := flags.Bool("once", false, "只执行一批（retro 模式默认单批执行）")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("解析调度参数: %w", err)
	}
	if flags.NArg() != 0 || *rules == "" || *captures == "" || *output == "" ||
		*interval <= 0 || *timeout <= 0 {
		return errors.New("需要 -rules、-pcap-dir、-output-dir，且调度间隔和超时必须为正数")
	}
	since, err := parseTimeFlag(*sinceRaw)
	if err != nil {
		return err
	}
	until, err := parseTimeFlag(*untilRaw)
	if err != nil {
		return err
	}
	if !since.IsZero() && !until.IsZero() && since.After(until) {
		return errors.New("-since 不能晚于 -until")
	}
	replay, selectedEngine, err := BuildReplayFunc(ctx, EngineRouterConfig{
		Mode:           *mode,
		EngineMode:     *engineMode,
		NativeBinary:   *binary,
		SuricataBinary: *suricataBin,
		SuricataConfig: *suricataCfg,
		RulesFile:      *rules,
		CheckTimeout:   *timeout,
	}, log)
	if err != nil {
		return err
	}
	log.Info("离线回扫调度启动", "mode", *mode, "engine", selectedEngine, "rules", *rules)
	s := scheduler{
		captures: *captures,
		output:   *output,
		timeout:  *timeout,
		since:    since,
		until:    until,
		log:      log,
		replay:   replay,
	}
	if *once || *mode == modeRetro {
		return s.batch(ctx)
	}
	return s.loop(ctx, *interval)
}
