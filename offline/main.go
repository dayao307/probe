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
	mode := flags.String("mode", modeOffline, "Job mode: offline, retro, ioc, or metadata")
	engineMode := flags.String("engine-mode", engineModeAuto, "引擎选择策略：auto（自动回退 Suricata）、native 或 suricata")
	rules := flags.String("rules", "", "已发布的规则快照路径")
	captures := flags.String("pcap-dir", "", "已归档策略 PCAP 目录")
	output := flags.String("output-dir", "", "本地告警结果目录（每个规则版本独立配置）")
	sinceRaw := flags.String("since", "", "Scan start time (RFC3339 or Unix seconds)")
	untilRaw := flags.String("until", "", "Scan end time (RFC3339 or Unix seconds)")
	interval := flags.Duration("interval", 15*time.Minute, "调度间隔")
	timeout := flags.Duration("timeout", 10*time.Minute, "Timeout for each PCAP scan, delivery or metadata job")
	once := flags.Bool("once", false, "只执行一批（retro 模式默认单批执行）")
	chURL := flags.String("clickhouse-url", "", "ClickHouse HTTP(S) endpoint for alert writeback")
	brokers := flags.String("kafka-brokers", "", "Kafka bootstrap servers for alert delivery")
	topic := flags.String("kafka-topic", "probe.xdr.alert", "Kafka alert topic")
	device := flags.String("device-id", "", "Device ID for PCAP replay alerts")
	var metadata metadataOptions
	metadata.flags(flags)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("解析调度参数: %w", err)
	}
	if flags.NArg() != 0 || *interval <= 0 || *timeout <= 0 {
		return errors.New("unexpected arguments or nonpositive interval/timeout")
	}
	metadataJob := *mode == "ioc" || *mode == "metadata"
	if !metadataJob && (*rules == "" || *captures == "" || *output == "") {
		return errors.New("PCAP replay requires -rules, -pcap-dir and -output-dir")
	}
	if (*chURL == "") != (*brokers == "") || (metadataJob && *chURL == "") ||
		(*chURL != "" && *topic == "") {
		return errors.New("alert delivery requires -clickhouse-url, -kafka-brokers and a nonempty -kafka-topic")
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
	var delivery *alertOutput
	if *chURL != "" {
		db, err := newClickHouse(*chURL, os.Getenv("PROBE_CLICKHOUSE_USER"), os.Getenv("PROBE_CLICKHOUSE_PASSWORD"))
		if err != nil {
			return err
		}
		kafka, err := newKafkaProducer(*brokers, *topic)
		if err != nil {
			return err
		}
		defer kafka.close()
		delivery = &alertOutput{db: db, kafka: kafka}
	}
	if metadataJob {
		return metadata.run(ctx, *mode, *once, since, until, *interval, *timeout, *delivery, log)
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
		delivery: delivery,
		deviceID: *device,
	}
	if *once || *mode == modeRetro {
		return s.batch(ctx)
	}
	return s.loop(ctx, *interval)
}
