package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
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
	rules := flags.String("rules", "", "已发布的规则快照路径")
	captures := flags.String("pcap-dir", "", "已归档策略 PCAP 目录")
	output := flags.String("output-dir", "", "本地告警结果目录（每个规则版本独立配置）")
	interval := flags.Duration("interval", 15*time.Minute, "调度间隔")
	timeout := flags.Duration("timeout", 10*time.Minute, "单个 PCAP 回扫超时")
	once := flags.Bool("once", false, "只执行一批")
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
	s := scheduler{
		captures: *captures,
		output:   *output,
		timeout:  *timeout,
		log:      log,
		replay: func(ctx context.Context, pcap string, result io.Writer) error {
			cmd := exec.CommandContext(ctx, *binary, *rules, pcap)
			cmd.Stdout, cmd.Stderr = result, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("执行自研回扫引擎: %w", err)
			}
			return nil
		},
	}
	if *once {
		return s.batch(ctx)
	}
	return s.loop(ctx, *interval)
}
