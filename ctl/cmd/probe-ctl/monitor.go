package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"

	"github.com/dayao307/probe/ctl/internal/ctlmon"
)

const monitorUsage = " | monitor -config <JSON>"

// runMonitor 运行常驻监视（看门狗、统计、Prometheus、告警），直到收到 SIGINT/SIGTERM。
// runMonitor runs the resident monitor (watchdog, stats, Prometheus, alarms) until SIGINT/SIGTERM.
func runMonitor(ctx context.Context, args []string, out io.Writer, log *slog.Logger) error {
	fs := flag.NewFlagSet("probe-ctl monitor", flag.ContinueOnError)
	fs.SetOutput(out)
	path := fs.String("config", "", "监视配置 JSON 文件")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || fs.NArg() != 0 {
		return errors.New("monitor 需要 -config <文件>，且不接受其他参数")
	}
	cfg, err := ctlmon.LoadConfig(*path)
	if err != nil {
		return err
	}
	return ctlmon.New(cfg, os.Getenv("PROBE_CTL_REDIS_PASSWORD"), log).Run(ctx)
}
