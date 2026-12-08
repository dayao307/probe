package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/dayao307/probe/ctl/internal/ctlconfig"
)

type store interface {
	Init(context.Context) error
	Save(context.Context, string, []byte) (int64, error)
	Current(context.Context, string) (ctlconfig.Active, error)
	Apply(context.Context, string, int64, ctlconfig.Transport) (ctlconfig.Active, error)
	Rollback(context.Context, string, ctlconfig.Transport) (ctlconfig.Active, error)
	Reconcile(context.Context, string, ctlconfig.Transport) (ctlconfig.Active, error)
}

type command struct {
	name    string
	file    string
	version int64
	dp      ctlconfig.DataPlane
	timeout time.Duration
	upgrade upgradeCommand
}

func parse(args []string, out io.Writer) (command, error) {
	var cmd command
	fs := flag.NewFlagSet("probe-ctl", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&cmd.dp.Socket, "socket", "", "数据面控制套接字绝对路径")
	fs.StringVar(&cmd.dp.SHMDir, "shm-dir", "", "启用待评审的大对象适配器；仅供联调")
	fs.DurationVar(&cmd.timeout, "timeout", 10*time.Second, "命令超时")
	cmd.upgrade.flags(fs)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(out, "用法：probe-ctl [选项] init | save <文件> | show | apply <版本> | rollback | reconcile"+upgradeUsage+monitorUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return cmd, err
	}
	args = fs.Args()
	if len(args) == 0 || cmd.timeout <= 0 {
		return cmd, errors.New("缺少命令或超时不是正数（参见 -help）")
	}
	cmd.name = args[0]
	switch cmd.name {
	case "save":
		if len(args) != 2 {
			return cmd, errors.New("save 需要一个配置文件")
		}
		cmd.file = args[1]
	case "apply":
		if len(args) != 2 {
			return cmd, errors.New("apply 需要一个配置版本")
		}
		version, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || version <= 0 {
			return cmd, errors.New("配置版本必须为正整数")
		}
		cmd.version = version
	case "init", "show", "rollback", "reconcile":
		if len(args) != 1 {
			return cmd, errors.New("该命令不接受额外参数")
		}
	case "upgrade", "upgrade-show", "upgrade-rollback", "upgrade-reconcile":
		err := parseUpgrade(&cmd, fs, args[1:])
		return cmd, err
	default:
		return cmd, errors.New("未知命令（参见 -help）")
	}
	if cmd.name != "init" && (!filepath.IsAbs(cmd.dp.Socket) || filepath.Clean(cmd.dp.Socket) != cmd.dp.Socket) {
		return cmd, errors.New("-socket 必须是规范化的绝对路径")
	}
	return cmd, nil
}

func readConfig(path string) ([]byte, error) {
	// 非阻塞打开，防止配置路径意外指向管道而阻塞。
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("打开配置文件: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("检查配置文件: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("配置文件必须是普通文件")
	}
	payload, err := io.ReadAll(io.LimitReader(f, ctlconfig.MaxConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("读取配置文件: %w", err)
	}
	return payload, nil
}

func (cmd command) execute(ctx context.Context, s store, log *slog.Logger) error {
	instance := cmd.dp.Socket
	var active ctlconfig.Active
	var err error
	switch cmd.name {
	case "init":
		return s.Init(ctx)
	case "save":
		var payload []byte
		payload, err = readConfig(cmd.file)
		if err != nil {
			return err
		}
		var version int64
		version, err = s.Save(ctx, instance, payload)
		if err == nil {
			log.Info("配置版本已保存", "instance", instance, "version", version)
		}
		return err
	case "show":
		active, err = s.Current(ctx, instance)
	case "apply":
		active, err = s.Apply(ctx, instance, cmd.version, cmd.dp)
	case "rollback":
		active, err = s.Rollback(ctx, instance, cmd.dp)
	case "reconcile":
		active, err = s.Reconcile(ctx, instance, cmd.dp)
	}
	if err != nil {
		return err
	}
	log.Info("已确认的配置状态", "command", cmd.name, "instance", instance, "version", active.Version,
		"previous", active.Previous, "dp_version", active.DPVersion)
	return nil
}

func run(parent context.Context, args []string, dsn string, log *slog.Logger) error {
	if len(args) > 0 && args[0] == compileWorker {
		return compileRules(args[1:])
	}
	if len(args) > 0 && args[0] == "monitor" {
		return runMonitor(parent, args[1:], os.Stderr, log)
	}
	cmd, err := parse(args, os.Stderr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, cmd.timeout)
	defer cancel()
	if cmd.upgrade.kind != "" {
		return cmd.upgrade.execute(ctx, cmd.name, log)
	}
	s, err := ctlconfig.OpenStore(dsn)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return cmd.execute(ctx, s, log)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(ctx, os.Args[1:], os.Getenv("PROBE_CTL_PG_DSN"), log); err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("probe-ctl command failed", "error", err)
		os.Exit(1)
	}
}
