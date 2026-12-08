// author : devin_ai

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
	"path/filepath"
	"syscall"
	"time"

	"github.com/dayao307/probe/ctl/internal/ctlupgrade"
	"github.com/dayao307/probe/ctl/rulecomp"
)

const (
	compileWorker = "_compile-rules"
	upgradeUsage  = " | upgrade <组件> <清单> <签名> <载荷> | upgrade-show <组件> | upgrade-rollback <组件> | upgrade-reconcile <组件>"
)

type upgradeCommand struct {
	root, key, socket, programHook string
	kind                           ctlupgrade.Kind
	sources                        ctlupgrade.Sources
}

func (u *upgradeCommand) flags(fs *flag.FlagSet) {
	fs.StringVar(&u.root, "upgrade-root", "", "升级私有状态目录绝对路径")
	fs.StringVar(&u.key, "upgrade-key", "", "本地原始 Ed25519 公钥文件")
	fs.StringVar(&u.socket, "library-socket", "", "待评审库切换套接字；仅供联调")
	fs.StringVar(&u.programHook, "program-hook", "", "可信的程序重启/健康检查钩子绝对路径")
}

func parseUpgrade(cmd *command, fs *flag.FlagSet, args []string) error {
	u := &cmd.upgrade
	want := 1
	if cmd.name == "upgrade" {
		want = 4
	}
	if len(args) != want {
		return fmt.Errorf("invalid arguments for %s (see -help)", cmd.name)
	}
	kind, err := ctlupgrade.ParseKind(args[0])
	if err != nil {
		return err
	}
	u.kind = kind
	if !absolute(u.root) {
		return errors.New("-upgrade-root must be a clean absolute path")
	}
	explicitTimeout := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			explicitTimeout = true
		}
	})
	if !explicitTimeout {
		cmd.timeout = 2 * time.Minute
	}
	if cmd.name == "upgrade-show" {
		return nil
	}
	if kind == ctlupgrade.Program && !absolute(u.programHook) {
		return errors.New("program activation requires -program-hook with a clean absolute path")
	}
	if kind != ctlupgrade.Program && !absolute(u.socket) {
		return errors.New("library activation requires -library-socket with a clean absolute path")
	}
	if cmd.name == "upgrade" {
		if u.key == "" {
			return errors.New("upgrade requires -upgrade-key")
		}
		u.sources = ctlupgrade.Sources{Manifest: args[1], Signature: args[2], Payload: args[3]}
	}
	return nil
}

func absolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

func (u upgradeCommand) execute(ctx context.Context, action string, log *slog.Logger) error {
	activate := ctlupgrade.LibraryAdapter(u.socket)
	if u.kind == ctlupgrade.Program {
		activate = ctlupgrade.ProgramAdapter(u.programHook)
	}
	manager := ctlupgrade.Manager{Root: u.root, Kind: u.kind, KeyPath: u.key,
		Compile: scheduleCompile, Activate: activate}
	var state ctlupgrade.State
	var err error
	switch action {
	case "upgrade":
		state, err = manager.Upgrade(ctx, u.sources)
	case "upgrade-show":
		state, err = manager.Show(ctx)
	case "upgrade-rollback":
		state, err = manager.Rollback(ctx)
	case "upgrade-reconcile":
		state, err = manager.Reconcile(ctx)
	}
	if err != nil {
		return err
	}
	log.Info("confirmed upgrade state", "command", action, "kind", u.kind, "state", state)
	return nil
}

func scheduleCompile(ctx context.Context, source, output string) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate rule compiler worker: %w", err)
	}
	cmd := exec.CommandContext(ctx, self, compileWorker, source, output)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return errors.Join(fmt.Errorf("run rule compiler worker: %w", err), ctx.Err())
	}
	return nil
}

func compileRules(args []string) error {
	if len(args) != 2 {
		return errors.New("rule compiler worker requires source and output paths")
	}
	source, err := os.OpenFile(args[0], os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open staged rule source: %w", err)
	}
	defer source.Close()
	if info, err := source.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.New("staged rule source must be a regular file")
	}
	rules, err := io.ReadAll(io.LimitReader(source, ctlupgrade.MaxRuleSourceSize+1))
	if err != nil {
		return fmt.Errorf("read staged rule source: %w", err)
	}
	if len(rules) > ctlupgrade.MaxRuleSourceSize {
		return errors.New("staged rule source exceeds size limit")
	}
	db, err := rulecomp.Compile(rules, rulecomp.Options{DefaultMode: rulecomp.ModeBlock})
	if err != nil {
		return fmt.Errorf("compile native rule image: %w", err)
	}
	if s := db.Stats; s.Rejected+s.Unsupported+s.NoFastPattern != 0 {
		return fmt.Errorf("rule image would omit rules (rejected=%d unsupported=%d without_fast_pattern=%d)",
			s.Rejected, s.Unsupported, s.NoFastPattern)
	}
	f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create compiled rule image: %w", err)
	}
	_, err = f.Write(db.Image)
	return errors.Join(err, f.Close())
}
