package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

type replayFunc func(context.Context, string, io.Writer) error

type scheduler struct {
	captures, output string
	timeout          time.Duration
	since, until     time.Time
	log              *slog.Logger
	replay           replayFunc
	delivery         *alertOutput
	deviceID         string
}

func (s scheduler) loop(ctx context.Context, interval time.Duration) error {
	ticks := time.NewTicker(interval)
	defer ticks.Stop()
	for ctx.Err() == nil {
		if err := s.batch(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("回扫批次未全部完成", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-ticks.C:
		}
	}
	return nil
}

func (s scheduler) batch(ctx context.Context) error {
	var firstFailure error
	failed := 0
	err := filepath.WalkDir(s.captures, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == s.captures && !entry.IsDir() {
			return errors.New("策略 PCAP 根路径必须是目录")
		}
		ext := filepath.Ext(path)
		if !entry.Type().IsRegular() || (ext != ".pcap" && ext != ".pcapng") {
			return nil
		}
		matched, err := inTimeRange(path, entry, s.since, s.until)
		if err != nil {
			return err
		}
		if !matched {
			return nil
		}
		relative, err := filepath.Rel(s.captures, path)
		if err != nil {
			return err
		}
		if err := s.scan(ctx, path, filepath.Join(s.output, relative+".jsonl")); err != nil {
			s.log.Error("PCAP 回扫失败", "path", relative, "error", err)
			if firstFailure == nil {
				firstFailure = fmt.Errorf("%s: %w", relative, err)
			}
			failed++
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("遍历策略 PCAP: %w", err)
	}
	if failed != 0 {
		return fmt.Errorf("%d 个回扫失败，首个错误: %w", failed, firstFailure)
	}
	return nil
}

func (s scheduler) scan(ctx context.Context, pcap, target string) error {
	if entry, err := os.Lstat(target); err == nil {
		if !entry.Mode().IsRegular() {
			return errors.New("告警结果路径不是普通文件")
		}
		return s.deliver(ctx, pcap, target)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("查询告警结果: %w", err)
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("创建结果目录: %w", err)
	}
	file, err := os.CreateTemp(dir, ".replay-*")
	if err != nil {
		return fmt.Errorf("创建临时结果: %w", err)
	}
	defer func() {
		if err := os.Remove(file.Name()); err != nil {
			s.log.Warn("删除临时结果失败", "path", file.Name(), "error", err)
		}
	}()
	job, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	replayErr := s.replay(job, pcap, file)
	closeErr := file.Close()
	if err := job.Err(); err != nil {
		return fmt.Errorf("回扫中止: %w", err)
	}
	if replayErr != nil {
		return fmt.Errorf("引擎回扫未完成: %w", replayErr)
	}
	if closeErr != nil {
		return fmt.Errorf("关闭临时结果: %w", closeErr)
	}
	if err := os.Link(file.Name(), target); err != nil {
		// 并发运行时不得覆盖另一进程已发布的结果。
		if entry, statErr := os.Lstat(target); !errors.Is(err, fs.ErrExist) || statErr != nil ||
			!entry.Mode().IsRegular() {
			return fmt.Errorf("发布告警结果: %w", err)
		}
	}
	s.log.Info("PCAP 回扫完成", "pcap", pcap, "result", target)
	return s.deliver(ctx, pcap, target)
}
