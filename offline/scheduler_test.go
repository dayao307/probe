package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func writeFixture(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBatchRetriesAndPublishes(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	for _, path := range []string{"z.pcap", "sub/a.pcapng", "sub/b.pcapng.part", "ignored.idx"} {
		writeFixture(t, filepath.Join(input, path))
	}
	if err := os.Symlink(filepath.Join(input, "z.pcap"), filepath.Join(input, "alias.pcap")); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("扫描失败")
	var calls []string
	s := scheduler{captures: input, output: output, timeout: time.Second, log: testLogger(),
		replay: func(_ context.Context, path string, w io.Writer) error {
			name := filepath.Base(path)
			calls = append(calls, name)
			if _, err := io.WriteString(w, name+"\n"); err != nil {
				return err
			}
			if name == "a.pcapng" && len(calls) == 1 {
				return failure
			}
			return nil
		}}
	if err := s.batch(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("第一批错误 = %v", err)
	}
	if files, err := os.ReadDir(filepath.Join(output, "sub")); err != nil || len(files) != 0 {
		t.Fatalf("失败不得留下结果或临时文件：%v, %v", files, err)
	}
	if err := s.batch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.pcapng", "z.pcap", "a.pcapng"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("扫描文件 = %v，期望 %v", calls, want)
	}
	for _, name := range []string{"sub/a.pcapng", "z.pcap"} {
		data, err := os.ReadFile(filepath.Join(output, name+".jsonl"))
		if err != nil || string(data) != filepath.Base(name)+"\n" {
			t.Fatalf("%s 结果 = %q, %v", name, data, err)
		}
	}
}

func TestDeadlineAndCancel(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	writeFixture(t, filepath.Join(input, "a.pcapng"))
	calls := 0
	s := scheduler{captures: input, output: output, timeout: time.Millisecond, log: testLogger(),
		replay: func(ctx context.Context, _ string, _ io.Writer) error {
			calls++
			<-ctx.Done()
			return nil
		}}
	if err := s.batch(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时错误 = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.replay = func(context.Context, string, io.Writer) error {
		calls++
		cancel()
		return nil
	}
	if err := s.loop(ctx, time.Hour); err != nil || calls != 2 {
		t.Fatalf("调度退出：%d 次调用，%v", calls, err)
	}
}

func TestRunCLI(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	writeFixture(t, filepath.Join(input, "a.pcap"))
	engine := filepath.Join(t.TempDir(), "mock-engine")
	if err := os.WriteFile(engine, []byte("#!/bin/sh\nprintf '%s\\n' '{\"record_type\":\"alert\"}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := run(ctx, []string{"-help"}, testLogger()); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"-unknown"}, testLogger()); err == nil {
		t.Fatal("未拒绝未知参数")
	}
	if err := run(ctx, nil, testLogger()); err == nil {
		t.Fatal("未拒绝缺失参数")
	}
	args := []string{"-engine", engine, "-rules", "mock.rules", "-pcap-dir", input,
		"-output-dir", output, "-once"}
	if err := run(ctx, args, testLogger()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(output, "a.pcap.jsonl")); err != nil ||
		string(data) != "{\"record_type\":\"alert\"}\n" {
		t.Fatalf("CLI 输出 = %q, %v", data, err)
	}
}
