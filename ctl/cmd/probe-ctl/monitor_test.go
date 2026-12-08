package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestRunMonitor(t *testing.T) {
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	for _, args := range [][]string{{"monitor"}, {"monitor", "-config", "a", "extra"}, {"monitor", "-bad"},
		{"monitor", "-config", filepath.Join(t.TempDir(), "missing.json")}} {
		if err := run(context.Background(), args, "", log); err == nil {
			t.Fatalf("无效参数被接受: %v", args)
		}
	}
	path := filepath.Join(t.TempDir(), "monitor.json")
	cfg := `{"instances":[{"name":"dp0","stats_shm":"/nonexistent/dp-stats","unit":"probe-dp.service"}],
		"metrics_listen":"127.0.0.1:0","systemctl":"/bin/true"}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t.Setenv("NOTIFY_SOCKET", "")
	if err := run(ctx, []string{"monitor", "-config", path}, "", log); err != nil {
		t.Fatal(err)
	}
}
