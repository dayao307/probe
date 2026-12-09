package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dayao307/probe/ana"
)

func TestRun(t *testing.T) {
	input := strings.NewReader(`
{"start_unix_s":1,"duration_s":1}
{"start_unix_s":2,"duration_s":1,"traffic":[{"kind":"udp_flood","dst_ip":"192.0.2.1","packets":50000},{"kind":"udp_flood","dst_ip":"192.0.2.2","packets":1}]}
`)
	var output, logs bytes.Buffer
	config := ana.DefaultConfig()
	config.MaxBaselineKeys = 1
	if err := run(input, &output, slog.New(slog.NewJSONHandler(&logs, nil)), config); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(&output)
	var finding ana.Finding
	if err := decoder.Decode(&finding); err != nil {
		t.Fatal(err)
	}
	if finding.Kind != "udp_flood" || finding.Count != 50000 || finding.Target.String() != "192.0.2.1" || decoder.More() {
		t.Fatalf("意外的检测结果: %+v", finding)
	}
	if !strings.Contains(logs.String(), `"untracked_baseline_keys":1`) {
		t.Fatalf("缺少容量告警: %s", &logs)
	}
}

func TestInvalidInput(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	for _, tc := range []struct{ input, want string }{
		{`{"extra":true}`, "第 1 行解码窗口"},
		{`{} {}`, "预期只有一个 JSON 对象"},
		{`{}`, "第 1 行分析窗口"},
	} {
		if err := run(strings.NewReader(tc.input), io.Discard, logger, ana.DefaultConfig()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("输入 %q，预期错误 %q，实际 %v", tc.input, tc.want, err)
		}
	}
}

type brokenStream struct{}

func (brokenStream) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (brokenStream) Read([]byte) (int, error)  { return 0, io.ErrUnexpectedEOF }

func TestStreamErrors(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	input := strings.NewReader(`{"start_unix_s":1,"duration_s":1,"traffic":[{"kind":"icmp_flood","dst_ip":"192.0.2.1","packets":10000}]}`)
	if err := run(input, brokenStream{}, logger, ana.DefaultConfig()); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("输出错误: %v", err)
	}
	if err := run(brokenStream{}, io.Discard, logger, ana.DefaultConfig()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("输入错误: %v", err)
	}
	if err := run(strings.NewReader(""), io.Discard, logger, ana.Config{}); err == nil || !strings.Contains(err.Error(), "初始化探测器") {
		t.Fatalf("配置错误: %v", err)
	}
}

func TestConfigured(t *testing.T) {
	if got, err := configured(""); err != nil || got != ana.DefaultConfig() {
		t.Fatalf("默认配置: %+v, %v", got, err)
	}
	config := filepath.Join(t.TempDir(), "config.json")
	if _, err := configured(config); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("缺失配置错误: %v", err)
	}
	if err := os.WriteFile(config, []byte(`{"auth_window_s":5}`), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := configured(config)
	want := ana.DefaultConfig()
	want.AuthWindow = 5
	if err != nil || got != want {
		t.Fatalf("覆盖配置: %+v, %v", got, err)
	}
	if err := os.WriteFile(config, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := configured(config); err == nil || !strings.Contains(err.Error(), "解析配置") {
		t.Fatalf("无效配置错误: %v", err)
	}
}
