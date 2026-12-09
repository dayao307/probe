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
	script := `#!/bin/sh
if [ "$1" = "--check" ]; then
  printf '%s\n' '{"engine":"native","mode":"offline","rule_count":1,"unsupported_count":0,"target_sids":[1]}'
  exit 0
fi
printf '%s\n' '{"record_type":"alert"}'
`
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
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

func TestRetroTimeRangeAndAutoSuricataCLI(t *testing.T) {
	input, output := t.TempDir(), t.TempDir()
	early := "probe-0-01699999000000000000-000001.pcapng"
	inRange := "probe-0-01700000000000000000-000002.pcapng"
	late := "probe-0-01700001000000000000-000003.pcapng"
	for _, name := range []string{early, inRange, late} {
		writeFixture(t, filepath.Join(input, name))
	}
	nativeMock := filepath.Join(t.TempDir(), "mock-native")
	if err := os.WriteFile(nativeMock, []byte(`#!/bin/sh
if [ "$1" = "--check" ]; then
  printf '%s\n' '{"engine":"suricata","mode":"retro","rule_count":1,"unsupported_count":1,"reason":"dsize","target_sids":[9001]}'
  exit 2
fi
exit 2
`), 0o700); err != nil {
		t.Fatal(err)
	}
	suriMock := writeMockSuricata(t, `#!/bin/sh
logdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -l) logdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s\n' '{"timestamp":"2023-11-14T22:13:20Z","event_type":"alert","src_ip":"10.0.0.1","src_port":1111,"dest_ip":"10.0.0.2","dest_port":443,"proto":"TCP","alert":{"signature_id":9001,"rev":1,"signature":"0day retro","category":"Exploit","severity":1}}' > "$logdir/eve.json"
`)
	rules := filepath.Join(t.TempDir(), "0day.rules")
	writeFixture(t, rules)

	// since > until 应报错。
	if err := run(context.Background(), []string{
		"-engine", nativeMock, "-suricata", suriMock, "-mode", "retro",
		"-rules", rules, "-pcap-dir", input, "-output-dir", output,
		"-since", "1700000500", "-until", "1700000000",
	}, testLogger()); err == nil {
		t.Fatal("-since 晚于 -until 应报错")
	}

	// 新规则回扫仅扫描时间范围内的分片，且自动切换 Suricata 输出 detect_mode=retro。
	args := []string{
		"-engine", nativeMock, "-suricata", suriMock, "-mode", "retro",
		"-rules", rules, "-pcap-dir", input, "-output-dir", output,
		"-since", "1699999500", "-until", "1700000500",
	}
	if err := run(context.Background(), args, testLogger()); err != nil {
		t.Fatalf("retro CLI 失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(output, early+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("时间范围之前的分片不应被扫描: %v", err)
	}
	if _, err := os.Stat(filepath.Join(output, late+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("时间范围之后的分片不应被扫描: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(output, inRange+".jsonl"))
	if err != nil {
		t.Fatalf("范围内分片应输出结果: %v", err)
	}
	if len(data) == 0 || !bytesContains(data, []byte(`"detect_mode":"retro"`)) ||
		!bytesContains(data, []byte(`"rule_id":9001`)) {
		t.Fatalf("retro 告警内容不符: %s", data)
	}
}

func bytesContains(b, sub []byte) bool {
	return len(sub) == 0 || (len(b) >= len(sub) && stringIndex(string(b), string(sub)) >= 0)
}

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
