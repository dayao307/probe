package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeMockSuricata(t *testing.T, script string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mock-suricata")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestSuricataRunnerEndToEnd(t *testing.T) {
	argsLog := filepath.Join(t.TempDir(), "args.txt")
	mock := writeMockSuricata(t, `#!/bin/sh
set -e
printf '%s\n' "$@" > "`+argsLog+`"
logdir=""
cfg=""
while [ $# -gt 0 ]; do
  case "$1" in
    -l) logdir="$2"; shift 2 ;;
    -c) cfg="$2"; shift 2 ;;
    *) shift ;;
  esac
done
test -f "$cfg"
cat > "$logdir/eve.json" <<'EOF'
{"timestamp":"2026-12-09T09:00:00.000000+0000","flow_id":42,"event_type":"http","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"TCP"}
{"timestamp":"2026-12-09T09:00:01.000000+0000","flow_id":42,"event_type":"alert","src_ip":"10.0.0.1","src_port":12345,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","app_proto":"http","alert":{"action":"allowed","signature_id":830,"rev":1,"signature":"Retro HTTP Admin","category":"Web Application Attack","severity":1}}
EOF
`)
	rules := filepath.Join(t.TempDir(), "retro.rules")
	pcap := filepath.Join(t.TempDir(), "sample.pcap")
	writeFixture(t, rules)
	writeFixture(t, pcap)

	runner, err := NewSuricataRunner(SuricataConfig{
		Binary:     mock,
		RulesFile:  rules,
		DetectMode: modeRetro,
		Now:        func() time.Time { return time.Date(2026, 12, 9, 9, 1, 1, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runner.Replay(context.Background(), pcap, &out); err != nil {
		t.Fatalf("Suricata Replay 失败: %v", err)
	}
	var alert OfflineAlert
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &alert); err != nil {
		t.Fatalf("解析输出告警失败: %v", err)
	}
	if alert.RuleID != 830 || alert.DetectMode != modeRetro || alert.DetectDelayS != 60 || alert.PcapRef != "sample.pcap" {
		t.Fatalf("告警不符: %+v", alert)
	}

	recorded, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	argText := string(recorded)
	for _, want := range []string{"-S", rules, "-r", pcap, "-k", "none", "--runmode", "single", "--init-errors-fatal", "unix-command.enabled=no"} {
		if !strings.Contains(argText, want) {
			t.Fatalf("Suricata 参数缺少 %q，实际:\n%s", want, argText)
		}
	}

	for _, group := range []string{
		"HOME_NET:", "EXTERNAL_NET:", "HTTP_SERVERS:", "SMTP_SERVERS:",
		"SQL_SERVERS:", "DNS_SERVERS:", "TELNET_SERVERS:", "DC_SERVERS:",
	} {
		if !strings.Contains(minimalSuricataYAML, group) {
			t.Fatalf("默认 Suricata 配置缺少标准变量组 %s", group)
		}
	}
}

func TestSuricataRunnerErrors(t *testing.T) {
	if _, err := NewSuricataRunner(SuricataConfig{}); err == nil {
		t.Fatal("缺少规则文件应报错")
	}

	rules := filepath.Join(t.TempDir(), "r.rules")
	pcap := filepath.Join(t.TempDir(), "a.pcap")
	writeFixture(t, rules)
	writeFixture(t, pcap)

	failBin := writeMockSuricata(t, "#!/bin/sh\necho 'bad rule syntax' >&2\nexit 1\n")
	runner, err := NewSuricataRunner(SuricataConfig{Binary: failBin, RulesFile: rules})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Replay(context.Background(), "", &bytes.Buffer{}); err == nil {
		t.Fatal("空 PCAP 路径应报错")
	}
	if err := runner.Replay(context.Background(), pcap, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "bad rule syntax") {
		t.Fatalf("应返回 Suricata stderr 诊断，实际: %v", err)
	}

	noEveBin := writeMockSuricata(t, "#!/bin/sh\nexit 0\n")
	noEveRunner, err := NewSuricataRunner(SuricataConfig{Binary: noEveBin, RulesFile: rules})
	if err != nil {
		t.Fatal(err)
	}
	if err := noEveRunner.Replay(context.Background(), pcap, &bytes.Buffer{}); err == nil {
		t.Fatal("未生成 eve.json 应报错")
	}

	slowBin := writeMockSuricata(t, "#!/bin/sh\nexec sleep 5\n")
	slowRunner, err := NewSuricataRunner(SuricataConfig{Binary: slowBin, RulesFile: rules})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := slowRunner.Replay(ctx, pcap, &bytes.Buffer{}); err == nil {
		t.Fatal("超时应中止 Suricata 进程")
	}
}

func TestSuricataRunnerCustomConfigWrapper(t *testing.T) {
	dir := t.TempDir()
	customYAML := filepath.Join(dir, "custom.yaml")
	yamlBody := `%YAML 1.1
---
outputs:
  - eve-log:
      enabled: no
      filename: /var/log/suricata/disabled.json
      xff:
        enabled: yes
  - eve-log:
      enabled: yes
      filename: /var/log/suricata/dns-only.json
      types:
        - dns
`
	if err := os.WriteFile(customYAML, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "r.rules")
	pcap := filepath.Join(dir, "a.pcap")
	writeFixture(t, rules)
	writeFixture(t, pcap)

	argsLog := filepath.Join(dir, "custom-args.txt")
	overrideCopy := filepath.Join(dir, "captured-override.yaml")
	mock := writeMockSuricata(t, `#!/bin/sh
set -e
printf '%s\n' "$@" > "`+argsLog+`"
logdir=""
inc=""
while [ $# -gt 0 ]; do
  case "$1" in
    -l) logdir="$2"; shift 2 ;;
    --include) inc="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cp "$inc" "`+overrideCopy+`"
cat > "$logdir/eve.json" <<'EOF'
{"timestamp":"2026-12-09T09:00:01.000000+0000","flow_id":99,"event_type":"alert","src_ip":"10.0.0.1","src_port":1234,"dest_ip":"10.0.0.2","dest_port":443,"proto":"TCP","alert":{"signature_id":888,"rev":1,"signature":"Custom Config Alert","severity":2}}
EOF
`)
	runner, err := NewSuricataRunner(SuricataConfig{
		Binary:     mock,
		ConfigFile: customYAML,
		RulesFile:  rules,
		DetectMode: modeRetro,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runner.Replay(context.Background(), pcap, &out); err != nil {
		t.Fatalf("自定义配置覆写回扫失败: %v", err)
	}
	var alert OfflineAlert
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &alert); err != nil {
		t.Fatalf("解析输出告警失败: %v", err)
	}
	if alert.RuleID != 888 {
		t.Fatalf("自定义配置告警不符: %+v", alert)
	}

	recordedArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(recordedArgs), "-c\n"+customYAML+"\n--include\n") {
		t.Fatalf("应保留自定义配置为 -c 主配置并通过 --include 覆写输出，实际参数:\n%s", string(recordedArgs))
	}
	argLines := strings.Split(strings.TrimSpace(string(recordedArgs)), "\n")
	for i := 0; i+1 < len(argLines); i++ {
		if argLines[i] == "--include" && !filepath.IsAbs(argLines[i+1]) {
			t.Fatalf("--include 路径必须为绝对路径，实际: %q", argLines[i+1])
		}
	}
	overrideBytes, err := os.ReadFile(overrideCopy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(overrideBytes), "filename: eve.json") {
		t.Fatalf("覆写配置未指定 eve.json:\n%s", string(overrideBytes))
	}

	missingRunner, err := NewSuricataRunner(SuricataConfig{
		Binary:     mock,
		ConfigFile: filepath.Join(dir, "missing.yaml"),
		RulesFile:  rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := missingRunner.Replay(context.Background(), pcap, &bytes.Buffer{}); err == nil {
		t.Fatal("不存在的自定义 Suricata 配置应报错")
	}
}
