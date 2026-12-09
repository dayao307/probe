package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBuildReplayFuncAutoRouting(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.rules")
	pcap := filepath.Join(t.TempDir(), "a.pcap")
	writeFixture(t, rules)
	writeFixture(t, pcap)

	mockSuri := writeMockSuricata(t, `#!/bin/sh
logdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -l) logdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cat > "$logdir/eve.json" <<'EOF'
{"timestamp":"2026-12-09T09:00:00Z","event_type":"alert","src_ip":"10.0.0.1","src_port":1000,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","alert":{"signature_id":100,"rev":1,"signature":"T1 helper","severity":2}}
{"timestamp":"2026-12-09T09:00:01Z","event_type":"alert","src_ip":"10.0.0.1","src_port":1000,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","alert":{"signature_id":200,"rev":1,"signature":"T3 unsupported","severity":1}}
EOF
`)

	// offline 模式自动回退 Suricata 时，应仅输出 TargetSIDs 中的 T3 告警。
	replayFn, engine, err := BuildReplayFunc(context.Background(), EngineRouterConfig{
		Mode:           modeOffline,
		EngineMode:     engineModeAuto,
		SuricataBinary: mockSuri,
		RulesFile:      rules,
		Checker: func(context.Context, string, string) (RuleCheckResult, error) {
			return RuleCheckResult{
				Engine:           engineModeSuricata,
				Mode:             modeOffline,
				RuleCount:        1,
				UnsupportedCount: 1,
				Reason:           "unsupported keyword dsize",
				TargetSIDs:       []uint32{200},
			}, nil
		},
	}, testLogger())
	if err != nil || engine != engineModeSuricata {
		t.Fatalf("BuildReplayFunc = (%q, %v)，期望 suricata", engine, err)
	}
	var out bytes.Buffer
	if err := replayFn(context.Background(), pcap, &out); err != nil {
		t.Fatalf("回退 Suricata 回扫失败: %v", err)
	}
	var alert OfflineAlert
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &alert); err != nil {
		t.Fatalf("解析输出失败: %v", err)
	}
	if alert.RuleID != 200 || alert.DetectMode != modeOffline {
		t.Fatalf("T3 SID 过滤结果不符: %+v", alert)
	}

	// 强制 -engine-mode=suricata 且 mode=offline 时，同样只输出 T3 告警，不泄漏 T1/T2 规则命中。
	forcedFn, forcedEngine, err := BuildReplayFunc(context.Background(), EngineRouterConfig{
		Mode:           modeOffline,
		EngineMode:     engineModeSuricata,
		SuricataBinary: mockSuri,
		RulesFile:      rules,
		Checker: func(context.Context, string, string) (RuleCheckResult, error) {
			return RuleCheckResult{
				Engine:     engineModeNative,
				Mode:       modeOffline,
				RuleCount:  1,
				TargetSIDs: []uint32{200},
			}, nil
		},
	}, testLogger())
	if err != nil || forcedEngine != engineModeSuricata {
		t.Fatalf("forced suricata BuildReplayFunc = (%q, %v)", forcedEngine, err)
	}
	out.Reset()
	if err := forcedFn(context.Background(), pcap, &out); err != nil {
		t.Fatalf("强制 Suricata offline 回扫失败: %v", err)
	}
	var forcedAlert OfflineAlert
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &forcedAlert); err != nil {
		t.Fatalf("解析强制 Suricata 输出失败: %v", err)
	}
	if forcedAlert.RuleID != 200 || forcedAlert.DetectMode != modeOffline {
		t.Fatalf("强制 Suricata offline T3 过滤不符: %+v", forcedAlert)
	}

	// offline 模式若无任何 T3 规则，应过滤掉全部非 T3 告警。
	emptyT3Fn, _, err := BuildReplayFunc(context.Background(), EngineRouterConfig{
		Mode:           modeOffline,
		EngineMode:     engineModeSuricata,
		SuricataBinary: mockSuri,
		RulesFile:      rules,
		Checker: func(context.Context, string, string) (RuleCheckResult, error) {
			return RuleCheckResult{Engine: engineModeSuricata, Mode: modeOffline}, nil
		},
	}, testLogger())
	if err != nil {
		t.Fatalf("empty T3 BuildReplayFunc 失败: %v", err)
	}
	out.Reset()
	if err := emptyT3Fn(context.Background(), pcap, &out); err != nil {
		t.Fatalf("empty T3 回扫失败: %v", err)
	}
	if len(bytes.TrimSpace(out.Bytes())) != 0 {
		t.Fatalf("无 T3 规则时不应输出非 T3 告警，实际: %s", out.String())
	}

	// retro 模式自动回退 Suricata 时，输出规则文件中全部规则告警，detect_mode=retro。
	retroFn, retroEngine, err := BuildReplayFunc(context.Background(), EngineRouterConfig{
		Mode:           modeRetro,
		EngineMode:     engineModeAuto,
		SuricataBinary: mockSuri,
		RulesFile:      rules,
		CheckTimeout:   time.Second,
		Checker: func(context.Context, string, string) (RuleCheckResult, error) {
			return RuleCheckResult{
				Engine:           engineModeSuricata,
				Mode:             modeRetro,
				RuleCount:        2,
				UnsupportedCount: 1,
				TargetSIDs:       []uint32{100, 200},
			}, nil
		},
	}, testLogger())
	if err != nil || retroEngine != engineModeSuricata {
		t.Fatalf("retro BuildReplayFunc = (%q, %v)", retroEngine, err)
	}
	out.Reset()
	if err := retroFn(context.Background(), pcap, &out); err != nil {
		t.Fatalf("retro 回扫失败: %v", err)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("retro 模式应输出 2 条告警，实际 %d", len(lines))
	}

	// 非法参数检查。
	if _, _, err := BuildReplayFunc(context.Background(), EngineRouterConfig{Mode: "bad"}, testLogger()); err == nil {
		t.Fatal("未知 mode 应报错")
	}
	if _, _, err := BuildReplayFunc(context.Background(), EngineRouterConfig{Mode: modeOffline, EngineMode: "bad"}, testLogger()); err == nil {
		t.Fatal("未知 engine-mode 应报错")
	}
	checkErr := errors.New("syntax error")
	if _, _, err := BuildReplayFunc(context.Background(), EngineRouterConfig{
		Mode:       modeOffline,
		EngineMode: engineModeAuto,
		RulesFile:  rules,
		Checker:    func(context.Context, string, string) (RuleCheckResult, error) { return RuleCheckResult{}, checkErr },
	}, testLogger()); !errors.Is(err, checkErr) {
		t.Fatalf("checker 错误未透传: %v", err)
	}
}

func TestNativeRuleCheckerWithMockBinary(t *testing.T) {
	mock := filepath.Join(t.TempDir(), "mock-native")
	script := `#!/bin/sh
case "$3" in
  *unsupported*)
    printf '%s\n' '{"engine":"suricata","mode":"retro","rule_count":1,"unsupported_count":1,"reason":"dsize","target_sids":[815]}'
    exit 2
    ;;
  *bad*)
    echo "Invalid rule on line 1" >&2
    exit 1
    ;;
  *)
    printf '%s\n' '{"engine":"native","mode":"retro","rule_count":1,"unsupported_count":0,"target_sids":[811]}'
    exit 0
    ;;
esac
`
	if err := os.WriteFile(mock, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	checker := nativeRuleChecker(mock)
	res, err := checker(context.Background(), modeRetro, "ok.rules")
	if err != nil || res.Engine != engineModeNative {
		t.Fatalf("native 检查结果 = (%+v, %v)", res, err)
	}
	res, err = checker(context.Background(), modeRetro, "unsupported.rules")
	if err != nil || res.Engine != engineModeSuricata || len(res.TargetSIDs) != 1 || res.TargetSIDs[0] != 815 {
		t.Fatalf("suricata 回退检查结果 = (%+v, %v)", res, err)
	}
	if _, err := checker(context.Background(), modeRetro, "bad.rules"); err == nil {
		t.Fatal("语法错误应报错")
	}
}

func TestShardTimestampAndTimeRange(t *testing.T) {
	ts, ok := parseShardTimestamp("probe-0-01700000000000000000-000001.pcapng")
	if !ok || ts.Unix() != 1700000000 {
		t.Fatalf("parseShardTimestamp = (%v, %v)", ts, ok)
	}
	if _, ok := parseShardTimestamp("regular.pcap"); ok {
		t.Fatal("普通文件名不应解析为 T26 分片")
	}
	if _, ok := parseShardTimestamp("probe-0-notnum-000001.pcapng"); ok {
		t.Fatal("非法时间戳不应解析成功")
	}

	since, err := parseTimeFlag("1700000000")
	if err != nil || since.Unix() != 1700000000 {
		t.Fatalf("parseTimeFlag unix = (%v, %v)", since, err)
	}
	until, err := parseTimeFlag("2023-11-14T22:30:00Z")
	if err != nil || until.Unix() <= since.Unix() {
		t.Fatalf("parseTimeFlag rfc3339 = (%v, %v)", until, err)
	}
	if _, err := parseTimeFlag("not-a-time"); err == nil {
		t.Fatal("非法时间参数应报错")
	}
}

func TestNativeRuleCheckerWithRealBinary(t *testing.T) {
	realBin := filepath.Join("..", "build", "native", "offline", "probe-offline-replay")
	if _, err := os.Stat(realBin); err != nil {
		t.Skip("probe-offline-replay 未构建，跳过真实 C 引擎检查集成测试")
	}
	dir := t.TempDir()
	supportedRules := filepath.Join(dir, "supported.rules")
	if err := os.WriteFile(supportedRules, []byte(
		"alert tcp any any -> any any (content:\"GET \"; sid:9101; msg:\"ok\";)\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	unsupportedRules := filepath.Join(dir, "unsupported.rules")
	if err := os.WriteFile(unsupportedRules, []byte(
		"alert tcp any any -> any any (dsize:2; sid:9102; msg:\"unsup\";)\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	checker := nativeRuleChecker(realBin)
	res, err := checker(context.Background(), modeRetro, supportedRules)
	if err != nil || res.Engine != engineModeNative || len(res.TargetSIDs) != 1 || res.TargetSIDs[0] != 9101 {
		t.Fatalf("真实引擎 supported 检查不符: (%+v, %v)", res, err)
	}
	res, err = checker(context.Background(), modeRetro, unsupportedRules)
	if err != nil || res.Engine != engineModeSuricata || res.UnsupportedCount != 1 ||
		len(res.TargetSIDs) != 1 || res.TargetSIDs[0] != 9102 {
		t.Fatalf("真实引擎 unsupported 检查不符: (%+v, %v)", res, err)
	}
}
