package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestConvertEVEReaderFullAndFiltering(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	payloadBytes := []byte("GET /admin HTTP/1.1\r\nHost: example.test\r\n\r\n")
	payloadB64 := base64.StdEncoding.EncodeToString(payloadBytes)

	eveInput := strings.Join([]string{
		"",
		`{"timestamp":"2026-12-09T09:50:00.123456+0000","flow_id":9001,"event_type":"flow","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","proto":"TCP"}`,
		`{"timestamp":"2026-12-09T09:55:00.500000+0000","flow_id":9001,"event_type":"alert","src_ip":"10.0.0.1","src_port":54321,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","app_proto":"http","vlan":[100,200],"payload":"` + payloadB64 + `","alert":{"action":"allowed","signature_id":2001,"rev":4,"signature":"ET EXPLOIT Log4j","category":"Attempted Administrator Privilege Gain","severity":1,"metadata":{"cve":["CVE_2021_44228","CVE-2021-44228","CVE-2021-45046"],"mitre_tactic_id":["TA0001"],"mitre_technique_id":["T1190"],"attack_result":"attempt"}}}`,
		`{"timestamp":"2026-12-09T09:56:00Z","flow_id":9002,"event_type":"alert","src_ip":"2001:db8::1","src_port":53000,"dest_ip":"2001:db8::2","dest_port":53,"proto":"UDP","app_proto":"failed","alert":{"action":"allowed","signature_id":2002,"rev":1,"signature":"Filtered Out","category":"Misc","severity":9}}`,
		`{"timestamp":"2026-12-09T10:05:00+0000","flow_id":0,"event_type":"alert","src_ip":"10.0.0.3","dest_ip":"10.0.0.4","proto":"IPV6-ICMP","alert":{"action":"allowed","signature_id":2003,"rev":2,"signature":"Future Packet","category":"ICMP","severity":0}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	count, err := ConvertEVEReader(strings.NewReader(eveInput), &out, EVEConvertOptions{
		DetectMode:  modeRetro,
		PcapRef:     "probe-0-01700000000000000000-000001.pcapng",
		AllowedSIDs: map[uint32]struct{}{2001: {}, 2003: {}},
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("ConvertEVEReader 失败: %v", err)
	}
	if count != 2 {
		t.Fatalf("告警条数 = %d，期望 2", count)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("输出行数 = %d，期望 2", len(lines))
	}

	var first OfflineAlert
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("解析第 1 条告警失败: %v", err)
	}
	if first.RecordType != "alert" || first.SessionID != "9001" || first.OutSeq != 1 ||
		first.SrcIP != "10.0.0.1" || first.DstIP != "10.0.0.2" ||
		first.SrcPort != 54321 || first.DstPort != 80 || first.Proto != 6 ||
		first.App != "http" || len(first.VlanID) != 2 || first.VlanID[0] != 100 ||
		first.RuleID != 2001 || first.RuleRev != 4 || first.RuleName != "ET EXPLOIT Log4j" ||
		first.Severity != 1 || first.AttackResult != "attempt" ||
		first.MITRETactic != "TA0001" || first.MITRETechnique != "T1190" ||
		first.DetectMode != modeRetro || first.DetectDelayS != 299 ||
		string(first.Payload) != string(payloadBytes) ||
		first.PcapRef != "probe-0-01700000000000000000-000001.pcapng" {
		t.Fatalf("第 1 条告警字段不符: %+v", first)
	}
	if len(first.CVE) != 2 || first.CVE[0] != "CVE-2021-44228" || first.CVE[1] != "CVE-2021-45046" {
		t.Fatalf("CVE 归一化/去重结果不符: %v", first.CVE)
	}

	var second OfflineAlert
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("解析第 2 条告警失败: %v", err)
	}
	if second.OutSeq != 2 || second.SessionID != "" || second.Proto != 58 ||
		second.Severity != 4 || second.AttackResult != "unknown" || second.DetectDelayS != 0 {
		t.Fatalf("第 2 条告警字段不符: %+v", second)
	}
}

func TestConvertEVEPayloadTruncationAndProtoMap(t *testing.T) {
	big := bytes.Repeat([]byte("A"), maxAlertPayloadLen+512)
	encoded := base64.StdEncoding.EncodeToString(big)
	alert, err := ConvertEVEAlert(eveEvent{
		Timestamp: "2026-12-09T09:00:00+0000",
		EventType: "alert",
		Proto:     "132",
		Payload:   encoded,
		Alert: &eveAlert{
			SignatureID: 100,
			Signature:   "Big Payload",
			Severity:    2,
		},
	}, 1, EVEConvertOptions{Now: func() time.Time { return time.Date(2026, 12, 9, 9, 1, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatalf("ConvertEVEAlert 失败: %v", err)
	}
	if len(alert.Payload) != maxAlertPayloadLen {
		t.Fatalf("payload 长度 = %d，期望截断到 %d", len(alert.Payload), maxAlertPayloadLen)
	}
	if alert.Proto != 132 || alert.DetectMode != modeOffline || alert.DetectDelayS != 60 {
		t.Fatalf("告警字段不符: %+v", alert)
	}
	cases := map[string]uint8{
		"ICMP": 1, "IGMP": 2, "IPIP": 4, "TCP": 6, "UDP": 17,
		"GRE": 47, "ESP": 50, "AH": 51, "ICMPV6": 58, "SCTP": 132, "UNKNOWN": 0,
	}
	for name, want := range cases {
		if got := mapEVEProto(name); got != want {
			t.Fatalf("mapEVEProto(%q) = %d，期望 %d", name, got, want)
		}
	}
}

func TestConvertEVEReaderErrors(t *testing.T) {
	cases := []string{
		"{not-json}\n",
		`{"timestamp":"2026-12-09T09:00:00Z","event_type":"alert"}` + "\n",
		`{"timestamp":"bad-ts","event_type":"alert","alert":{"signature_id":1}}` + "\n",
		`{"timestamp":"2026-12-09T09:00:00Z","event_type":"alert","payload":"%%%bad-b64%%%","alert":{"signature_id":1}}` + "\n",
		`{"timestamp":"2026-12-09T09:00:00Z","event_type":"alert","alert":{"signature_id":1,"metadata":{"cve":123}}}` + "\n",
	}
	for _, input := range cases {
		var out bytes.Buffer
		if _, err := ConvertEVEReader(strings.NewReader(input), &out, EVEConvertOptions{}); err == nil {
			t.Fatalf("输入 %q 应报错但返回 nil", input)
		}
	}
}
