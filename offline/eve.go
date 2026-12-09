package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// maxEVETokenSize 允许单条 EVE JSON 含完整应用层上下文与载荷。
	maxEVETokenSize = 4 * 1024 * 1024
	// maxAlertPayloadLen 对齐 T12 schema/fields.yaml alert.payload max_len。
	maxAlertPayloadLen = 4096
	// maxAlertCVECount 对齐 T12 schema/fields.yaml alert.cve max_len。
	maxAlertCVECount = 32
)

// OfflineAlert 是离线告警的本地投影，公共字段名与 T12 schema/fields.yaml alert 对齐。
type OfflineAlert struct {
	RecordType     string   `json:"record_type"`
	SessionID      string   `json:"session_id,omitempty"`
	Ts             int64    `json:"ts"`
	OutSeq         uint64   `json:"out_seq"`
	SrcIP          string   `json:"src_ip"`
	DstIP          string   `json:"dst_ip"`
	SrcPort        uint16   `json:"src_port"`
	DstPort        uint16   `json:"dst_port"`
	Proto          uint8    `json:"proto"`
	App            string   `json:"app,omitempty"`
	VlanID         []uint16 `json:"vlan_id,omitempty"`
	RuleID         uint32   `json:"rule_id"`
	RuleName       string   `json:"rule_name"`
	Severity       uint8    `json:"severity"`
	Category       string   `json:"category"`
	AttackResult   string   `json:"attack_result,omitempty"`
	CVE            []string `json:"cve,omitempty"`
	MITRETactic    string   `json:"mitre_tactic,omitempty"`
	MITRETechnique string   `json:"mitre_technique,omitempty"`
	Payload        []byte   `json:"payload,omitempty"`
	PcapRef        string   `json:"pcap_ref,omitempty"`
	DetectMode     string   `json:"detect_mode"`
	DetectDelayS   int64    `json:"detect_delay_s"`
	RuleRev        uint32   `json:"rule_rev,omitempty"`
}

// EVEConvertOptions 控制 EVE JSON 到本产品告警格式的转换行为。
type EVEConvertOptions struct {
	DetectMode  string
	PcapRef     string
	AllowedSIDs map[uint32]struct{}
	Now         func() time.Time
}

type eveMetaValues []string

func (v *eveMetaValues) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*v = list
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*v = []string{single}
		return nil
	}
	return fmt.Errorf("不支持的 EVE metadata 值格式: %s", string(data))
}

type eveAlert struct {
	Action      string                   `json:"action"`
	SignatureID uint32                   `json:"signature_id"`
	Rev         uint32                   `json:"rev"`
	Signature   string                   `json:"signature"`
	Category    string                   `json:"category"`
	Severity    int                      `json:"severity"`
	Metadata    map[string]eveMetaValues `json:"metadata"`
}

type eveEvent struct {
	Timestamp string    `json:"timestamp"`
	FlowID    uint64    `json:"flow_id"`
	EventType string    `json:"event_type"`
	SrcIP     string    `json:"src_ip"`
	SrcPort   uint16    `json:"src_port"`
	DestIP    string    `json:"dest_ip"`
	DestPort  uint16    `json:"dest_port"`
	Proto     string    `json:"proto"`
	AppProto  string    `json:"app_proto"`
	VLAN      []uint16  `json:"vlan"`
	Payload   string    `json:"payload"`
	Alert     *eveAlert `json:"alert"`
}

var eveTimestampLayouts = []string{
	"2006-01-02T15:04:05.999999999-0700",
	time.RFC3339Nano,
	"2006-01-02T15:04:05-0700",
	time.RFC3339,
}

func parseEVETimestamp(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("EVE 事件缺少 timestamp")
	}
	for _, layout := range eveTimestampLayouts {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts, nil
		}
	}
	return time.Time{}, fmt.Errorf("无法解析 EVE timestamp %q", raw)
}

func mapEVEProto(proto string) uint8 {
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "ICMP":
		return 1
	case "IGMP":
		return 2
	case "IPIP", "IP-IN-IP":
		return 4
	case "TCP":
		return 6
	case "UDP":
		return 17
	case "GRE":
		return 47
	case "ESP":
		return 50
	case "AH":
		return 51
	case "IPV6-ICMP", "ICMPV6", "ICMP6":
		return 58
	case "SCTP":
		return 132
	default:
		if n, err := strconv.ParseUint(strings.TrimSpace(proto), 10, 8); err == nil {
			return uint8(n)
		}
		return 0
	}
}

func mapEVESeverity(severity int) uint8 {
	if severity >= 1 && severity <= 4 {
		return uint8(severity)
	}
	return 4
}

func mapEVEAttackResult(meta map[string]eveMetaValues) string {
	for _, v := range meta["attack_result"] {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "success", "failed", "attempt", "unknown":
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return "unknown"
}

func firstMetaValue(meta map[string]eveMetaValues, keys ...string) string {
	for _, key := range keys {
		for _, v := range meta[key] {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func extractCVEs(meta map[string]eveMetaValues) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range meta["cve"] {
		val := strings.TrimSpace(raw)
		if val == "" {
			continue
		}
		upper := strings.ToUpper(val)
		if strings.HasPrefix(upper, "CVE_") {
			val = strings.ReplaceAll(upper, "_", "-")
		}
		if _, dup := seen[val]; dup {
			continue
		}
		seen[val] = struct{}{}
		out = append(out, val)
		if len(out) >= maxAlertCVECount {
			break
		}
	}
	return out
}

func decodeEVEPayload(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("解码 EVE payload 失败: %w", err)
	}
	if len(raw) > maxAlertPayloadLen {
		raw = raw[:maxAlertPayloadLen]
	}
	return raw, nil
}

// ConvertEVEAlert 将单条 Suricata EVE alert 事件转换为本产品告警投影。
func ConvertEVEAlert(ev eveEvent, seq uint64, opts EVEConvertOptions) (OfflineAlert, error) {
	if ev.Alert == nil {
		return OfflineAlert{}, errors.New("EVE alert 事件缺少 alert 对象")
	}
	ts, err := parseEVETimestamp(ev.Timestamp)
	if err != nil {
		return OfflineAlert{}, err
	}
	payload, err := decodeEVEPayload(ev.Payload)
	if err != nil {
		return OfflineAlert{}, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	delay := int64(nowFn().Sub(ts) / time.Second)
	if delay < 0 {
		delay = 0
	}
	mode := opts.DetectMode
	if mode == "" {
		mode = "offline"
	}
	app := strings.TrimSpace(ev.AppProto)
	if strings.EqualFold(app, "failed") || strings.EqualFold(app, "unknown") {
		app = ""
	}
	var sessionID string
	if ev.FlowID != 0 {
		sessionID = strconv.FormatUint(ev.FlowID, 10)
	}
	return OfflineAlert{
		RecordType:     "alert",
		SessionID:      sessionID,
		Ts:             ts.UnixNano(),
		OutSeq:         seq,
		SrcIP:          ev.SrcIP,
		DstIP:          ev.DestIP,
		SrcPort:        ev.SrcPort,
		DstPort:        ev.DestPort,
		Proto:          mapEVEProto(ev.Proto),
		App:            app,
		VlanID:         ev.VLAN,
		RuleID:         ev.Alert.SignatureID,
		RuleName:       ev.Alert.Signature,
		Severity:       mapEVESeverity(ev.Alert.Severity),
		Category:       ev.Alert.Category,
		AttackResult:   mapEVEAttackResult(ev.Alert.Metadata),
		CVE:            extractCVEs(ev.Alert.Metadata),
		MITRETactic:    firstMetaValue(ev.Alert.Metadata, "mitre_tactic_id", "mitre_tactic", "mitre_tactic_name"),
		MITRETechnique: firstMetaValue(ev.Alert.Metadata, "mitre_technique_id", "mitre_technique", "mitre_technique_name"),
		Payload:        payload,
		PcapRef:        opts.PcapRef,
		DetectMode:     mode,
		DetectDelayS:   delay,
		RuleRev:        ev.Alert.Rev,
	}, nil
}

// ConvertEVEReader 流式读取 Suricata eve.json，过滤出 alert 事件并写入本产品 JSONL 格式。
func ConvertEVEReader(r io.Reader, w io.Writer, opts EVEConvertOptions) (int, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxEVETokenSize)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)

	var seq uint64
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev eveEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return int(seq), fmt.Errorf("解析 EVE JSON 第 %d 行失败: %w", lineNum, err)
		}
		if ev.EventType != "alert" {
			continue
		}
		if ev.Alert == nil {
			return int(seq), fmt.Errorf("EVE JSON 第 %d 行缺少 alert 字段", lineNum)
		}
		if opts.AllowedSIDs != nil {
			if _, ok := opts.AllowedSIDs[ev.Alert.SignatureID]; !ok {
				continue
			}
		}
		seq++
		alert, err := ConvertEVEAlert(ev, seq, opts)
		if err != nil {
			return int(seq - 1), fmt.Errorf("转换 EVE JSON 第 %d 行失败: %w", lineNum, err)
		}
		if err := encoder.Encode(alert); err != nil {
			return int(seq - 1), fmt.Errorf("写入离线告警第 %d 条失败: %w", seq, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return int(seq), fmt.Errorf("读取 EVE JSON 失败: %w", err)
	}
	return int(seq), nil
}
