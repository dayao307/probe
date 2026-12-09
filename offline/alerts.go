// author : devin_ai

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

const insertAlerts = `INSERT INTO probe_xdr_alert
    (device_id, session_id, record_id, record_type, schema_version, out_seq, ts, vlan_id,
     src_ip, dst_ip, src_port, dst_port, proto, app, alert_id, rule_id, rule_name,
     severity, category, attack_result, cve, mitre_tactic, mitre_technique, ioc, ioc_source,
     confidence, payload, pcap_ref)
SELECT device_id, session_id, record_id, record_type, schema_version, out_seq,
       fromUnixTimestamp64Nano(ts), vlan_id, src_ip, dst_ip, src_port, dst_port, proto, app,
       alert_id, rule_id, rule_name, severity, category, attack_result, cve, mitre_tactic,
       mitre_technique, ioc, ioc_source, confidence, base64Decode(payload), pcap_ref
FROM input('device_id String, session_id String, record_id String, record_type String,
    schema_version String, out_seq UInt64, ts Int64, vlan_id Array(UInt16), src_ip IPv6,
    dst_ip IPv6, src_port UInt16, dst_port UInt16, proto UInt8, app String, alert_id String,
    rule_id UInt32, rule_name String, severity UInt8, category String, attack_result String,
    cve Array(String), mitre_tactic String, mitre_technique String, ioc String, ioc_source String,
    confidence UInt8, payload String, pcap_ref String') FORMAT JSONEachRow`

// publishedAlert 扩展本地告警投影 / Offline alert projection with delivery metadata.
type publishedAlert struct {
	OfflineAlert
	DeviceID      string   `json:"device_id,omitempty"`
	AlertID       string   `json:"alert_id"`
	RecordID      string   `json:"record_id"`
	SchemaVersion string   `json:"schema_version"`
	IOC           string   `json:"ioc,omitempty"`
	IOCType       string   `json:"ioc_type,omitempty"`
	IOCSource     string   `json:"ioc_source,omitempty"`
	Confidence    uint8    `json:"confidence,omitempty"`
	ThreatType    string   `json:"threat_type,omitempty"`
	Family        string   `json:"family,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	FirstSeenNS   int64    `json:"first_seen_ns,omitempty"`
	MatchValue    string   `json:"match_value,omitempty"`
}

func identify(a *publishedAlert, scope string, now time.Time) {
	id := sha256.New()
	for _, part := range []string{scope, a.DetectMode, a.DeviceID, a.RecordID, a.SessionID,
		strconv.FormatInt(a.Ts, 10), strconv.FormatUint(uint64(a.RuleID), 10),
		strconv.FormatUint(a.OutSeq, 10), a.IOCType, a.IOC, a.IOCSource, a.MatchValue,
		a.SrcIP, a.DstIP, strconv.Itoa(int(a.SrcPort)), strconv.Itoa(int(a.DstPort)), strconv.Itoa(int(a.Proto))} {
		_, _ = fmt.Fprintf(id, "%d:%s", len(part), part)
	}
	a.AlertID = hex.EncodeToString(id.Sum(nil))
	a.RecordID = a.AlertID
	a.SchemaVersion = "1.0.0"
	a.RecordType = "alert"
	a.DetectDelayS = max(0, now.Unix()-time.Unix(0, a.Ts).Unix())
}

func metadataAlert(row metadataHit, rule metadataRule, now time.Time) publishedAlert {
	a := publishedAlert{
		OfflineAlert: OfflineAlert{
			SessionID: row.SessionID, Ts: row.Ts, SrcIP: row.SrcIP, DstIP: row.DstIP,
			SrcPort: row.SrcPort, DstPort: row.DstPort, Proto: row.Proto, App: row.App,
			RuleID: rule.id, RuleName: rule.name, Category: "metadata", DetectMode: modeOffline,
		},
		DeviceID: row.DeviceID, RecordID: row.RecordID, MatchValue: row.Value,
	}
	if rule == intelligenceRule {
		a.DetectMode, a.Category = modeRetro, "ioc"
		a.IOC, a.IOCType, a.IOCSource, a.Confidence = row.Value, row.Kind, row.Source, row.Confidence
		a.ThreatType, a.Family, a.Tags, a.FirstSeenNS = row.ThreatType, row.Family, row.Tags, row.Ts
		a.MatchValue = ""
	}
	identify(&a, rule.file, now)
	return a
}

type alertPublisher interface {
	publish(ctx context.Context, key string, payload []byte) error
}

// alertOutput 先写 ClickHouse 再确认 Kafka / Write ClickHouse before acknowledging Kafka.
type alertOutput struct {
	db    *clickhouse
	kafka alertPublisher
}

func (o alertOutput) send(ctx context.Context, alerts []publishedAlert) error {
	if len(alerts) == 0 {
		return nil
	}
	var input bytes.Buffer
	enc := json.NewEncoder(&input)
	for i := range alerts {
		row := alerts[i]
		for _, field := range []*string{&row.SrcIP, &row.DstIP} {
			if *field == "" {
				*field = "::"
			}
			addr, err := netip.ParseAddr(*field)
			if err != nil || addr.Zone() != "" {
				return fmt.Errorf("alert %s has invalid IP address", row.AlertID)
			}
			*field = netip.AddrFrom16(addr.As16()).String()
		}
		if err := enc.Encode(row); err != nil {
			return fmt.Errorf("encode alert insert: %w", err)
		}
	}
	resp, err := o.db.query(ctx, insertAlerts, url.Values{"input_format_skip_unknown_fields": {"1"}}, &input, nil)
	if err != nil {
		return fmt.Errorf("insert alert batch: %w", err)
	}
	defer resp.Close()
	if body, err := io.ReadAll(io.LimitReader(resp, 1)); err != nil || len(body) != 0 {
		return fmt.Errorf("incomplete ClickHouse alert insert response")
	}
	for _, a := range alerts {
		msg, err := json.Marshal(a)
		if err != nil {
			return fmt.Errorf("encode Kafka alert: %w", err)
		}
		key := a.SessionID
		if key == "" {
			key = a.AlertID
		}
		if err := o.kafka.publish(ctx, key, msg); err != nil {
			return fmt.Errorf("publish alert %s: %w", a.AlertID, err)
		}
	}
	return nil
}

// alertBatch 限制回写内存占用 / Bound the memory used for each writeback.
type alertBatch struct {
	rows []publishedAlert
	out  alertOutput
}

func (b *alertBatch) add(ctx context.Context, a publishedAlert) error {
	b.rows = append(b.rows, a)
	if len(b.rows) == 256 {
		return b.flush(ctx)
	}
	return nil
}

func (b *alertBatch) flush(ctx context.Context) error {
	if err := b.out.send(ctx, b.rows); err != nil {
		return err
	}
	clear(b.rows)
	b.rows = b.rows[:0]
	return nil
}
