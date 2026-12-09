// author : devin_ai

package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

//go:embed sql/*.sql
var metadataSQL embed.FS

// iocEntry 是新增情报的临时行 / One new indicator in the temporary table.
type iocEntry struct {
	Kind       string   `json:"type"`
	Value      string   `json:"value"`
	Source     string   `json:"source"`
	Confidence uint8    `json:"confidence"`
	ThreatType string   `json:"threat_type"`
	Family     string   `json:"family"`
	Tags       []string `json:"tags"`
}

func readIOC(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open IOC delta: %w", err)
	}
	defer f.Close()
	const maxBytes = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read IOC delta: %w", err)
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("IOC delta exceeds %d bytes", maxBytes)
	}
	var entries []iocEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("decode IOC delta: %w", err)
	}
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	for i, entry := range entries {
		if err := entry.normalize(); err != nil {
			return nil, fmt.Errorf("IOC entry %d: %w", i+1, err)
		}
		if err := enc.Encode(entry); err != nil {
			return nil, fmt.Errorf("encode IOC entry %d: %w", i+1, err)
		}
	}
	return data.Bytes(), nil
}

func (e *iocEntry) normalize() error {
	e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
	e.Value = strings.TrimSpace(e.Value)
	if e.Value == "" || e.Confidence > 100 {
		return fmt.Errorf("invalid IOC value or confidence")
	}
	switch e.Kind {
	case "ip", "ipv4", "ipv6":
		a, err := netip.ParseAddr(e.Value)
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("invalid IOC IP address (CIDR ranges are not supported)")
		}
		e.Kind, e.Value = "ip", a.Unmap().String()
	case "domain":
		e.Value = strings.TrimSuffix(strings.ToLower(e.Value), ".")
		if e.Value == "" || strings.ContainsAny(e.Value, "/* \t\r\n:") {
			return fmt.Errorf("invalid exact domain IOC")
		}
	case "url":
		u, err := url.Parse(e.Value)
		if err != nil || u.User != nil || u.Hostname() == "" ||
			(u.Scheme != "http" && u.Scheme != "https") || u.Fragment != "" {
			return fmt.Errorf("invalid HTTP(S) IOC URL")
		}
		u.Host = strings.ToLower(u.Host)
		if u.Path == "" {
			u.Path = "/"
		}
		e.Value = u.String()
	case "ja3", "cert_sha1", "cert_sha256":
		e.Value = strings.ToLower(strings.ReplaceAll(e.Value, ":", ""))
		size := map[string]int{"ja3": 32, "cert_sha1": 40, "cert_sha256": 64}[e.Kind]
		if len(e.Value) != size || strings.Trim(e.Value, "0123456789abcdef") != "" {
			return fmt.Errorf("invalid IOC fingerprint")
		}
	default:
		return fmt.Errorf("unsupported IOC type %q", e.Kind)
	}
	if e.Tags == nil {
		e.Tags = []string{}
	}
	return nil
}

// metadataHit 投影命中记录 / Historical record projected by the SQL templates.
type metadataHit struct {
	DeviceID   string   `json:"device_id"`
	RecordID   string   `json:"record_id"`
	SessionID  string   `json:"session_id"`
	Ts         int64    `json:"ts_ns"`
	SrcIP      string   `json:"src_ip"`
	DstIP      string   `json:"dst_ip"`
	SrcPort    uint16   `json:"src_port"`
	DstPort    uint16   `json:"dst_port"`
	Proto      uint8    `json:"proto"`
	App        string   `json:"app"`
	Value      string   `json:"value"`
	Kind       string   `json:"kind"`
	Source     string   `json:"source"`
	Confidence uint8    `json:"confidence"`
	ThreatType string   `json:"threat_type"`
	Family     string   `json:"family"`
	Tags       []string `json:"tags"`
}

// metadataRule 描述固定 SQL 模板 / Named, fixed SQL correlation template.
type metadataRule struct {
	id   uint32
	name string
	file string
}

var correlationRules = map[string]metadataRule{
	"new-domain":     {1, "New outbound domain", "new-domain"},
	"off-hours":      {2, "Off-hours core asset access", "off-hours"},
	"low-rate":       {3, "Long low-rate outbound session", "low-rate"},
	"multi-location": {4, "Account login from multiple locations", "multi-location"},
}

var intelligenceRule = metadataRule{0, "Historical threat intelligence match", "ioc"}

func timeParams(since, until time.Time) url.Values {
	return url.Values{
		"param_since": {strconv.FormatInt(since.UnixNano(), 10)},
		"param_until": {strconv.FormatInt(until.UnixNano(), 10)},
		"output_format_json_quote_64bit_integers": {"0"},
	}
}

func queryMetadata(ctx context.Context, ch *clickhouse, rule metadataRule, params url.Values, iocs []byte,
	emit func(metadataHit) error) error {
	query, err := metadataSQL.ReadFile("sql/" + rule.file + ".sql")
	if err != nil {
		return fmt.Errorf("load metadata template: %w", err)
	}
	body, err := ch.query(ctx, string(query), params, nil, iocs)
	if err != nil {
		return fmt.Errorf("query %s: %w", rule.file, err)
	}
	defer body.Close()
	dec := json.NewDecoder(body)
	for {
		var row metadataHit
		if err := dec.Decode(&row); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("decode %s result: %w", rule.file, err)
		}
		if err := emit(row); err != nil {
			return err
		}
	}
}
