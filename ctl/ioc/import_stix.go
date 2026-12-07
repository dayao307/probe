package ioc

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type stixObject struct {
	Type           string            `json:"type"`
	SpecVersion    string            `json:"spec_version"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	CreatedByRef   string            `json:"created_by_ref"`
	Confidence     *int              `json:"confidence"`
	Pattern        string            `json:"pattern"`
	PatternType    string            `json:"pattern_type"`
	IndicatorTypes []string          `json:"indicator_types"`
	Labels         []string          `json:"labels"`
	ValidFrom      string            `json:"valid_from"`
	ValidUntil     string            `json:"valid_until"`
	Value          string            `json:"value"`
	Hashes         map[string]string `json:"hashes"`
	MalwareFamily  string            `json:"x_malware_family"`
}

type stixBundle struct {
	Type    string       `json:"type"`
	ID      string       `json:"id"`
	Objects []stixObject `json:"objects"`
}

type stixExtracted struct {
	kind  Kind
	value string
}

// ImportSTIX 解析 STIX 2.0/2.1 Bundle、单条 indicator 或 Cyber-observable Object（SCO）。
func (s *Store) ImportSTIX(r io.Reader, opts ImportOptions) (ImportStats, error) {
	var stats ImportStats
	data, err := io.ReadAll(r)
	if err != nil {
		return stats, fmt.Errorf("read stix input: %w", err)
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(data), "\xef\xbb\xbf"))
	if trimmed == "" {
		return stats, nil
	}

	var objects []stixObject
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal([]byte(trimmed), &header); err != nil {
		return stats, fmt.Errorf("decode stix root: %w", err)
	}

	if header.Type == "bundle" {
		var bundle stixBundle
		if err := json.Unmarshal([]byte(trimmed), &bundle); err != nil {
			return stats, fmt.Errorf("decode stix bundle: %w", err)
		}
		objects = bundle.Objects
	} else {
		var single stixObject
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return stats, fmt.Errorf("decode stix object: %w", err)
		}
		objects = []stixObject{single}
	}

	// 先建立 identity ID -> 名称映射，用于解析 created_by_ref（DP-IOC-04 来源字段）。
	identities := make(map[string]string)
	for i := range objects {
		if objects[i].Type == "identity" && objects[i].ID != "" && objects[i].Name != "" {
			identities[objects[i].ID] = objects[i].Name
		}
	}

	for i := range objects {
		obj := &objects[i]
		loc := obj.ID
		if loc == "" {
			loc = fmt.Sprintf("object[%d]", i)
		}
		switch obj.Type {
		case "indicator":
			s.importSTIXIndicator(obj, identities, opts, loc, &stats)
		case "ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "x509-certificate":
			s.importSTIXSCO(obj, identities, opts, loc, &stats)
		default:
			// identity、relationship、malware、marking-definition 等非 IOC 对象静默跳过。
			stats.Skipped++
		}
	}
	return stats, nil
}

func (s *Store) importSTIXIndicator(obj *stixObject, identities map[string]string, opts ImportOptions, loc string, stats *ImportStats) {
	if obj.PatternType != "" && !strings.EqualFold(obj.PatternType, "stix") {
		stats.Skipped++
		return
	}
	extracted, err := parseSTIXPattern(obj.Pattern)
	if err != nil {
		stats.Total++
		stats.addError(loc, err.Error())
		return
	}
	if len(extracted) == 0 {
		stats.Skipped++
		return
	}

	meta := buildSTIXMeta(obj, identities, opts)
	for _, ex := range extracted {
		stats.Total++
		_, dedup, aerr := s.Add(ex.kind, ex.value, meta)
		if aerr != nil {
			stats.addError(loc, aerr.Error())
			continue
		}
		if dedup {
			stats.Deduplicated++
		} else {
			stats.Imported++
		}
	}
}

func (s *Store) importSTIXSCO(obj *stixObject, identities map[string]string, opts ImportOptions, loc string, stats *ImportStats) {
	meta := buildSTIXMeta(obj, identities, opts)
	var items []stixExtracted

	switch obj.Type {
	case "ipv4-addr":
		items = append(items, stixExtracted{kind: KindIPv4, value: obj.Value})
	case "ipv6-addr":
		items = append(items, stixExtracted{kind: KindIPv6, value: obj.Value})
	case "domain-name":
		items = append(items, stixExtracted{kind: KindDomain, value: obj.Value})
	case "url":
		items = append(items, stixExtracted{kind: KindURL, value: obj.Value})
	case "file":
		for algo, val := range obj.Hashes {
			if k, ok := stixFileHashKind(algo); ok {
				items = append(items, stixExtracted{kind: k, value: val})
			}
		}
	case "x509-certificate":
		for algo, val := range obj.Hashes {
			if k, ok := stixCertHashKind(algo); ok {
				items = append(items, stixExtracted{kind: k, value: val})
			}
		}
	}

	if len(items) == 0 {
		stats.Skipped++
		return
	}
	for _, ex := range items {
		stats.Total++
		_, dedup, aerr := s.Add(ex.kind, ex.value, meta)
		if aerr != nil {
			stats.addError(loc, aerr.Error())
			continue
		}
		if dedup {
			stats.Deduplicated++
		} else {
			stats.Imported++
		}
	}
}

func buildSTIXMeta(obj *stixObject, identities map[string]string, opts ImportOptions) Metadata {
	source := opts.DefaultSource
	if obj.CreatedByRef != "" {
		if name, ok := identities[obj.CreatedByRef]; ok {
			source = name
		} else {
			source = obj.CreatedByRef
		}
	}
	conf := opts.DefaultConfidence
	if obj.Confidence != nil && *obj.Confidence >= 0 && *obj.Confidence <= 100 {
		conf = uint8(*obj.Confidence)
	}
	threatType := opts.DefaultThreatType
	if len(obj.IndicatorTypes) > 0 {
		threatType = obj.IndicatorTypes[0]
	} else if len(obj.Labels) > 0 {
		threatType = obj.Labels[0]
	}
	family := strings.TrimSpace(obj.MalwareFamily)
	if family == "" {
		family = strings.TrimSpace(obj.Name)
	}
	tags := make([]string, 0, len(obj.Labels)+len(obj.IndicatorTypes))
	tags = append(tags, obj.Labels...)
	tags = append(tags, obj.IndicatorTypes...)
	return Metadata{
		Source:     source,
		Confidence: conf,
		ThreatType: threatType,
		Family:     family,
		Tags:       dedupTags(tags),
		ExternalID: obj.ID,
		ValidFrom:  obj.ValidFrom,
		ValidUntil: obj.ValidUntil,
	}
}

// parseSTIXPattern 从 STIX 2.x 模式串提取所有等值比较表达式（支持多子句 OR/AND）。
// 例如：[ipv4-addr:value = '192.0.2.1' OR domain-name:value = '*.evil.test']
func parseSTIXPattern(pattern string) ([]stixExtracted, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return nil, fmt.Errorf("empty stix pattern")
	}

	var results []stixExtracted
	i := 0
	n := len(p)

	for i < n {
		// 跳过空白、方括号、圆括号和布尔连接词。
		for i < n && (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n' ||
			p[i] == '[' || p[i] == ']' || p[i] == '(' || p[i] == ')') {
			i++
		}
		if i >= n {
			break
		}

		// 跳过逻辑操作符 OR / AND / FOLLOWEDBY。
		if next, skipped := skipSTIXKeyword(p, i); skipped {
			i = next
			continue
		}

		// 读取左值路径（如 file:hashes.'SHA-256'）。
		lhsStart := i
		for i < n && p[i] != ' ' && p[i] != '\t' && p[i] != '=' && p[i] != '!' && p[i] != ']' && p[i] != ')' {
			if p[i] == '\'' {
				i++
				for i < n && p[i] != '\'' {
					if p[i] == '\\' && i+1 < n {
						i++
					}
					i++
				}
				if i < n {
					i++
				}
				continue
			}
			i++
		}
		lhs := strings.TrimSpace(p[lhsStart:i])
		if lhs == "" {
			i++
			continue
		}

		for i < n && (p[i] == ' ' || p[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}

		// 仅提取等值（=）比较；不支持 MATCHES / LIKE / != 等操作符时跳过该子句。
		if p[i] != '=' {
			for i < n && p[i] != '\'' && p[i] != ']' && p[i] != ')' {
				i++
			}
			if i < n && p[i] == '\'' {
				_, nextIdx, ok := readSTIXQuoted(p, i)
				if !ok {
					return nil, fmt.Errorf("unterminated string in stix pattern")
				}
				i = nextIdx
			}
			continue
		}
		i++ // skip '='

		for i < n && (p[i] == ' ' || p[i] == '\t') {
			i++
		}
		if i >= n || p[i] != '\'' {
			return nil, fmt.Errorf("expected single-quoted literal after '=' in stix pattern")
		}
		val, nextIdx, ok := readSTIXQuoted(p, i)
		if !ok {
			return nil, fmt.Errorf("unterminated single-quoted literal in stix pattern")
		}
		i = nextIdx

		if kind, mapped := mapSTIXObjectPath(lhs); mapped {
			results = append(results, stixExtracted{kind: kind, value: val})
		}
	}
	return results, nil
}

func skipSTIXKeyword(p string, i int) (int, bool) {
	rest := p[i:]
	for _, kw := range []string{"FOLLOWEDBY", "AND", "OR", "NOT"} {
		if len(rest) >= len(kw) && strings.EqualFold(rest[:len(kw)], kw) {
			after := i + len(kw)
			if after == len(p) || p[after] == ' ' || p[after] == '\t' || p[after] == '[' || p[after] == '(' {
				return after, true
			}
		}
	}
	return i, false
}

func readSTIXQuoted(p string, start int) (string, int, bool) {
	if start >= len(p) || p[start] != '\'' {
		return "", start, false
	}
	var sb strings.Builder
	i := start + 1
	for i < len(p) {
		if p[i] == '\\' && i+1 < len(p) {
			sb.WriteByte(p[i+1])
			i += 2
			continue
		}
		if p[i] == '\'' {
			return sb.String(), i + 1, true
		}
		sb.WriteByte(p[i])
		i++
	}
	return "", start, false
}

func mapSTIXObjectPath(lhs string) (Kind, bool) {
	norm := strings.ToLower(strings.ReplaceAll(lhs, "'", ""))
	switch norm {
	case "ipv4-addr:value":
		return KindIPv4, true
	case "ipv6-addr:value":
		return KindIPv6, true
	case "domain-name:value":
		return KindDomain, true
	case "url:value":
		return KindURL, true
	case "file:hashes.md5":
		return KindFileMD5, true
	case "file:hashes.sha-1", "file:hashes.sha1":
		return KindFileSHA1, true
	case "file:hashes.sha-256", "file:hashes.sha256":
		return KindFileSHA256, true
	case "x509-certificate:hashes.sha-1", "x509-certificate:hashes.sha1":
		return KindCertSHA1, true
	case "x509-certificate:hashes.sha-256", "x509-certificate:hashes.sha256":
		return KindCertSHA256, true
	case "network-traffic:extensions.tls-ext.ja3", "x-ja3:value", "ja3:value":
		return KindTLSJA3, true
	default:
		return 0, false
	}
}

func stixFileHashKind(algo string) (Kind, bool) {
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "md5":
		return KindFileMD5, true
	case "sha-1", "sha1":
		return KindFileSHA1, true
	case "sha-256", "sha256":
		return KindFileSHA256, true
	default:
		return 0, false
	}
}

func stixCertHashKind(algo string) (Kind, bool) {
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "sha-1", "sha1":
		return KindCertSHA1, true
	case "sha-256", "sha256":
		return KindCertSHA256, true
	default:
		return 0, false
	}
}
