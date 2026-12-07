package ioc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type jsonIOCItem struct {
	Type       string      `json:"type"`
	Kind       string      `json:"kind"`
	IOCType    string      `json:"ioc_type"`
	Value      string      `json:"value"`
	IOC        string      `json:"ioc"`
	Indicator  string      `json:"indicator"`
	Source     string      `json:"source"`
	Confidence *int        `json:"confidence"`
	ThreatType string      `json:"threat_type"`
	Category   string      `json:"category"`
	Family     string      `json:"family"`
	Tags       interface{} `json:"tags"`
	ExternalID string      `json:"external_id"`
	ID         string      `json:"id"`
	ValidFrom  string      `json:"valid_from"`
	ValidUntil string      `json:"valid_until"`
}

type jsonIOCWrapper struct {
	Source     string        `json:"source"`
	Indicators []jsonIOCItem `json:"indicators"`
	IOCs       []jsonIOCItem `json:"iocs"`
	Items      []jsonIOCItem `json:"items"`
}

// ImportJSON 解析 JSON 数组、JSON 包装对象（indicators/iocs/items）或 JSONL 流。
func (s *Store) ImportJSON(r io.Reader, opts ImportOptions) (ImportStats, error) {
	var stats ImportStats
	br := bufio.NewReader(r)

	// 跳过 UTF-8 BOM 与前导空白，探测首字节。
	bom, _ := br.Peek(3)
	if len(bom) == 3 && bom[0] == 0xef && bom[1] == 0xbb && bom[2] == 0xbf {
		_, _ = br.Discard(3)
	}
	firstByte, err := peekNonSpace(br)
	if err == io.EOF {
		return stats, nil
	}
	if err != nil {
		return stats, err
	}

	if firstByte == '[' {
		return s.importJSONArray(br, opts)
	}
	if firstByte != '{' {
		return stats, fmt.Errorf("unexpected json start byte %q", firstByte)
	}

	// 读取全部内容或按 JSONL 逐对象解码：使用 json.Decoder 可同时兼容单对象包装与多行 JSONL。
	dec := json.NewDecoder(br)
	objIdx := 0
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			break
		} else if err != nil {
			return stats, fmt.Errorf("decode json object %d: %w", objIdx+1, err)
		}
		objIdx++

		var probe map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err != nil {
			stats.Total++
			stats.addError(fmt.Sprintf("object %d", objIdx), err.Error())
			continue
		}
		if _, hasInd := probe["indicators"]; hasInd {
			var w jsonIOCWrapper
			if err := json.Unmarshal(raw, &w); err != nil {
				return stats, fmt.Errorf("decode json wrapper: %w", err)
			}
			s.addJSONItems(w.Indicators, firstNonEmpty(w.Source, opts.DefaultSource), opts, &stats)
			continue
		}
		if _, hasIOCs := probe["iocs"]; hasIOCs {
			var w jsonIOCWrapper
			if err := json.Unmarshal(raw, &w); err != nil {
				return stats, fmt.Errorf("decode json wrapper: %w", err)
			}
			s.addJSONItems(w.IOCs, firstNonEmpty(w.Source, opts.DefaultSource), opts, &stats)
			continue
		}
		if _, hasItems := probe["items"]; hasItems {
			var w jsonIOCWrapper
			if err := json.Unmarshal(raw, &w); err != nil {
				return stats, fmt.Errorf("decode json wrapper: %w", err)
			}
			s.addJSONItems(w.Items, firstNonEmpty(w.Source, opts.DefaultSource), opts, &stats)
			continue
		}

		var item jsonIOCItem
		if err := json.Unmarshal(raw, &item); err != nil {
			stats.Total++
			stats.addError(fmt.Sprintf("object %d", objIdx), err.Error())
			continue
		}
		s.addJSONItem(&item, opts.DefaultSource, opts, fmt.Sprintf("object %d", objIdx), &stats)
	}
	return stats, nil
}

func (s *Store) importJSONArray(r io.Reader, opts ImportOptions) (ImportStats, error) {
	var stats ImportStats
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return stats, fmt.Errorf("read json array start: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return stats, fmt.Errorf("expected '[' at start of json array")
	}
	idx := 0
	for dec.More() {
		idx++
		var item jsonIOCItem
		if err := dec.Decode(&item); err != nil {
			return stats, fmt.Errorf("decode json array item %d: %w", idx, err)
		}
		s.addJSONItem(&item, opts.DefaultSource, opts, fmt.Sprintf("item %d", idx), &stats)
	}
	_, _ = dec.Token()
	return stats, nil
}

func (s *Store) addJSONItems(items []jsonIOCItem, defaultSource string, opts ImportOptions, stats *ImportStats) {
	for i := range items {
		s.addJSONItem(&items[i], defaultSource, opts, fmt.Sprintf("item %d", i+1), stats)
	}
}

func (s *Store) addJSONItem(item *jsonIOCItem, defaultSource string, opts ImportOptions, loc string, stats *ImportStats) {
	stats.Total++
	rawKind := firstNonEmpty(item.Type, firstNonEmpty(item.Kind, item.IOCType))
	rawVal := firstNonEmpty(item.Value, firstNonEmpty(item.IOC, item.Indicator))
	kind, err := ParseKind(rawKind)
	if err != nil {
		stats.addError(loc, err.Error())
		return
	}

	conf := opts.DefaultConfidence
	if item.Confidence != nil {
		if *item.Confidence < 0 || *item.Confidence > 100 {
			stats.addError(loc, fmt.Sprintf("confidence %d out of range 0..100", *item.Confidence))
			return
		}
		conf = uint8(*item.Confidence)
	}

	meta := Metadata{
		Source:     firstNonEmpty(strings.TrimSpace(item.Source), defaultSource),
		Confidence: conf,
		ThreatType: firstNonEmpty(strings.TrimSpace(firstNonEmpty(item.ThreatType, item.Category)), opts.DefaultThreatType),
		Family:     strings.TrimSpace(item.Family),
		Tags:       parseJSONTags(item.Tags),
		ExternalID: strings.TrimSpace(firstNonEmpty(item.ExternalID, item.ID)),
		ValidFrom:  strings.TrimSpace(item.ValidFrom),
		ValidUntil: strings.TrimSpace(item.ValidUntil),
	}

	_, dedup, err := s.Add(kind, rawVal, meta)
	if err != nil {
		stats.addError(loc, err.Error())
		return
	}
	if dedup {
		stats.Deduplicated++
	} else {
		stats.Imported++
	}
}

func parseJSONTags(v interface{}) []string {
	switch tv := v.(type) {
	case nil:
		return nil
	case string:
		return splitTags(tv)
	case []interface{}:
		out := make([]string, 0, len(tv))
		for _, elem := range tv {
			if s, ok := elem.(string); ok {
				out = append(out, s)
			}
		}
		return dedupTags(out)
	default:
		return nil
	}
}

func peekNonSpace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if !bytes.ContainsRune([]byte(" \t\r\n"), rune(b)) {
			_ = br.UnreadByte()
			return b, nil
		}
	}
}
