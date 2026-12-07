package ioc

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ImportCSV 流式解析 CSV 格式的 IOC 清单并写入 Store。
// 必需列：type/kind/ioc_type 与 value/ioc/indicator；可选列：source、confidence、
// threat_type/category、family/malware_family、tags、id/external_id、valid_from、valid_until。
func (s *Store) ImportCSV(r io.Reader, opts ImportOptions) (ImportStats, error) {
	var stats ImportStats
	br := bufio.NewReader(r)
	if bom, _ := br.Peek(3); len(bom) == 3 && bom[0] == 0xef && bom[1] == 0xbb && bom[2] == 0xbf {
		_, _ = br.Discard(3)
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.Comment = '#'
	cr.TrimLeadingSpace = true

	header, err := cr.Read()
	if err == io.EOF {
		return stats, nil
	}
	if err != nil {
		return stats, fmt.Errorf("read csv header: %w", err)
	}

	cols := mapCSVColumns(header)
	if cols.kind < 0 || cols.value < 0 {
		return stats, fmt.Errorf("csv header must contain type and value columns")
	}

	rowNum := 1
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		rowNum++
		if err != nil {
			stats.Total++
			stats.addError(fmt.Sprintf("row %d", rowNum), err.Error())
			continue
		}
		if isEmptyRow(row) {
			continue
		}
		stats.Total++
		loc := fmt.Sprintf("row %d", rowNum)

		rawKind := csvField(row, cols.kind)
		rawVal := csvField(row, cols.value)
		kind, kerr := ParseKind(rawKind)
		if kerr != nil {
			stats.addError(loc, kerr.Error())
			continue
		}

		conf := opts.DefaultConfidence
		if rawConf := csvField(row, cols.confidence); rawConf != "" {
			parsedConf, cerr := parseConfidence(rawConf)
			if cerr != nil {
				stats.addError(loc, cerr.Error())
				continue
			}
			conf = parsedConf
		}

		meta := Metadata{
			Source:     firstNonEmpty(csvField(row, cols.source), opts.DefaultSource),
			Confidence: conf,
			ThreatType: firstNonEmpty(csvField(row, cols.threatType), opts.DefaultThreatType),
			Family:     csvField(row, cols.family),
			Tags:       splitTags(csvField(row, cols.tags)),
			ExternalID: csvField(row, cols.externalID),
			ValidFrom:  csvField(row, cols.validFrom),
			ValidUntil: csvField(row, cols.validUntil),
		}

		_, dedup, aerr := s.Add(kind, rawVal, meta)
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
	return stats, nil
}

type csvColumns struct {
	kind       int
	value      int
	source     int
	confidence int
	threatType int
	family     int
	tags       int
	externalID int
	validFrom  int
	validUntil int
}

func mapCSVColumns(header []string) csvColumns {
	c := csvColumns{
		kind: -1, value: -1, source: -1, confidence: -1,
		threatType: -1, family: -1, tags: -1, externalID: -1,
		validFrom: -1, validUntil: -1,
	}
	for i, h := range header {
		name := strings.ToLower(strings.TrimSpace(h))
		name = strings.ReplaceAll(name, "-", "_")
		switch name {
		case "type", "kind", "ioc_type":
			c.kind = i
		case "value", "ioc", "indicator":
			c.value = i
		case "source", "feed", "provider":
			c.source = i
		case "confidence", "score":
			c.confidence = i
		case "threat_type", "category", "threat":
			c.threatType = i
		case "family", "malware_family":
			c.family = i
		case "tags", "labels":
			c.tags = i
		case "id", "external_id":
			c.externalID = i
		case "valid_from":
			c.validFrom = i
		case "valid_until":
			c.validUntil = i
		}
	}
	return c
}

func csvField(row []string, idx int) string {
	if idx < 0 || idx >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[idx])
}

func isEmptyRow(row []string) bool {
	for _, f := range row {
		if strings.TrimSpace(f) != "" {
			return false
		}
	}
	return true
}

func parseConfidence(raw string) (uint8, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 0 || v > 100 {
		return 0, fmt.Errorf("confidence %q out of range 0..100", raw)
	}
	return uint8(v), nil
}

func splitTags(raw string) []string {
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == '|' || r == ','
	})
	return dedupTags(fields)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
