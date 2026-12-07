package ioc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Format 指定外部 IOC 情报文件的格式。
type Format string

const (
	FormatAuto Format = "auto"
	FormatSTIX Format = "stix"
	FormatJSON Format = "json"
	FormatCSV  Format = "csv"
)

// Import 按指定格式（或自动识别）导入 IOC 数据。
func (s *Store) Import(r io.Reader, format Format, opts ImportOptions) (ImportStats, error) {
	switch format {
	case FormatSTIX:
		return s.ImportSTIX(r, opts)
	case FormatJSON:
		return s.ImportJSON(r, opts)
	case FormatCSV:
		return s.ImportCSV(r, opts)
	case FormatAuto, "":
		return s.importAuto(r, opts)
	default:
		return ImportStats{}, fmt.Errorf("unsupported format %q", format)
	}
}

// ImportFile 打开本地文件并导入 IOC 数据。
func (s *Store) ImportFile(path string, format Format, opts ImportOptions) (ImportStats, error) {
	f, err := os.Open(path)
	if err != nil {
		return ImportStats{}, err
	}
	defer func() { _ = f.Close() }()

	if format == "" || format == FormatAuto {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".csv":
			format = FormatCSV
		case ".stix", ".stix2":
			format = FormatSTIX
		case ".jsonl", ".ndjson":
			format = FormatJSON
		}
	}
	return s.Import(f, format, opts)
}

func (s *Store) importAuto(r io.Reader, opts ImportOptions) (ImportStats, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(4096)
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		return ImportStats{}, err
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(head, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 {
		return ImportStats{}, nil
	}
	if trimmed[0] == '[' {
		return s.ImportJSON(br, opts)
	}
	if trimmed[0] == '{' {
		// 区分 STIX 2.x 对象/Bundle 与普通 JSON。
		if isLikelySTIX(trimmed) {
			return s.ImportSTIX(br, opts)
		}
		return s.ImportJSON(br, opts)
	}
	return s.ImportCSV(br, opts)
}

func isLikelySTIX(sample []byte) bool {
	var probe struct {
		Type        string `json:"type"`
		SpecVersion string `json:"spec_version"`
		Pattern     string `json:"pattern"`
	}
	if err := json.Unmarshal(sample, &probe); err == nil {
		if probe.Type == "bundle" || probe.Type == "indicator" || probe.SpecVersion != "" || probe.Pattern != "" {
			return true
		}
	}
	s := string(sample)
	return strings.Contains(s, `"type":"bundle"`) ||
		strings.Contains(s, `"type": "bundle"`) ||
		strings.Contains(s, `"type":"indicator"`) ||
		strings.Contains(s, `"type": "indicator"`) ||
		strings.Contains(s, `"spec_version"`)
}
