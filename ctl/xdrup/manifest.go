package xdrup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Manifest 表示与话单数据文件配对的 .ok 清单（DP-XDR-10）。
// Manifest represents the .ok manifest paired with an xDR data file (DP-XDR-10).
type Manifest struct {
	File          string `json:"file"`
	DeviceID      string `json:"device_id"`
	RecordType    string `json:"record_type"`
	Format        string `json:"format"`
	Compression   string `json:"compression"`
	SchemaVersion string `json:"schema_version"`
	RecordCount   uint64 `json:"record_count"`
	FirstOutSeq   uint64 `json:"first_out_seq"`
	LastOutSeq    uint64 `json:"last_out_seq"`
	FileSize      int64  `json:"file_size"`
	SHA256        string `json:"sha256"`
	StartTsNs     uint64 `json:"start_ts_ns"`
	EndTsNs       uint64 `json:"end_ts_ns"`
}

// LoadAndVerifyManifest 读取 .ok 清单并校验数据文件大小与 SHA-256。
// LoadAndVerifyManifest parses a .ok manifest and verifies data file size and SHA-256.
func LoadAndVerifyManifest(dir, okName string) (*Manifest, string, error) {
	if !strings.HasSuffix(okName, ".ok") || strings.HasPrefix(okName, ".") {
		return nil, "", fmt.Errorf("invalid ok manifest name: %q", okName)
	}
	if filepath.Base(okName) != okName {
		return nil, "", fmt.Errorf("ok manifest name must not contain path separator: %q", okName)
	}

	okPath := filepath.Join(dir, okName)
	raw, err := os.ReadFile(okPath)
	if err != nil {
		return nil, "", fmt.Errorf("read ok manifest %s: %w", okName, err)
	}

	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, "", fmt.Errorf("parse ok manifest %s: %w", okName, err)
	}

	expectedFile := strings.TrimSuffix(okName, ".ok")
	if m.File == "" || filepath.Base(m.File) != m.File || strings.HasPrefix(m.File, ".") {
		return nil, "", fmt.Errorf("invalid target file in manifest %s: %q", okName, m.File)
	}
	if m.File != expectedFile {
		return nil, "", fmt.Errorf("manifest file mismatch: got %q want %q", m.File, expectedFile)
	}
	if len(m.SHA256) != 64 {
		return nil, "", fmt.Errorf("invalid sha256 length in manifest %s", okName)
	}
	if m.FileSize < 0 {
		return nil, "", errors.New("negative file_size in manifest")
	}

	dataPath := filepath.Join(dir, m.File)
	st, err := os.Stat(dataPath)
	if err != nil {
		return nil, "", fmt.Errorf("stat data file %s: %w", m.File, err)
	}
	if !st.Mode().IsRegular() {
		return nil, "", fmt.Errorf("data file %s is not regular", m.File)
	}
	if st.Size() != m.FileSize {
		return nil, "", fmt.Errorf("size mismatch for %s: disk=%d manifest=%d", m.File, st.Size(), m.FileSize)
	}

	actualHash, err := fileSHA256(dataPath)
	if err != nil {
		return nil, "", fmt.Errorf("hash data file %s: %w", m.File, err)
	}
	if !strings.EqualFold(actualHash, m.SHA256) {
		return nil, "", fmt.Errorf("sha256 mismatch for %s: disk=%s manifest=%s", m.File, actualHash, m.SHA256)
	}
	return &m, dataPath, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
