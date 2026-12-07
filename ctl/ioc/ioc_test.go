package ioc

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportCSVAndDedup(t *testing.T) {
	csvData := "\xef\xbb\xbf" + `# sample threat feed
type,value,source,confidence,threat_type,family,tags,external_id
ipv4,192.0.2.1,feed-a,80,c2,cobalt-strike,apt;c2,ext-1
ipv4,192.0.2.0/24,feed-a,60,scanner,,scan,ext-2
ipv6,2001:db8::/48,feed-a,70,c2,mirai,botnet|ipv6,ext-3
domain,Evil.Example.TEST.,feed-a,75,phishing,phishkit,phish,ext-4
domain,*.sub.example.test,feed-a,85,c2,emotet,c2,ext-5
url,HTTP://Example.TEST:80/a/b?k=1#frag,feed-a,90,malware,loader,dropper,ext-6
file_md5,0123456789ABCDEF0123456789ABCDEF,feed-a,95,malware,trojan,hash,ext-7
file_sha1,0123456789abcdef0123456789abcdef01234567,feed-a,95,malware,,hash,ext-8
file_sha256,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,feed-a,95,malware,,hash,ext-9
ja3,0123456789abcdef0123456789abcdef,feed-a,70,c2,cobalt-strike,tls,ext-10
cert_sha1,abcdef0123456789abcdef0123456789abcdef01,feed-a,65,c2,,cert,ext-11
cert_sha256,abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789,feed-a,65,c2,,cert,ext-12
# duplicate with higher confidence should merge metadata
ipv4,192.0.2.1/32,feed-b,95,apt,cobalt-strike-v2,apt;vip,ext-13
# invalid rows
badtype,1.2.3.4,feed-a,50,c2,,x,ext-14
ipv4,999.0.0.1,feed-a,50,c2,,x,ext-15
ipv4,198.51.100.1,feed-a,150,c2,,x,ext-16
`

	store := NewStore()
	stats, err := store.ImportCSV(strings.NewReader(csvData), ImportOptions{
		DefaultSource:     "default",
		DefaultConfidence: 50,
	})
	if err != nil {
		t.Fatalf("ImportCSV failed: %v", err)
	}
	if stats.Imported != 12 || stats.Deduplicated != 1 || stats.Invalid != 3 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if store.Len() != 12 {
		t.Fatalf("expected 12 unique records, got %d", store.Len())
	}

	// 验证去重合并：高置信度胜出且标签合并去重。
	meta, ok := store.LookupMeta(1)
	if !ok {
		t.Fatalf("LookupMeta(1) missing")
	}
	if meta.Confidence != 95 || meta.Source != "feed-b" || meta.Family != "cobalt-strike-v2" {
		t.Fatalf("unexpected merged metadata: %+v", meta)
	}
	if len(meta.Tags) != 3 || meta.Tags[0] != "apt" || meta.Tags[1] != "c2" || meta.Tags[2] != "vip" {
		t.Fatalf("unexpected merged tags: %+v", meta.Tags)
	}

	// 验证 *.domain 自动转为 KindDomainSuffix。
	recs := store.Records()
	if recs[4].Kind != KindDomainSuffix || recs[4].Canonical != "sub.example.test" {
		t.Fatalf("expected domain_suffix sub.example.test, got %+v", recs[4])
	}
	if recs[5].Canonical != "http://example.test/a/b?k=1" {
		t.Fatalf("unexpected normalized url: %q", recs[5].Canonical)
	}
}

func TestImportJSONFormats(t *testing.T) {
	// 1. JSON 数组
	arrayJSON := `[
		{"type":"ipv4","value":"198.51.100.10","source":"json-arr","confidence":80,"threat_type":"c2","family":"beacon","tags":["t1","t2"]},
		{"kind":"url","ioc":"https://Example.Test:443/login","confidence":70,"tags":"web;phish"}
	]`
	// 2. JSON 包装对象
	wrapperJSON := `{"source":"wrapped-feed","indicators":[
		{"ioc_type":"domain_suffix","indicator":"bad.example.org","category":"malware"}
	]}`
	// 3. JSONL 流
	jsonlData := `{"type":"ja3","value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confidence":60}
{"type":"cert_sha256","value":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
`

	store := NewStore()
	opts := ImportOptions{DefaultSource: "fallback", DefaultConfidence: 50}

	st1, err := store.Import(strings.NewReader(arrayJSON), FormatAuto, opts)
	if err != nil || st1.Imported != 2 {
		t.Fatalf("array import: st=%+v err=%v", st1, err)
	}
	st2, err := store.Import(strings.NewReader(wrapperJSON), FormatJSON, opts)
	if err != nil || st2.Imported != 1 {
		t.Fatalf("wrapper import: st=%+v err=%v", st2, err)
	}
	st3, err := store.Import(strings.NewReader(jsonlData), FormatAuto, opts)
	if err != nil || st3.Imported != 2 {
		t.Fatalf("jsonl import: st=%+v err=%v", st3, err)
	}
	if store.Len() != 5 {
		t.Fatalf("expected 5 records, got %d", store.Len())
	}
	meta3, _ := store.LookupMeta(3)
	if meta3.Source != "wrapped-feed" || meta3.ThreatType != "malware" {
		t.Fatalf("unexpected wrapper metadata: %+v", meta3)
	}
}

func TestImportSTIX21Bundle(t *testing.T) {
	stixJSON := `{
  "type": "bundle",
  "id": "bundle--11111111-1111-1111-1111-111111111111",
  "objects": [
    {
      "type": "identity",
      "spec_version": "2.1",
      "id": "identity--aaaa",
      "name": "Internal Threat Intel"
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--1",
      "name": "CobaltStrike",
      "created_by_ref": "identity--aaaa",
      "confidence": 90,
      "indicator_types": ["malicious-activity", "c2"],
      "labels": ["apt29"],
      "pattern_type": "stix",
      "pattern": "[ipv4-addr:value = '203.0.113.5' OR domain-name:value = '*.c2.example.test' OR url:value = 'http://c2.example.test:8080/beacon']",
      "valid_from": "2026-01-01T00:00:00Z"
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--2",
      "created_by_ref": "identity--aaaa",
      "confidence": 85,
      "pattern_type": "stix",
      "pattern": "[file:hashes.'SHA-256' = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' AND x509-certificate:hashes.'SHA-1' = '11223344556677889900aabbccddeeff00112233' AND network-traffic:extensions.'tls-ext'.ja3 = 'deadbeefdeadbeefdeadbeefdeadbeef']"
    },
    {
      "type": "ipv6-addr",
      "spec_version": "2.1",
      "id": "ipv6-addr--1",
      "value": "2001:db8:cafe::1"
    },
    {
      "type": "file",
      "spec_version": "2.1",
      "id": "file--1",
      "hashes": {
        "MD5": "abcdefabcdefabcdefabcdefabcdefab"
      }
    },
    {
      "type": "relationship",
      "id": "relationship--1"
    }
  ]
}`

	store := NewStore()
	stats, err := store.Import(strings.NewReader(stixJSON), FormatAuto, ImportOptions{
		DefaultSource:     "fallback",
		DefaultConfidence: 40,
	})
	if err != nil {
		t.Fatalf("ImportSTIX failed: %v", err)
	}
	if stats.Imported != 8 || stats.Invalid != 0 || stats.Skipped != 2 {
		t.Fatalf("unexpected stix stats: %+v", stats)
	}

	meta1, ok := store.LookupMeta(1)
	if !ok {
		t.Fatalf("missing meta 1")
	}
	if meta1.Source != "Internal Threat Intel" || meta1.Confidence != 90 ||
		meta1.ThreatType != "malicious-activity" || meta1.Family != "CobaltStrike" ||
		meta1.ExternalID != "indicator--1" {
		t.Fatalf("unexpected stix meta: %+v", meta1)
	}
}

func TestSnapshotAndMetadataRoundTrip(t *testing.T) {
	store := NewStore()
	entries := []struct {
		kind Kind
		val  string
	}{
		{KindIPv4, "192.0.2.1"},
		{KindIPv4, "198.51.100.0/24"},
		{KindIPv6, "2001:db8::/48"},
		{KindDomain, "evil.example.test"},
		{KindDomainSuffix, "c2.example.test"},
		{KindURL, "http://evil.example.test/path?x=1"},
		{KindFileMD5, "0123456789abcdef0123456789abcdef"},
		{KindFileSHA1, "0123456789abcdef0123456789abcdef01234567"},
		{KindFileSHA256, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{KindTLSJA3, "fedcba9876543210fedcba9876543210"},
		{KindCertSHA1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{KindCertSHA256, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	for i, e := range entries {
		if _, _, err := store.Add(e.kind, e.val, Metadata{
			Source:     "unit-test",
			Confidence: uint8(50 + i),
			ThreatType: "c2",
			Tags:       []string{"tag-a"},
		}); err != nil {
			t.Fatalf("Add(%v, %q): %v", e.kind, e.val, err)
		}
	}

	var snapBuf bytes.Buffer
	hdr, err := store.WriteSnapshot(&snapBuf)
	if err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	if hdr.RecordCount != uint32(len(entries)) {
		t.Fatalf("unexpected record count: %d", hdr.RecordCount)
	}

	gotHdr, gotRecs, err := ReadSnapshot(bytes.NewReader(snapBuf.Bytes()))
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	if gotHdr != hdr || len(gotRecs) != len(entries) {
		t.Fatalf("roundtrip mismatch: hdr=%+v recs=%d", gotHdr, len(gotRecs))
	}

	// 破坏单字节应触发 CRC32 校验失败。
	corrupted := append([]byte(nil), snapBuf.Bytes()...)
	corrupted[len(corrupted)-1] ^= 0xff
	if _, _, err := ReadSnapshot(bytes.NewReader(corrupted)); err == nil {
		t.Fatalf("expected CRC mismatch error on corrupted snapshot")
	}

	// 元数据 JSONL 往返。
	var metaBuf bytes.Buffer
	if err := store.WriteMetadataJSONL(&metaBuf); err != nil {
		t.Fatalf("WriteMetadataJSONL: %v", err)
	}
	metaMap, err := ReadMetadataJSONL(bytes.NewReader(metaBuf.Bytes()))
	if err != nil {
		t.Fatalf("ReadMetadataJSONL: %v", err)
	}
	if len(metaMap) != len(entries) || metaMap[1].Source != "unit-test" {
		t.Fatalf("unexpected metadata map: len=%d m1=%+v", len(metaMap), metaMap[1])
	}
}

func TestImportFileByExtension(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "feed.csv")
	if err := os.WriteFile(csvPath, []byte("type,value\ndomain,alpha.test\n"), 0o600); err != nil {
		t.Fatalf("write temp csv: %v", err)
	}
	store := NewStore()
	st, err := store.ImportFile(csvPath, FormatAuto, ImportOptions{DefaultSource: "file"})
	if err != nil || st.Imported != 1 {
		t.Fatalf("ImportFile: st=%+v err=%v", st, err)
	}
}

func TestNormalizationEdgeCases(t *testing.T) {
	invalidCases := []struct {
		kind Kind
		val  string
	}{
		{KindIPv4, "2001:db8::1"},
		{KindIPv6, "192.0.2.1"},
		{KindDomain, ".bad.test"},
		{KindDomain, "-bad.test"},
		{KindDomain, "a..b.test"},
		{KindURL, "ftp://example.test/a"},
		{KindURL, "http://user@example.test/a"},
		{KindURL, "http://example.test:0/a"},
		{KindURL, "http://example.test:70000/a"},
		{KindFileMD5, "not-hex"},
		{KindFileSHA1, "abcd"},
		{KindFileSHA256, "zzzz"},
	}
	for _, tc := range invalidCases {
		if _, _, _, _, err := NormalizeAndValidate(tc.kind, tc.val); err == nil {
			t.Errorf("expected error for (%v, %q)", tc.kind, tc.val)
		}
	}
}

func TestKindStringAndErrorPaths(t *testing.T) {
	for k := KindIPv4; k <= KindCertSHA256; k++ {
		if k.String() == "" || strings.HasPrefix(k.String(), "unknown") {
			t.Fatalf("unexpected Kind.String() for %d: %q", k, k.String())
		}
	}
	if !KindIPv4.IsIP() || !KindIPv6.IsIP() || KindDomain.IsIP() {
		t.Fatalf("unexpected IsIP result")
	}
	if !strings.HasPrefix(Kind(99).String(), "unknown") {
		t.Fatalf("expected unknown kind string")
	}

	// STIX 单对象与不支持模式。
	store := NewStore()
	singleSTIX := `{"type":"indicator","spec_version":"2.1","id":"indicator--x","pattern_type":"yara","pattern":"rule x{}"}`
	st, err := store.ImportSTIX(strings.NewReader(singleSTIX), ImportOptions{})
	if err != nil || st.Skipped != 1 {
		t.Fatalf("expected skipped non-stix pattern: st=%+v err=%v", st, err)
	}

	badSTIX := `{"type":"indicator","id":"indicator--bad","pattern":"[ipv4-addr:value = 'unterminated"}`
	st, err = store.ImportSTIX(strings.NewReader(badSTIX), ImportOptions{})
	if err != nil || st.Invalid != 1 {
		t.Fatalf("expected invalid unterminated pattern: st=%+v err=%v", st, err)
	}

	// 不支持的格式与损坏快照头。
	if _, err := store.Import(strings.NewReader(""), Format("xml"), ImportOptions{}); err == nil {
		t.Fatalf("expected error on unsupported format")
	}
	if _, _, err := ReadSnapshot(bytes.NewReader([]byte("BAD!"))); err == nil {
		t.Fatalf("expected error on short snapshot")
	}
	var badHdr [SnapshotHeaderSize]byte
	copy(badHdr[0:4], "NOPE")
	if _, _, err := ReadSnapshot(bytes.NewReader(badHdr[:])); err == nil {
		t.Fatalf("expected error on bad magic")
	}
	copy(badHdr[0:4], SnapshotMagic)
	badHdr[4] = 99
	if _, _, err := ReadSnapshot(bytes.NewReader(badHdr[:])); err == nil {
		t.Fatalf("expected error on bad version")
	}
}
