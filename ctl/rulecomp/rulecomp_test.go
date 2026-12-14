// author : devin_ai

package rulecomp

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const sampleRules = `# sample
alert http any any -> any any (msg:"uri"; http.uri; content:"/login"; sid:1;)
alert tcp any any -> any any (msg:"payload"; content:"evil"; nocase; sid:2;)
alert tcp any any -> any any (msg:"bad"; content:"x" sid:3;)
alert tcp any any -> any any (msg:"no fp"; content:!"benign"; sid:4;)
`

func requireBackend(t *testing.T) BackendInfo {
	t.Helper()
	b := Backend()
	if !b.Available {
		t.Skip("libhs backend unavailable")
	}
	return b
}

func TestBackendMatchesHost(t *testing.T) {
	b := requireBackend(t)
	if b.Arch != HostArch() {
		t.Fatalf("backend arch %q != host %q", b.Arch, HostArch())
	}
	if b.Backend != "hyperscan" && b.Backend != "vectorscan" {
		t.Fatalf("unexpected backend %q", b.Backend)
	}
	if b.Arch == "aarch64" && b.Backend != "vectorscan" {
		t.Fatalf("aarch64 must use vectorscan, got %q", b.Backend)
	}
}

func TestCompileInspectVerifyScan(t *testing.T) {
	b := requireBackend(t)
	db, err := Compile([]byte(sampleRules), Options{
		DefaultMode: ModeBlock,
		BufferModes: map[uint16]Mode{BufferFileData: ModeStream},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	st := db.Stats
	if st.Records != 4 || st.Parsed != 3 || st.Rejected != 1 || st.NoFastPattern != 1 ||
		st.Patterns != 2 {
		t.Fatalf("unexpected stats %+v", st)
	}
	if st.InputBytes != uint64(len(sampleRules)) || st.CompileTime <= 0 {
		t.Fatalf("bad timing/bytes %+v", st)
	}
	if db.Info.Arch != b.Arch || db.Info.Backend != b.Backend || db.Info.TotalPatterns != 2 ||
		db.Info.BufferCount != 2 || db.Info.FormatVersion != 1 {
		t.Fatalf("unexpected image info %+v", db.Info)
	}
	if len(db.Buffers) != 2 || db.Buffers[0].ID != BufferPayload ||
		db.Buffers[1].ID != BufferHTTPURI || db.Buffers[0].Mode != ModeBlock {
		t.Fatalf("unexpected buffers %+v", db.Buffers)
	}
	if err := Verify(db.Image); err != nil {
		t.Fatalf("verify: %v", err)
	}

	m, n, err := Scan(db.Image, BufferPayload, []byte("an EViL payload, evil"), 8)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if n != 2 || len(m) != 2 || m[0] != (Match{ID: 2, From: 3, To: 7}) || m[1].To != 21 {
		t.Fatalf("unexpected matches %d %+v", n, m)
	}
	m, n, err = Scan(db.Image, BufferHTTPURI, []byte("/a/login"), 0)
	if err != nil || n != 1 || m[0].ID != 1 {
		t.Fatalf("uri scan: %v %d %+v", err, n, m)
	}
	_, n, err = Scan(db.Image, BufferDNSQuery, []byte("evil"), 4)
	if err != nil || n != 0 {
		t.Fatalf("empty buffer scan: %v %d", err, n)
	}
	_, n, err = Scan(db.Image, BufferPayload, []byte(strings.Repeat("evil", 10)), 3)
	if err != nil || n != 10 {
		t.Fatalf("truncated scan: %v %d", err, n)
	}
}

func TestStreamModeBuffer(t *testing.T) {
	requireBackend(t)
	db, err := Compile([]byte(sampleRules), Options{
		DefaultMode: ModeStream,
		BufferModes: map[uint16]Mode{BufferHTTPURI: ModeBlock},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if db.Buffers[0].Mode != ModeStream || db.Buffers[1].Mode != ModeBlock {
		t.Fatalf("unexpected modes %+v", db.Buffers)
	}
	if err := Verify(db.Image); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// 流模式缓冲区不能用块扫描 / stream buffers reject block scans
	if _, _, err := Scan(db.Image, BufferPayload, []byte("evil"), 1); err == nil {
		t.Fatalf("expected block scan on stream buffer to fail")
	}
}

func TestTamperedAndInvalidImages(t *testing.T) {
	requireBackend(t)
	db, err := Compile([]byte(sampleRules), Options{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	bad := append([]byte(nil), db.Image...)
	bad[len(bad)-1] ^= 0xFF
	if err := Verify(bad); err == nil {
		t.Fatalf("tampered image accepted")
	}
	var e *Error
	if _, err := Inspect(bad); !errors.As(err, &e) || !strings.Contains(e.Error(), "CRC32") {
		t.Fatalf("expected CRC32 *Error, got %v", err)
	}
	if _, err := Inspect(bad[:10]); !errors.As(err, &e) {
		t.Fatalf("expected *Error for truncated header, got %v", err)
	}
	badMagic := append([]byte(nil), db.Image...)
	badMagic[0] ^= 0xFF
	if _, err := Inspect(badMagic); !errors.As(err, &e) || !strings.Contains(e.Error(), "magic") {
		t.Fatalf("expected magic *Error, got %v", err)
	}
	if _, err := Inspect(db.Image[:len(db.Image)-1]); !errors.As(err, &e) {
		t.Fatalf("expected length *Error, got %v", err)
	}
	if !strings.Contains(e.Error(), "status") {
		t.Fatalf("error text %q", e.Error())
	}
	// 伪造架构字段：模拟把另一架构编译的库拿到本机加载
	foreign := append([]byte(nil), db.Image...)
	foreign[6] ^= 0x03
	if err := Verify(foreign); err == nil {
		t.Fatalf("foreign-arch image accepted")
	}
	if _, err := Inspect(nil); err == nil {
		t.Fatalf("empty image accepted")
	}
	if err := Verify(nil); err == nil {
		t.Fatalf("empty image verified")
	}
	if _, _, err := Scan(nil, 0, nil, 0); err == nil {
		t.Fatalf("empty image scanned")
	}
}

func TestCompileErrors(t *testing.T) {
	if _, err := Compile([]byte(sampleRules), Options{BufferModes: map[uint16]Mode{uint16(MaxBuffers): ModeBlock}}); err == nil {
		t.Fatalf("out of range buffer accepted")
	}
	if _, err := Compile([]byte(sampleRules), Options{DefaultMode: Mode(9)}); err == nil {
		t.Fatalf("invalid mode accepted")
	}
	requireBackend(t)
	db, err := Compile([]byte("# nothing\n"), Options{})
	var e *Error
	if !errors.As(err, &e) || e.Message == "" || db == nil || db.Stats.Records != 0 {
		t.Fatalf("expected empty ruleset error, got %v %+v", err, db)
	}
	if _, err := Compile(nil, Options{}); err == nil {
		t.Fatalf("nil rules accepted")
	}
}

func TestCompileManyRules(t *testing.T) {
	requireBackend(t)
	var sb strings.Builder
	const n = 2000
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "alert http any any -> any any (msg:\"r%d\"; http.uri; content:\"/p%05d/x\"; sid:%d;)\n",
			i, i, 100000+i)
	}
	db, err := Compile([]byte(sb.String()), Options{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if db.Stats.Patterns != n || db.Info.TotalPatterns != n {
		t.Fatalf("patterns %d/%d", db.Stats.Patterns, db.Info.TotalPatterns)
	}
	m, cnt, err := Scan(db.Image, BufferHTTPURI, []byte("GET /p01234/x"), 4)
	if err != nil || cnt != 1 || m[0].ID != 101234 {
		t.Fatalf("scan: %v %d %+v", err, cnt, m)
	}
}
