// author : devin_ai

// Package rulecomp 是控制面规则编译接口：通过 cgo 复用数据面 MPM 编译器，
// 把 Suricata 规则文本编译为按缓冲区分组的 Hyperscan/Vectorscan 序列化库。
//
// Package rulecomp compiles Suricata rule text into the grouped MPM image consumed by the
// data plane (dp/detect mpm_group_deserialize). It links the same C sources as the data plane,
// so the produced image is bound to the host architecture and libhs backend/version: compile
// on each target architecture (x86_64 / aarch64) instead of copying images across hosts.
package rulecomp

/*
#cgo CFLAGS: -std=c11 -D_POSIX_C_SOURCE=200809L -DMPM_HAVE_LIBHS=1 -I${SRCDIR}/../../dp/detect -I${SRCDIR}/../../dp/include
#cgo pkg-config: libhs
#include <stdlib.h>
#include "mpm_engine.h"

static int rulecomp_match_cb(const struct mpm_match *m, void *ctx);

typedef struct {
	uint32_t *ids;
	uint64_t *froms;
	uint64_t *tos;
	uint32_t cap;
	uint32_t count;
} rulecomp_matches;

static int rulecomp_match_cb(const struct mpm_match *m, void *ctx)
{
	rulecomp_matches *r = (rulecomp_matches *)ctx;
	if (r->count < r->cap) {
		r->ids[r->count] = m->id;
		r->froms[r->count] = m->from;
		r->tos[r->count] = m->to;
	}
	r->count++;
	return 0;
}

static enum mpm_status rulecomp_scan(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                                     uint16_t buffer_id, const uint8_t *data, size_t len,
                                     rulecomp_matches *out)
{
	return mpm_group_scan_block(db, ws, buffer_id, data, len, rulecomp_match_cb, out, NULL);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"hash/crc32"
	"runtime"
	"time"
	"unsafe"
)

// Mode 是缓冲区扫描模式 / Buffer scan mode.
type Mode uint8

const (
	// ModeBlock 整块扫描 / Block mode.
	ModeBlock Mode = Mode(C.MPM_MODE_BLOCK)
	// ModeStream 流式扫描，状态挂在会话上 / Stream mode with per-session state.
	ModeStream Mode = Mode(C.MPM_MODE_STREAM)
)

// MaxBuffers 是逻辑缓冲区上限 / Number of logical detection buffers.
const MaxBuffers = int(C.MPM_GROUP_MAX_BUFFERS)

// MaxImageBytes 是序列化库大小上限 / Maximum serialized image size.
const MaxImageBytes = int(C.MPM_SERIAL_MAX_BYTES)

// Status 对应 C 侧 enum mpm_status / Mirrors the C enum mpm_status.
type Status int

// ErrUnavailable 表示宿主未链接 libhs / libhs backend not available on this host.
var ErrUnavailable = errors.New("rulecomp: mpm backend unavailable")

// Error 是编译或加载失败的详细信息 / Detailed compile or load failure.
type Error struct {
	Status       Status
	BufferID     uint16
	PatternIndex int32
	Message      string
}

func (e *Error) Error() string {
	return fmt.Sprintf("rulecomp: status %d buffer %d pattern %d: %s",
		e.Status, e.BufferID, e.PatternIndex, e.Message)
}

// Options 控制分组编译 / Compile options.
type Options struct {
	// DefaultMode 未在 BufferModes 中列出的缓冲区使用的模式 / Mode for unlisted buffers.
	DefaultMode Mode
	// BufferModes 按缓冲区 ID 覆盖模式，例如 payload 用流模式 / Per-buffer overrides.
	BufferModes map[uint16]Mode
}

// Stats 是规则文本编译统计 / Rule text compile statistics.
type Stats struct {
	Records       uint64
	Parsed        uint64
	Rejected      uint64
	Unsupported   uint64
	NoFastPattern uint64
	Patterns      uint64
	InputBytes    uint64
	ParseTime     time.Duration
	CompileTime   time.Duration
}

// BufferInfo 描述库中一个缓冲区 / One buffer of the compiled database.
type BufferInfo struct {
	ID       uint16
	Mode     Mode
	Patterns uint32
	DBBytes  int
}

// ImageInfo 是序列化头信息 / Serialized image header.
type ImageInfo struct {
	FormatVersion uint16
	Arch          string
	Backend       string
	Version       string
	BufferCount   uint16
	TotalPatterns uint32
	PayloadBytes  uint32
	CRC32         uint32
}

// Database 是编译结果 / Compile result.
type Database struct {
	// Image 交给数据面 mpm_group_deserialize 的字节 / Bytes for mpm_group_deserialize.
	Image   []byte
	Info    ImageInfo
	Buffers []BufferInfo
	Stats   Stats
}

// BackendInfo 是本机 MPM 后端 / Host MPM backend.
type BackendInfo struct {
	Available bool
	Arch      string
	Backend   string
	Version   string
}

// Match 是一次命中 / One match.
type Match struct {
	ID   uint32
	From uint64
	To   uint64
}

func cstr(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

func archName(a C.uint16_t) string {
	switch a {
	case C.MPM_ARCH_X86_64:
		return "x86_64"
	case C.MPM_ARCH_AARCH64:
		return "aarch64"
	default:
		return "unknown"
	}
}

func backendName(b C.uint16_t) string {
	switch b {
	case C.MPM_BACKEND_HYPERSCAN:
		return "hyperscan"
	case C.MPM_BACKEND_VECTORSCAN:
		return "vectorscan"
	default:
		return "none"
	}
}

func statusError(st C.enum_mpm_status, cerr *C.struct_mpm_compile_error) error {
	if st == C.MPM_OK {
		return nil
	}
	if st == C.MPM_ERR_UNAVAILABLE {
		return ErrUnavailable
	}
	e := &Error{Status: Status(st), PatternIndex: -1}
	if cerr != nil {
		e.BufferID = uint16(cerr.buffer_id)
		e.PatternIndex = int32(cerr.pattern_index)
		e.Message = C.GoString(&cerr.message[0])
	}
	if e.Message == "" {
		e.Message = "mpm operation failed"
	}
	return e
}

// Backend 返回本机后端信息 / Report the host backend.
func Backend() BackendInfo {
	var info C.struct_mpm_backend_info
	C.mpm_backend_get_info(&info)
	return BackendInfo{
		Available: bool(info.available),
		Arch:      cstr(info.arch_name),
		Backend:   cstr(info.backend_name),
		Version:   cstr(info.hs_version),
	}
}

// HostArch 返回 Go 架构对应的序列化架构名 / Serialized arch name of the Go runtime.
func HostArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}

// Compile 解析规则文本、提取 fast_pattern 并分组编译、序列化。
// Compile parses rule text, extracts fast patterns, compiles them per buffer and serializes.
func Compile(rules []byte, opts Options) (*Database, error) {
	var modes [C.MPM_GROUP_MAX_BUFFERS]C.uint8_t
	var stats C.struct_mpm_rules_stats
	var cerr C.struct_mpm_compile_error
	var db *C.struct_mpm_group_db

	for i := range modes {
		modes[i] = C.uint8_t(opts.DefaultMode)
	}
	for id, m := range opts.BufferModes {
		if int(id) >= MaxBuffers {
			return nil, &Error{Status: Status(C.MPM_ERR_ARGUMENT), BufferID: id, PatternIndex: -1,
				Message: "buffer id out of range"}
		}
		modes[id] = C.uint8_t(m)
	}
	if opts.DefaultMode != ModeBlock && opts.DefaultMode != ModeStream {
		return nil, &Error{Status: Status(C.MPM_ERR_ARGUMENT), PatternIndex: -1,
			Message: "unsupported default mode"}
	}

	var text *C.uint8_t
	if len(rules) > 0 {
		text = (*C.uint8_t)(C.CBytes(rules))
		defer C.free(unsafe.Pointer(text))
	}
	st := C.mpm_rules_compile_text(text, C.size_t(len(rules)), &modes[0], C.size_t(len(modes)),
		C.enum_mpm_mode(opts.DefaultMode), &db, &stats, &cerr)
	gs := Stats{
		Records:       uint64(stats.records),
		Parsed:        uint64(stats.parsed),
		Rejected:      uint64(stats.rejected),
		Unsupported:   uint64(stats.unsupported),
		NoFastPattern: uint64(stats.no_fast_pattern),
		Patterns:      uint64(stats.patterns),
		InputBytes:    uint64(stats.input_bytes),
		ParseTime:     time.Duration(stats.parse_ns),
		CompileTime:   time.Duration(stats.compile_ns),
	}
	if err := statusError(st, &cerr); err != nil {
		return &Database{Stats: gs}, err
	}
	defer C.mpm_group_destroy(db)

	var raw *C.uint8_t
	var rawLen C.size_t
	if err := statusError(C.mpm_group_serialize(db, &raw, &rawLen), nil); err != nil {
		return &Database{Stats: gs}, err
	}
	image := C.GoBytes(unsafe.Pointer(raw), C.int(rawLen))
	C.mpm_bytes_free(raw)

	out := &Database{Image: image, Stats: gs}
	for b := 0; b < MaxBuffers; b++ {
		id := C.uint16_t(b)
		if !bool(C.mpm_group_has_buffer(db, id)) {
			continue
		}
		out.Buffers = append(out.Buffers, BufferInfo{
			ID:       uint16(b),
			Mode:     Mode(C.mpm_group_buffer_mode(db, id)),
			Patterns: uint32(C.mpm_group_buffer_pattern_count(db, id)),
			DBBytes:  int(C.mpm_group_buffer_db_bytes(db, id)),
		})
	}
	info, err := Inspect(image)
	if err != nil {
		return out, err
	}
	out.Info = info
	return out, nil
}

func withImage(image []byte, fn func(p *C.uint8_t) C.enum_mpm_status) error {
	if len(image) == 0 || len(image) > MaxImageBytes {
		return &Error{Status: Status(C.MPM_ERR_ARGUMENT), PatternIndex: -1,
			Message: "image size out of range"}
	}
	p := (*C.uint8_t)(C.CBytes(image))
	defer C.free(unsafe.Pointer(p))
	return statusError(fn(p), nil)
}

// Inspect 只解析并校验序列化头和 CRC，不要求架构匹配。
// Inspect parses and checks the header and CRC without requiring a host match.
func Inspect(image []byte) (ImageInfo, error) {
	var info C.struct_mpm_serial_info
	err := withImage(image, func(p *C.uint8_t) C.enum_mpm_status {
		return C.mpm_serial_inspect(p, C.size_t(len(image)), &info)
	})
	if err != nil {
		return ImageInfo{}, err
	}
	if err := checkImageEnvelope(image, &info); err != nil {
		return ImageInfo{}, err
	}
	return ImageInfo{
		FormatVersion: uint16(info.format_version),
		Arch:          archName(info.arch),
		Backend:       backendName(info.backend),
		Version:       fmt.Sprintf("%d.%d.%d", info.ver_major, info.ver_minor, info.ver_patch),
		BufferCount:   uint16(info.buffer_count),
		TotalPatterns: uint32(info.total_patterns),
		PayloadBytes:  uint32(info.payload_bytes),
		CRC32:         uint32(info.crc32),
	}, nil
}

// checkImageEnvelope 校验魔数、格式版本、缓冲区数、总长度与 CRC32（与 mpm_group_deserialize 一致）。
// checkImageEnvelope mirrors the host-independent checks of mpm_group_deserialize.
func checkImageEnvelope(image []byte, info *C.struct_mpm_serial_info) error {
	bad := func(msg string) error {
		return &Error{Status: Status(C.MPM_ERR_ARGUMENT), PatternIndex: -1, Message: msg}
	}
	if uint32(info.magic) != uint32(C.MPM_SERIAL_MAGIC) {
		return bad("invalid MPM serialization magic")
	}
	if uint16(info.format_version) != uint16(C.MPM_SERIAL_FORMAT_VERSION) {
		return bad("unsupported MPM serialization format version")
	}
	count := uint64(info.buffer_count)
	if count == 0 || count > uint64(C.MPM_GROUP_MAX_BUFFERS) {
		return bad("invalid buffer_count in serialized header")
	}
	body := count*uint64(C.MPM_SERIAL_ENTRY_BYTES) + uint64(info.payload_bytes)
	if uint64(C.MPM_SERIAL_HEADER_BYTES)+body != uint64(len(image)) {
		return bad("serialized database length mismatch")
	}
	if crc32.ChecksumIEEE(image[C.MPM_SERIAL_HEADER_BYTES:]) != uint32(info.crc32) {
		return bad("serialized database CRC32 checksum mismatch")
	}
	return nil
}

// Verify 在本机完整反序列化以确认数据面可加载（架构、后端、版本、CRC 均需匹配）。
// Verify fully deserializes the image to confirm the local data plane can load it.
func Verify(image []byte) error {
	var cerr C.struct_mpm_compile_error
	var db *C.struct_mpm_group_db
	err := withImage(image, func(p *C.uint8_t) C.enum_mpm_status {
		return C.mpm_group_deserialize(p, C.size_t(len(image)), &db, &cerr)
	})
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			e.Message = C.GoString(&cerr.message[0])
		}
		return err
	}
	C.mpm_group_destroy(db)
	return nil
}

// Scan 加载序列化库并对单个块模式缓冲区扫描，用于控制面自检与一致性测试。
// Scan loads the image and block-scans one buffer; for control-plane self-checks and tests.
func Scan(image []byte, bufferID uint16, data []byte, maxMatches int) ([]Match, int, error) {
	var cerr C.struct_mpm_compile_error
	var db *C.struct_mpm_group_db
	var pool *C.struct_mpm_scratch_pool

	if maxMatches <= 0 {
		maxMatches = 1024
	}
	err := withImage(image, func(p *C.uint8_t) C.enum_mpm_status {
		return C.mpm_group_deserialize(p, C.size_t(len(image)), &db, &cerr)
	})
	if err != nil {
		return nil, 0, err
	}
	defer C.mpm_group_destroy(db)
	if err := statusError(C.mpm_scratch_pool_create(db, 1, &pool), nil); err != nil {
		return nil, 0, err
	}
	defer C.mpm_scratch_pool_destroy(pool)

	ids := (*C.uint32_t)(C.calloc(C.size_t(maxMatches), C.size_t(unsafe.Sizeof(C.uint32_t(0)))))
	froms := (*C.uint64_t)(C.calloc(C.size_t(maxMatches), C.size_t(unsafe.Sizeof(C.uint64_t(0)))))
	tos := (*C.uint64_t)(C.calloc(C.size_t(maxMatches), C.size_t(unsafe.Sizeof(C.uint64_t(0)))))
	defer C.free(unsafe.Pointer(ids))
	defer C.free(unsafe.Pointer(froms))
	defer C.free(unsafe.Pointer(tos))
	if ids == nil || froms == nil || tos == nil {
		return nil, 0, &Error{Status: Status(C.MPM_ERR_COMPILE), PatternIndex: -1,
			Message: "out of memory"}
	}
	res := C.rulecomp_matches{ids: ids, froms: froms, tos: tos, cap: C.uint32_t(maxMatches)}

	var buf *C.uint8_t
	if len(data) > 0 {
		buf = (*C.uint8_t)(C.CBytes(data))
		defer C.free(unsafe.Pointer(buf))
	}
	st := C.rulecomp_scan(db, C.mpm_scratch_pool_get(pool, 0), C.uint16_t(bufferID), buf,
		C.size_t(len(data)), &res)
	if err := statusError(st, nil); err != nil {
		return nil, 0, err
	}
	n := int(res.count)
	kept := n
	if kept > maxMatches {
		kept = maxMatches
	}
	gi := unsafe.Slice(ids, kept)
	gf := unsafe.Slice(froms, kept)
	gt := unsafe.Slice(tos, kept)
	out := make([]Match, kept)
	for i := 0; i < kept; i++ {
		out[i] = Match{ID: uint32(gi[i]), From: uint64(gf[i]), To: uint64(gt[i])}
	}
	return out, n, nil
}
