// author : devin_ai

// Package ctlmon 实现 probe-ctl 的看门狗、统计采集、Prometheus 指标与设备告警（T50 第 3 部分）。
// Package ctlmon implements the probe-ctl watchdog, stats collection, Prometheus metrics and device alarms.
package ctlmon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// T20 共享内存快照布局 v2（dp/core/dp_mgmt.h），全部字段小端。
// T20 shared-memory snapshot layout v2 (dp/core/dp_mgmt.h); all fields little-endian.
const (
	SnapMagic    = 0x54534450
	SnapLayout   = 2
	MaxPorts     = 2
	MaxCores     = 128
	snapSize     = 5352
	shmSize      = 8 + snapSize
	portOffset   = 136
	portSize     = 40
	coreOffset   = 216
	coreSize     = 40
	tailOffset   = coreOffset + MaxCores*coreSize
	readRetries  = 64
	StateRunning = 1
	StateStop    = 2
)

var roleNames = []string{"mgmt", "rtc_worker", "rx", "worker", "session", "detect"}
var schedNames = []string{"rtc", "pipeline2", "pipeline3"}

// PortSnap 为单口硬件计数。
// PortSnap holds per-port hardware counters.
type PortSnap struct {
	IPackets, IBytes, IMissed, IErrors, RxNoMbuf uint64
}

// CoreSnap 为单核计数与状态。
// CoreSnap holds per-core counters and state.
type CoreSnap struct {
	Lcore         uint16
	Role          string
	Finished      bool
	Stalled       bool
	ConfigVersion uint32
	Heartbeat     uint64
	Packets       uint64
	Drops         uint64
	RingFull      uint64
}

// Snapshot 为一份一致的数据面统计快照。
// Snapshot is one consistent data-plane statistics snapshot.
type Snapshot struct {
	Seq                 uint64
	Heartbeat           uint64
	UpdatedNS           uint64
	UptimeMS            uint64
	PID                 uint32
	Instance            uint16
	Mode                string
	ConfigVersion       uint32
	State               uint32
	StalledCores        uint32
	FinishedCores       uint32
	MinConfigVersion    uint32
	Packets             uint64
	Drops               uint64
	RingFull            uint64
	MempoolExhausted    uint64
	Events              uint64
	CfgSwitches         uint64
	CfgFailures         uint64
	CfgPending          uint64
	Requests            uint64
	OverloadLevel       uint32
	OverloadSignals     uint32
	OverloadTransitions uint64
	Ports               []PortSnap
	Cores               []CoreSnap
}

// ProcessingDrops 返回软件丢包扣除 ring 满丢包（与 T20 stats 命令一致）。
// ProcessingDrops returns software drops minus ring-full drops, as the T20 stats command does.
func (s *Snapshot) ProcessingDrops() uint64 {
	if s.Drops >= s.RingFull {
		return s.Drops - s.RingFull
	}
	return 0
}

func name(table []string, v int) string {
	if v >= 0 && v < len(table) {
		return table[v]
	}
	return "unknown"
}

// ParseSnapshot 解码快照字节（不含 seq）。
// ParseSnapshot decodes snapshot bytes (without the seq word).
func ParseSnapshot(b []byte) (*Snapshot, error) {
	if len(b) < snapSize {
		return nil, fmt.Errorf("snapshot too short: %d bytes", len(b))
	}
	le := binary.LittleEndian
	u16 := func(o int) uint16 { return le.Uint16(b[o:]) }
	u32 := func(o int) uint32 { return le.Uint32(b[o:]) }
	u64 := func(o int) uint64 { return le.Uint64(b[o:]) }
	if u32(0) != SnapMagic || u32(4) != SnapLayout {
		return nil, fmt.Errorf("unexpected snapshot magic/layout %#x/%d", u32(0), u32(4))
	}
	cores, ports := int(u16(44)), int(u16(46))
	if cores > MaxCores || ports > MaxPorts {
		return nil, fmt.Errorf("snapshot core/port count out of range: %d/%d", cores, ports)
	}
	s := &Snapshot{
		Heartbeat: u64(8), UpdatedNS: u64(16), UptimeMS: u64(24), PID: u32(32),
		Instance: u16(36), Mode: name(schedNames, int(u16(38))), ConfigVersion: u32(40),
		State: u32(48), StalledCores: u32(52), FinishedCores: u32(56), MinConfigVersion: u32(60),
		Packets: u64(64), Drops: u64(72), RingFull: u64(80), MempoolExhausted: u64(88),
		Events: u64(96), CfgSwitches: u64(104), CfgFailures: u64(112), CfgPending: u64(120),
		Requests: u64(128), OverloadLevel: u32(tailOffset), OverloadSignals: u32(tailOffset + 4),
		OverloadTransitions: u64(tailOffset + 8),
	}
	for i := 0; i < ports; i++ {
		o := portOffset + i*portSize
		s.Ports = append(s.Ports, PortSnap{u64(o), u64(o + 8), u64(o + 16), u64(o + 24), u64(o + 32)})
	}
	for i := 0; i < cores; i++ {
		o := coreOffset + i*coreSize
		flags := b[o+3]
		s.Cores = append(s.Cores, CoreSnap{
			Lcore: u16(o), Role: name(roleNames, int(b[o+2])), Finished: flags&1 != 0, Stalled: flags&2 != 0,
			ConfigVersion: u32(o + 4), Heartbeat: u64(o + 8), Packets: u64(o + 16), Drops: u64(o + 24),
			RingFull: u64(o + 32),
		})
	}
	return s, nil
}

// ErrNoSnapshot 表示快照文件不存在或尚未发布。
// ErrNoSnapshot means the snapshot file is missing or not yet published.
var ErrNoSnapshot = errors.New("stats snapshot not available")

// ReadSHM 以 seqlock 协议读取一份一致快照；每次重新打开，以跟随数据面重启后的新文件。
// ReadSHM reads a consistent snapshot using the seqlock protocol, reopening the file each time so a
// restarted data plane's new file is picked up.
func ReadSHM(path string) (*Snapshot, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoSnapshot
		}
		return nil, fmt.Errorf("open stats shm: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat stats shm: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("stats shm is not a regular file")
	}
	if info.Size() != shmSize {
		return nil, ErrNoSnapshot
	}
	mem, err := unix.Mmap(int(f.Fd()), 0, shmSize, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap stats shm: %w", err)
	}
	defer func() { _ = unix.Munmap(mem) }()
	return readSeqlock(mem)
}

func word(mem []byte, i int) uint64 {
	// 快照逐字为 C11 原子变量，按 8 字节原子读取以配合写者的 release 栅栏。
	return atomic.LoadUint64((*uint64)(unsafe.Pointer(&mem[i*8])))
}

func readSeqlock(mem []byte) (*Snapshot, error) {
	buf := make([]byte, snapSize)
	for attempt := 0; attempt < readRetries; attempt++ {
		begin := word(mem, 0)
		if begin&1 != 0 {
			continue
		}
		for i := 0; i < snapSize/8; i++ {
			binary.LittleEndian.PutUint64(buf[i*8:], word(mem, i+1))
		}
		if word(mem, 0) != begin {
			continue
		}
		if begin == 0 {
			return nil, ErrNoSnapshot
		}
		s, err := ParseSnapshot(buf)
		if err != nil {
			return nil, err
		}
		s.Seq = begin
		return s, nil
	}
	return nil, errors.New("stats shm busy: seqlock retries exhausted")
}
