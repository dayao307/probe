package ctlmon

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func index(table []string, v string) int {
	for i, s := range table {
		if s == v {
			return i
		}
	}
	return 99
}

func encodeSnap(s *Snapshot) []byte {
	b := make([]byte, snapSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], SnapMagic)
	le.PutUint32(b[4:], SnapLayout)
	for o, v := range map[int]uint64{8: s.Heartbeat, 16: s.UpdatedNS, 24: s.UptimeMS, 64: s.Packets,
		72: s.Drops, 80: s.RingFull, 88: s.MempoolExhausted, 96: s.Events, 104: s.CfgSwitches,
		112: s.CfgFailures, 120: s.CfgPending, 128: s.Requests, tailOffset + 8: s.OverloadTransitions} {
		le.PutUint64(b[o:], v)
	}
	for o, v := range map[int]uint32{32: s.PID, 40: s.ConfigVersion, 48: s.State, 52: s.StalledCores,
		56: s.FinishedCores, 60: s.MinConfigVersion, tailOffset: s.OverloadLevel, tailOffset + 4: s.OverloadSignals} {
		le.PutUint32(b[o:], v)
	}
	le.PutUint16(b[36:], s.Instance)
	le.PutUint16(b[38:], uint16(index(schedNames, s.Mode)))
	le.PutUint16(b[44:], uint16(len(s.Cores)))
	le.PutUint16(b[46:], uint16(len(s.Ports)))
	for i, p := range s.Ports {
		o := portOffset + i*portSize
		for j, v := range []uint64{p.IPackets, p.IBytes, p.IMissed, p.IErrors, p.RxNoMbuf} {
			le.PutUint64(b[o+8*j:], v)
		}
	}
	for i, c := range s.Cores {
		o := coreOffset + i*coreSize
		le.PutUint16(b[o:], c.Lcore)
		b[o+2] = byte(index(roleNames, c.Role))
		if c.Finished {
			b[o+3] |= 1
		}
		if c.Stalled {
			b[o+3] |= 2
		}
		le.PutUint32(b[o+4:], c.ConfigVersion)
		for j, v := range []uint64{c.Heartbeat, c.Packets, c.Drops, c.RingFull} {
			le.PutUint64(b[o+8+8*j:], v)
		}
	}
	return b
}

func sampleSnap() *Snapshot {
	return &Snapshot{Heartbeat: 7, UpdatedNS: 9, UptimeMS: 1500, PID: 4242, Instance: 1, Mode: "pipeline3",
		ConfigVersion: 3, State: StateRunning, FinishedCores: 1, MinConfigVersion: 3, Packets: 1000,
		Drops: 30, RingFull: 10, MempoolExhausted: 2, Events: 5, CfgSwitches: 4, CfgFailures: 1,
		CfgPending: 0, Requests: 11, OverloadLevel: 1, OverloadSignals: 3, OverloadTransitions: 2,
		Ports: []PortSnap{{100, 6400, 1, 2, 3}, {200, 12800, 4, 5, 6}},
		Cores: []CoreSnap{{Lcore: 1, Role: "rx", ConfigVersion: 3, Heartbeat: 8, Packets: 300, Drops: 1, RingFull: 1},
			{Lcore: 2, Role: "detect", Finished: true, Stalled: true, ConfigVersion: 3, Heartbeat: 9, Packets: 700}}}
}

func writeSHM(t *testing.T, path string, seq uint64, snap []byte) {
	t.Helper()
	buf := make([]byte, 8, shmSize)
	binary.LittleEndian.PutUint64(buf, seq)
	if err := os.WriteFile(path, append(buf, snap...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseSnapshot(t *testing.T) {
	want := sampleSnap()
	got, err := ParseSnapshot(encodeSnap(want))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "pipeline3" || got.PID != 4242 || got.Ports[1] != want.Ports[1] || got.Cores[1] != want.Cores[1] ||
		got.OverloadTransitions != 2 || got.OverloadSignals != 3 || got.Requests != 11 {
		t.Fatalf("解码不一致: %+v", got)
	}
	if got.ProcessingDrops() != 20 || (&Snapshot{Drops: 1, RingFull: 2}).ProcessingDrops() != 0 {
		t.Fatal("processing_drops 计算错误")
	}
	if name(roleNames, -1) != "unknown" || name(roleNames, 99) != "unknown" {
		t.Fatal("未知枚举未映射为 unknown")
	}
	bad := encodeSnap(want)
	binary.LittleEndian.PutUint32(bad[4:], 1)
	if _, err := ParseSnapshot(bad); err == nil {
		t.Fatal("未拒绝旧布局")
	}
	bad = encodeSnap(want)
	binary.LittleEndian.PutUint16(bad[46:], MaxPorts+1)
	if _, err := ParseSnapshot(bad); err == nil {
		t.Fatal("未拒绝越界端口数")
	}
	if _, err := ParseSnapshot(bad[:10]); err == nil {
		t.Fatal("未拒绝过短快照")
	}
}

func TestReadSHM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dp-stats")
	if _, err := ReadSHM(path); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("缺失文件应为 ErrNoSnapshot: %v", err)
	}
	writeSHM(t, path, 0, encodeSnap(sampleSnap()))
	if _, err := ReadSHM(path); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("未发布快照应为 ErrNoSnapshot: %v", err)
	}
	writeSHM(t, path, 4, encodeSnap(sampleSnap()))
	s, err := ReadSHM(path)
	if err != nil || s.Seq != 4 || s.Packets != 1000 {
		t.Fatalf("读取失败: %+v %v", s, err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSHM(path); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("尺寸不符应为 ErrNoSnapshot: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSHM(link); err == nil || errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("未拒绝符号链接: %v", err)
	}
	if _, err := ReadSHM(dir); err == nil {
		t.Fatal("未拒绝目录")
	}
	writeSHM(t, path, 5, encodeSnap(sampleSnap()))
	if _, err := ReadSHM(path); err == nil {
		t.Fatal("写者持锁时应重试耗尽")
	}
	bad := encodeSnap(sampleSnap())
	binary.LittleEndian.PutUint32(bad[0:], 1)
	writeSHM(t, path, 6, bad)
	if _, err := ReadSHM(path); err == nil {
		t.Fatal("未拒绝错误魔数")
	}
}

// TestSeqlockConcurrent 模拟 dp_mgmt_shm_write：读者不得看到 heartbeat 与 packets 不一致的撕裂快照。
func TestSeqlockConcurrent(t *testing.T) {
	words := make([]uint64, shmSize/8)
	mem := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), shmSize)
	snap := sampleSnap()
	copy(mem[8:], encodeSnap(snap))
	atomic.StoreUint64(&words[0], 2)
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for hb := uint64(1); !stop.Load(); hb++ {
			seq := atomic.LoadUint64(&words[0])
			atomic.StoreUint64(&words[0], seq+1)
			atomic.StoreUint64(&words[1+1], hb)   // heartbeat @8
			atomic.StoreUint64(&words[1+8], hb*3) // packets @64
			atomic.StoreUint64(&words[0], seq+2)
			// 真实写者每秒发布一次；留出间隙，避免读者在弱序/race 模式下始终撞上写窗口。
			time.Sleep(20 * time.Microsecond)
		}
	}()
	defer func() { stop.Store(true); wg.Wait() }()
	ok := 0
	for i := 0; i < 2000; i++ {
		s, err := readSeqlock(mem)
		if err != nil {
			continue
		}
		if s.Packets != s.Heartbeat*3 && s.Heartbeat != 7 {
			t.Fatalf("撕裂快照: heartbeat=%d packets=%d", s.Heartbeat, s.Packets)
		}
		ok++
	}
	if ok == 0 {
		t.Fatal("并发下未读到任何一致快照")
	}
}
