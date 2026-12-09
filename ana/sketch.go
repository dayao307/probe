package ana

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
)

const (
	hllSize    = 256
	cmsDepth   = 4
	cmsWidth   = 1024
	maxSources = 128 * 256
)

type registers [hllSize]byte

func (r *registers) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("HLL 寄存器: %w", err)
	}
	if len(value) != 2*hllSize {
		return fmt.Errorf("HLL 寄存器长度错误: %d", len(value))
	}
	if _, err := hex.Decode(r[:], []byte(value)); err != nil {
		return fmt.Errorf("HLL 寄存器编码: %w", err)
	}
	for _, rank := range r {
		if rank > 57 {
			return fmt.Errorf("HLL 寄存器秩超限: %d", rank)
		}
	}
	return nil
}

func (r *registers) cardinality() uint64 {
	var sum float64
	var zeros int
	for _, rank := range r {
		sum += math.Ldexp(1, -int(rank))
		if rank == 0 {
			zeros++
		}
	}
	const m = hllSize
	estimate := 0.7213 / (1 + 1.079/m) * m * m / sum
	if estimate <= 2.5*m && zeros != 0 {
		estimate = m * math.Log(m/float64(zeros))
	}
	if estimate >= math.MaxUint64 {
		return math.MaxUint64
	}
	return uint64(math.Round(estimate))
}

type sketchSource struct {
	IP       netip.Addr `json:"src_ip"`
	Failures uint64     `json:"failures"`
	Partial  bool       `json:"partial"`
	IPs      *registers `json:"dst_ip_hll"`
	Ports    *registers `json:"dst_port_hll"`
}

func (s *sketchSource) merge(other sketchSource) {
	for i := range s.IPs {
		s.IPs[i] = max(s.IPs[i], other.IPs[i])
		s.Ports[i] = max(s.Ports[i], other.Ports[i])
	}
	s.Failures = saturatingAdd(s.Failures, other.Failures)
	s.Partial = s.Partial || other.Partial
}

type cmsRows struct {
	Rows []map[uint16]uint64 `json:"rows"`
}

type wireSketch struct {
	Kind     string `json:"kind"`
	Version  int    `json:"version"`
	Start    int64  `json:"start_unix_s"`
	Duration int64  `json:"duration_s"`
	Hash     struct {
		Name string  `json:"name"`
		Seed *uint64 `json:"seed"`
	} `json:"hash"`
	HLL struct {
		Precision int            `json:"precision"`
		Sources   int            `json:"sources"`
		Emitted   int            `json:"emitted"`
		Evicted   uint64         `json:"evicted"`
		Items     []sketchSource `json:"items"`
	} `json:"hll"`
	CMS struct {
		Key   string  `json:"key"`
		Depth int     `json:"depth"`
		Width int     `json:"width"`
		SYN   cmsRows `json:"syn"`
	} `json:"cms"`
}

type mergedSketch struct {
	seed    uint64
	sources map[netip.Addr]sketchSource
	partial bool
	syn     [cmsDepth][cmsWidth]uint64
}

func mergeSketches(batch Batch) (*mergedSketch, error) {
	m := &mergedSketch{sources: make(map[netip.Addr]sketchSource)}
	for i, raw := range batch.Sketches {
		if err := m.addSketch(batch.Start, batch.Duration, i == 0, raw); err != nil {
			return nil, fmt.Errorf("摘要 %d: %w", i+1, err)
		}
	}
	return m, nil
}

func (m *mergedSketch) addSketch(start, duration int64, first bool, raw json.RawMessage) error {
	var s wireSketch
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("解码 T27 摘要: %w", err)
	}
	if s.Kind != "traffic_sketch" || s.Version != 1 || s.Hash.Name != "fmix64-chain" ||
		s.Hash.Seed == nil || s.HLL.Precision != 8 ||
		s.CMS.Key != "dst_ip" || s.CMS.Depth != cmsDepth || s.CMS.Width != cmsWidth {
		return fmt.Errorf("不支持的 T27 摘要格式")
	}
	if s.Start != start || s.Duration != duration || (!first && *s.Hash.Seed != m.seed) {
		return fmt.Errorf("摘要窗口或哈希种子不一致")
	}
	m.seed = *s.Hash.Seed
	if len(s.HLL.Items) != s.HLL.Emitted || s.HLL.Sources < s.HLL.Emitted ||
		s.HLL.Sources > maxSources {
		return fmt.Errorf("HLL 源条数无效")
	}
	m.partial = m.partial || s.HLL.Evicted > 0 || s.HLL.Sources > s.HLL.Emitted
	seen := make(map[netip.Addr]struct{}, len(s.HLL.Items))
	for _, src := range s.HLL.Items {
		if !validIP(src.IP) || src.IPs == nil || src.Ports == nil {
			return fmt.Errorf("HLL 源地址或寄存器缺失")
		}
		if _, duplicate := seen[src.IP]; duplicate {
			return fmt.Errorf("同一摘要中重复的 HLL 源")
		}
		seen[src.IP] = struct{}{}
		if current, ok := m.sources[src.IP]; ok {
			current.merge(src)
			src = current
		}
		m.sources[src.IP] = src
	}
	if len(s.CMS.SYN.Rows) != cmsDepth {
		return fmt.Errorf("SYN CMS 行数错误")
	}
	for row, cells := range s.CMS.SYN.Rows {
		if cells == nil {
			return fmt.Errorf("SYN CMS 空行必须为对象")
		}
		for column, count := range cells {
			if column >= cmsWidth {
				return fmt.Errorf("SYN CMS 列超限: %d", column)
			}
			m.syn[row][column] = saturatingAdd(m.syn[row][column], count)
		}
	}
	return nil
}

func (m *mergedSketch) synCount(ip netip.Addr) uint64 {
	var key [17]byte
	key[0] = 6
	length := len(key)
	if ip.Is4() {
		key[0] = 4
		bytes := ip.As4()
		copy(key[1:], bytes[:])
		length = 5
	} else {
		bytes := ip.As16()
		copy(key[1:], bytes[:])
	}
	data := key[:length]
	hash := m.seed ^ (uint64(len(data)) * 0x9e3779b97f4a7c15)
	for len(data) >= 8 {
		hash = fmix(hash ^ binary.LittleEndian.Uint64(data))
		data = data[8:]
	}
	var tail [8]byte
	copy(tail[:], data)
	hash = fmix(hash ^ binary.LittleEndian.Uint64(tail[:]))
	a, b := uint32(hash), uint32(hash>>32)|1
	count := uint64(math.MaxUint64)
	for i := range m.syn {
		column := (a + uint32(i)*b) & (cmsWidth - 1)
		count = min(count, m.syn[i][column])
	}
	return count
}

func fmix(k uint64) uint64 {
	k = (k ^ (k >> 33)) * 0xff51afd7ed558ccd
	k = (k ^ (k >> 33)) * 0xc4ceb9fe1a85ec53
	return k ^ (k >> 33)
}

func saturatingAdd(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}
