package ioc

import (
	"fmt"
	"sort"
	"strings"
)

type dedupKey struct {
	kind      Kind
	depth     uint8
	canonical string
}

// Store 维护导入后的去重 IOC 集合与 ID->元数据 索引。
// Store holds deduplicated IOC records and an ID-to-Metadata index.
type Store struct {
	records []Record
	index   map[dedupKey]int
}

// NewStore 创建空的 IOC 存储。
func NewStore() *Store {
	return &Store{
		index: make(map[dedupKey]int),
	}
}

// Add 规范化并添加一条 IOC；重复键按规则合并元数据并返回 deduplicated=true。
func (s *Store) Add(kind Kind, value string, meta Metadata) (id uint32, deduplicated bool, err error) {
	normKind, depth, keyBytes, canonical, err := NormalizeAndValidate(kind, value)
	if err != nil {
		return 0, false, err
	}
	dk := dedupKey{kind: normKind, depth: depth, canonical: canonical}
	if pos, exists := s.index[dk]; exists {
		mergeMetadata(&s.records[pos].Meta, meta)
		return s.records[pos].Meta.ID, true, nil
	}
	if uint32(len(s.records)) >= IDMax {
		return 0, false, fmt.Errorf("ioc capacity exceeded (%d)", IDMax)
	}
	id = uint32(len(s.records)) + 1
	meta.ID = id
	meta.Tags = dedupTags(meta.Tags)
	s.index[dk] = len(s.records)
	s.records = append(s.records, Record{
		Kind:      normKind,
		Depth:     depth,
		Key:       keyBytes,
		Canonical: canonical,
		Meta:      meta,
	})
	return id, false, nil
}

// Len 返回当前去重后的 IOC 总数。
func (s *Store) Len() int {
	return len(s.records)
}

// Records 返回所有已规范化的 IOC 记录（只读切片）。
func (s *Store) Records() []Record {
	return s.records
}

// LookupMeta 根据数据面返回的 IOC ID 查询告警元数据（DP-IOC-04）。
func (s *Store) LookupMeta(id uint32) (Metadata, bool) {
	if id == 0 || int(id) > len(s.records) {
		return Metadata{}, false
	}
	return s.records[id-1].Meta, true
}

// Limits 计算数据面 struct ioc_limits 所需的最小安全容量。
func (s *Store) Limits() Limits {
	var lim Limits
	v4Slash24 := make(map[uint32]struct{})
	v6Deep := uint32(0)
	var textBytes uint64

	for i := range s.records {
		rec := &s.records[i]
		switch rec.Kind {
		case KindIPv4:
			lim.IPv4Rules++
			if rec.Depth > 24 && len(rec.Key) == 4 {
				prefix24 := uint32(rec.Key[0])<<16 | uint32(rec.Key[1])<<8 | uint32(rec.Key[2])
				v4Slash24[prefix24] = struct{}{}
			}
		case KindIPv6:
			lim.IPv6Rules++
			if rec.Depth > 24 {
				// 每 8 位深度最多需要 1 个 tbl8 扩展块。
				steps := (uint32(rec.Depth) - 24 + 7) / 8
				v6Deep += steps
			}
		default:
			lim.TextRules++
			// 摘要类在数据面以二进制存储（len/2），域与 URL 按字符存储。
			storedLen := len(rec.Key)
			switch rec.Kind {
			case KindFileMD5, KindTLSJA3:
				storedLen = 16
			case KindFileSHA1, KindCertSHA1:
				storedLen = 20
			case KindFileSHA256, KindCertSHA256:
				storedLen = 32
			}
			textBytes += uint64(KeyHeaderBytes + storedLen)
		}
	}

	if lim.IPv4Rules > 0 {
		tbl8 := uint32(len(v4Slash24))
		if tbl8 == 0 {
			tbl8 = 1
		}
		if tbl8 > (1 << 21) {
			tbl8 = 1 << 21
		}
		lim.IPv4Tbl8 = tbl8
	}
	if lim.IPv6Rules > 0 {
		tbl8 := v6Deep
		if tbl8 < 16 {
			tbl8 = 16
		}
		if tbl8 > (1 << 21) {
			tbl8 = 1 << 21
		}
		lim.IPv6Tbl8 = tbl8
	}
	if lim.TextRules > 0 {
		// 留少许余量避免 URL 路径规范化后的边界波动。
		if textBytes > uint64(^uint32(0)) {
			lim.TextBytes = ^uint32(0)
		} else {
			lim.TextBytes = uint32(textBytes)
		}
	}
	return lim
}

func mergeMetadata(dst *Metadata, incoming Metadata) {
	if incoming.Confidence > dst.Confidence {
		dst.Confidence = incoming.Confidence
		if incoming.Source != "" {
			dst.Source = incoming.Source
		}
		if incoming.ThreatType != "" {
			dst.ThreatType = incoming.ThreatType
		}
		if incoming.Family != "" {
			dst.Family = incoming.Family
		}
	} else {
		if dst.Source == "" && incoming.Source != "" {
			dst.Source = incoming.Source
		}
		if dst.ThreatType == "" && incoming.ThreatType != "" {
			dst.ThreatType = incoming.ThreatType
		}
		if dst.Family == "" && incoming.Family != "" {
			dst.Family = incoming.Family
		}
	}
	if dst.ExternalID == "" && incoming.ExternalID != "" {
		dst.ExternalID = incoming.ExternalID
	}
	if dst.ValidFrom == "" && incoming.ValidFrom != "" {
		dst.ValidFrom = incoming.ValidFrom
	}
	if dst.ValidUntil == "" && incoming.ValidUntil != "" {
		dst.ValidUntil = incoming.ValidUntil
	}
	if len(incoming.Tags) > 0 {
		dst.Tags = dedupTags(append(dst.Tags, incoming.Tags...))
	}
}

func dedupTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}
