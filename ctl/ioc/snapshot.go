package ioc

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
)

const (
	// SnapshotMagic 二进制快照文件头魔数，与数据面 ioc_load.c 一致。
	SnapshotMagic = "PIOC"
	// SnapshotVersion 当前二进制快照格式版本。
	SnapshotVersion uint16 = 1
	// SnapshotHeaderSize 固定 64 字节小端文件头。
	SnapshotHeaderSize = 64
	// SnapshotRecordHeaderSize 每条记录 8 字节小端头部（kind/depth/key_len/id）。
	SnapshotRecordHeaderSize = 8
)

// SnapshotHeader 描述 PIOC v1 二进制快照文件头。
type SnapshotHeader struct {
	Version      uint16
	Flags        uint16
	RecordCount  uint32
	Limits       Limits
	PayloadBytes uint64
	CRC32        uint32
}

// WriteSnapshot 将 Store 中的全部 IOC 编码为 PIOC v1 二进制快照，供数据面整表加载。
func (s *Store) WriteSnapshot(w io.Writer) (SnapshotHeader, error) {
	lim := s.Limits()
	var payload bytes.Buffer
	var recHdr [SnapshotRecordHeaderSize]byte

	for i := range s.records {
		rec := &s.records[i]
		if len(rec.Key) > 0xffff {
			return SnapshotHeader{}, fmt.Errorf("record %d key too long (%d)", rec.Meta.ID, len(rec.Key))
		}
		recHdr[0] = uint8(rec.Kind)
		recHdr[1] = rec.Depth
		binary.LittleEndian.PutUint16(recHdr[2:4], uint16(len(rec.Key)))
		binary.LittleEndian.PutUint32(recHdr[4:8], rec.Meta.ID)
		payload.Write(recHdr[:])
		payload.Write(rec.Key)
	}

	payloadBytes := payload.Bytes()
	hdr := SnapshotHeader{
		Version:      SnapshotVersion,
		Flags:        0,
		RecordCount:  uint32(len(s.records)),
		Limits:       lim,
		PayloadBytes: uint64(len(payloadBytes)),
		CRC32:        crc32.ChecksumIEEE(payloadBytes),
	}

	var rawHdr [SnapshotHeaderSize]byte
	copy(rawHdr[0:4], SnapshotMagic)
	binary.LittleEndian.PutUint16(rawHdr[4:6], hdr.Version)
	binary.LittleEndian.PutUint16(rawHdr[6:8], hdr.Flags)
	binary.LittleEndian.PutUint32(rawHdr[8:12], hdr.RecordCount)
	binary.LittleEndian.PutUint32(rawHdr[12:16], hdr.Limits.IPv4Rules)
	binary.LittleEndian.PutUint32(rawHdr[16:20], hdr.Limits.IPv4Tbl8)
	binary.LittleEndian.PutUint32(rawHdr[20:24], hdr.Limits.IPv6Rules)
	binary.LittleEndian.PutUint32(rawHdr[24:28], hdr.Limits.IPv6Tbl8)
	binary.LittleEndian.PutUint32(rawHdr[28:32], hdr.Limits.TextRules)
	binary.LittleEndian.PutUint32(rawHdr[32:36], hdr.Limits.TextBytes)
	binary.LittleEndian.PutUint64(rawHdr[36:44], hdr.PayloadBytes)
	binary.LittleEndian.PutUint32(rawHdr[44:48], hdr.CRC32)

	if _, err := w.Write(rawHdr[:]); err != nil {
		return SnapshotHeader{}, fmt.Errorf("write snapshot header: %w", err)
	}
	if len(payloadBytes) > 0 {
		if _, err := w.Write(payloadBytes); err != nil {
			return SnapshotHeader{}, fmt.Errorf("write snapshot payload: %w", err)
		}
	}
	return hdr, nil
}

// ReadSnapshot 校验并解码 PIOC v1 二进制快照，返回文件头与原始记录列表。
func ReadSnapshot(r io.Reader) (SnapshotHeader, []Record, error) {
	var rawHdr [SnapshotHeaderSize]byte
	if _, err := io.ReadFull(r, rawHdr[:]); err != nil {
		return SnapshotHeader{}, nil, fmt.Errorf("read snapshot header: %w", err)
	}
	if string(rawHdr[0:4]) != SnapshotMagic {
		return SnapshotHeader{}, nil, fmt.Errorf("invalid snapshot magic %q", string(rawHdr[0:4]))
	}
	hdr := SnapshotHeader{
		Version:     binary.LittleEndian.Uint16(rawHdr[4:6]),
		Flags:       binary.LittleEndian.Uint16(rawHdr[6:8]),
		RecordCount: binary.LittleEndian.Uint32(rawHdr[8:12]),
		Limits: Limits{
			IPv4Rules: binary.LittleEndian.Uint32(rawHdr[12:16]),
			IPv4Tbl8:  binary.LittleEndian.Uint32(rawHdr[16:20]),
			IPv6Rules: binary.LittleEndian.Uint32(rawHdr[20:24]),
			IPv6Tbl8:  binary.LittleEndian.Uint32(rawHdr[24:28]),
			TextRules: binary.LittleEndian.Uint32(rawHdr[28:32]),
			TextBytes: binary.LittleEndian.Uint32(rawHdr[32:36]),
		},
		PayloadBytes: binary.LittleEndian.Uint64(rawHdr[36:44]),
		CRC32:        binary.LittleEndian.Uint32(rawHdr[44:48]),
	}
	if hdr.Version != SnapshotVersion {
		return SnapshotHeader{}, nil, fmt.Errorf("unsupported snapshot version %d", hdr.Version)
	}
	if hdr.RecordCount > IDMax {
		return SnapshotHeader{}, nil, fmt.Errorf("snapshot record count %d exceeds limit %d", hdr.RecordCount, IDMax)
	}
	payload := make([]byte, hdr.PayloadBytes)
	if _, err := io.ReadFull(r, payload); err != nil {
		return SnapshotHeader{}, nil, fmt.Errorf("read snapshot payload: %w", err)
	}
	if got := crc32.ChecksumIEEE(payload); got != hdr.CRC32 {
		return SnapshotHeader{}, nil, fmt.Errorf("snapshot crc32 mismatch: got 0x%08x want 0x%08x", got, hdr.CRC32)
	}

	records := make([]Record, 0, hdr.RecordCount)
	offset := 0
	for i := uint32(0); i < hdr.RecordCount; i++ {
		if len(payload)-offset < SnapshotRecordHeaderSize {
			return SnapshotHeader{}, nil, fmt.Errorf("truncated record %d header", i)
		}
		kind := Kind(payload[offset])
		depth := payload[offset+1]
		keyLen := int(binary.LittleEndian.Uint16(payload[offset+2 : offset+4]))
		id := binary.LittleEndian.Uint32(payload[offset+4 : offset+8])
		offset += SnapshotRecordHeaderSize
		if len(payload)-offset < keyLen {
			return SnapshotHeader{}, nil, fmt.Errorf("truncated record %d key", i)
		}
		key := make([]byte, keyLen)
		copy(key, payload[offset:offset+keyLen])
		offset += keyLen
		records = append(records, Record{
			Kind:  kind,
			Depth: depth,
			Key:   key,
			Meta:  Metadata{ID: id},
		})
	}
	if offset != len(payload) {
		return SnapshotHeader{}, nil, fmt.Errorf("trailing %d bytes in snapshot payload", len(payload)-offset)
	}
	return hdr, records, nil
}

// WriteMetadataJSONL 将元数据索引按 JSONL 写出，供告警阶段按 ID 富化（DP-IOC-04）。
func (s *Store) WriteMetadataJSONL(w io.Writer) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	for i := range s.records {
		if err := enc.Encode(&s.records[i].Meta); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// ReadMetadataJSONL 从 JSONL 读取 ID->Metadata 映射表。
func ReadMetadataJSONL(r io.Reader) (map[uint32]Metadata, error) {
	out := make(map[uint32]Metadata)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var m Metadata
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if m.ID == 0 || m.ID > IDMax {
			return nil, fmt.Errorf("line %d: invalid ioc id %d", lineNo, m.ID)
		}
		out[m.ID] = m
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
