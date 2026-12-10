// author : devin_ai

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

func (s scheduler) deliver(ctx context.Context, pcap, target string) error {
	if s.delivery == nil {
		return nil
	}
	marker := target + ".delivered"
	if entry, err := os.Lstat(marker); err == nil {
		if !entry.Mode().IsRegular() {
			return fmt.Errorf("delivery marker is not a regular file")
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("check replay delivery marker: %w", err)
	}
	scope, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve replay result path: %w", err)
	}
	f, err := os.Open(target)
	if err != nil {
		return fmt.Errorf("open replay result: %w", err)
	}
	defer f.Close()
	job, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	batch := alertBatch{out: *s.delivery}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxEVETokenSize)
	now := time.Now()
	for scanner.Scan() {
		var alert OfflineAlert
		if err := json.Unmarshal(scanner.Bytes(), &alert); err != nil {
			return fmt.Errorf("decode replay result: %w", err)
		}
		if alert.RecordType != "alert" {
			return fmt.Errorf("unexpected record type in replay result")
		}
		if alert.PcapRef == "" {
			alert.PcapRef = pcap
		}
		a := publishedAlert{OfflineAlert: alert, DeviceID: s.deviceID}
		identify(&a, scope, now)
		if err := batch.add(job, a); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read replay result: %w", err)
	}
	if err := batch.flush(job); err != nil {
		return err
	}
	done, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mark replay delivery: %w", err)
	}
	return done.Close()
}
