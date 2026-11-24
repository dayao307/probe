package xdr

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestSessionJSONRoundTrip(t *testing.T) {
	want := SessionRecord{
		DeviceID:     "probe-01",
		SessionID:    "session-123",
		RecordID:     "record-123",
		RecordType:   "session",
		SchemaVersion: "1.0.0",
		OutSeq:       42,
		BootID:       "boot-01",
		Ts:           1700000000123456789,
		StartTs:      1700000000000000000,
		EndTs:        1700000000123456789,
		SrcIP:        "2001:db8::1",
		DstIP:        "2001:db8::2",
		SrcPort:      443,
		DstPort:      40000,
		UpPkts:       3,
		DownPkts:     5,
		IsFinal:      true,
	}

	encoded, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var got SessionRecord
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON round trip mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}
