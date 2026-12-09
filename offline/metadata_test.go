// author : devin_ai

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testPublisher struct {
	alerts []publishedAlert
	fail   bool
}

func (p *testPublisher) publish(_ context.Context, key string, payload []byte) error {
	if p.fail {
		return errors.New("broker refused delivery")
	}
	var a publishedAlert
	if err := json.Unmarshal(payload, &a); err != nil {
		return err
	}
	if key == "" || key != a.SessionID && key != a.AlertID {
		return fmt.Errorf("unexpected Kafka key %q", key)
	}
	p.alerts = append(p.alerts, a)
	return nil
}

func TestIOCJob(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "delta.json")
	if err := os.WriteFile(path, []byte(`[{"type":"DOMAIN","value":"Example.Test.","source":"feed","confidence":90}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var read, write int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasPrefix(q.Get("query"), "INSERT"):
			write++
			var a publishedAlert
			if err := json.NewDecoder(r.Body).Decode(&a); err != nil || a.SrcIP != "::ffff:192.0.2.1" || a.AlertID == "" {
				t.Errorf("insert data: %+v (%v)", a, err)
			}
		case strings.Contains(q.Get("query"), "JOIN offline_ioc"):
			read++
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Error(err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			f, _, err := r.FormFile("offline_ioc")
			if err != nil {
				t.Error(err)
				http.Error(w, "missing table", http.StatusBadRequest)
				return
			}
			defer f.Close()
			var i iocEntry
			if err := json.NewDecoder(f).Decode(&i); err != nil || i.Value != "example.test" ||
				q.Get("param_since") != "1700000000000000000" || r.FormValue("offline_ioc_format") != "JSONEachRow" {
				t.Errorf("temporary table row: %+v (%v), URL %s", i, err, r.URL)
			}
			_, _ = io.WriteString(w, `{"ts_ns":1700000000123456789,"src_ip":"192.0.2.1","value":"example.test","kind":"domain","source":"feed","confidence":90}`)
		default:
			t.Error("unexpected query")
			http.Error(w, "unexpected query", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	db, err := newClickHouse(server.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	p := &testPublisher{}
	opts := metadataOptions{iocPath: path}
	for i := 0; i < 2; i++ {
		err = opts.run(context.Background(), "ioc", false, time.Unix(1700000000, 0), time.Unix(1700000001, 0),
			time.Minute, time.Second, alertOutput{db: db, kafka: p}, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
	}
	if read != 2 || write != 2 || len(p.alerts) != 2 {
		t.Fatalf("expected two dual deliveries, got read=%d write=%d Kafka=%d", read, write, len(p.alerts))
	}
	a := p.alerts[0]
	if a.IOC != "example.test" || a.IOCSource != "feed" || a.Confidence != 90 ||
		a.FirstSeenNS != 1700000000123456789 || a.DetectMode != modeRetro || a.AlertID != p.alerts[1].AlertID {
		t.Fatalf("unexpected alert %+v", a)
	}
}

func TestAlertDeliveryRetryUsesSavedReplay(t *testing.T) {
	dir := t.TempDir()
	p := &testPublisher{fail: true}
	inserts := 0
	reject := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		inserts++
		if reject {
			http.Error(w, "insert failed", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	db, err := newClickHouse(server.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var replay int
	s := scheduler{output: dir, delivery: &alertOutput{db: db, kafka: p}, deviceID: "test",
		timeout: time.Second, log: slog.Default(), replay: func(_ context.Context, _ string, w io.Writer) error {
			replay++
			_, err := io.WriteString(w, `{"record_type":"alert","ts":1700000000000000001,"out_seq":1,"detect_mode":"offline","payload":"/wA="}`+"\n")
			return err
		}}
	ctx := context.Background()
	target := filepath.Join(dir, "replay.jsonl")
	if err := s.scan(ctx, "test.pcap", target); err == nil || !strings.Contains(err.Error(), "insert") {
		t.Fatalf("expected insert failure, got %v", err)
	}
	reject = false
	if err := s.scan(ctx, "test.pcap", target); err == nil || !strings.Contains(err.Error(), "broker refused") {
		t.Fatalf("expected broker failure, got %v", err)
	}
	if _, err := os.Stat(target + ".delivered"); !os.IsNotExist(err) {
		t.Fatalf("failed delivery left marker: %v", err)
	}
	p.fail = false
	for i := 0; i < 2; i++ {
		if err := s.scan(ctx, "test.pcap", target); err != nil {
			t.Fatal(err)
		}
	}
	if replay != 1 || inserts != 3 || len(p.alerts) != 1 || p.alerts[0].PcapRef != "test.pcap" ||
		p.alerts[0].DeviceID != "test" {
		t.Fatalf("unexpected retries: replay=%d inserts=%d alerts=%+v", replay, inserts, p.alerts)
	}
}

func TestMetadataSettings(t *testing.T) {
	for _, tc := range []struct {
		o     metadataOptions
		valid bool
	}{
		{metadataOptions{rule: "new-domain", baseline: time.Hour}, true},
		{metadataOptions{rule: "new-domain"}, false},
		{metadataOptions{rule: "off-hours", asset: "a'b", timezone: "UTC", workEnd: 24}, true},
		{metadataOptions{rule: "off-hours", asset: "core", timezone: "Local", workEnd: 24}, false},
		{metadataOptions{rule: "off-hours", workStart: 20, workEnd: 9}, false},
		{metadataOptions{rule: "low-rate", duration: time.Second, maxRate: 200}, true},
		{metadataOptions{rule: "low-rate", duration: time.Nanosecond}, false},
		{metadataOptions{rule: "multi-location", locations: 4}, true},
		{metadataOptions{rule: "multi-location", locations: 65536}, false},
		{metadataOptions{rule: "anything else"}, false},
	} {
		rule, p, err := tc.o.template()
		if (err == nil) != tc.valid {
			t.Errorf("%+v => %v", tc.o, err)
		}
		if tc.valid {
			sql, err := metadataSQL.ReadFile("sql/" + rule.file + ".sql")
			if err != nil {
				t.Fatal(err)
			}
			if p.Get("param_asset") != "" && strings.Contains(string(sql), tc.o.asset) {
				t.Error("customer values must be bound parameters")
			}
		}
	}
}

func TestIOCValidation(t *testing.T) {
	for _, tc := range []struct{ kind, value, want string }{
		{"ipv6", "::ffff:192.0.2.1", "192.0.2.1"},
		{"ip", "2001:DB8::1", "2001:db8::1"},
		{"url", "https://Example.Test/Case", "https://example.test/Case"},
		{"url", "http://example.test", "http://example.test/"},
		{"ja3", "ABCDEFABCDEFABCDEFABCDEFABCDEFAB", "abcdefabcdefabcdefabcdefabcdefab"},
		{"ja3", "x", ""},
		{"ip", "192.0.2.0/24", ""},
		{"domain", "*.example.test", ""},
		{"url", "https://user@example.test", ""},
		{"unknown", "anything", ""},
	} {
		e := iocEntry{Kind: tc.kind, Value: tc.value}
		if err := e.normalize(); (tc.want == "") != (err != nil) || (err == nil && e.Value != tc.want) {
			t.Errorf("%q %q => %q, %v", tc.kind, tc.value, e.Value, err)
		}
	}
}
