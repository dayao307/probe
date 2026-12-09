// author : devin_ai

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dayao307/probe/ana"
)

func TestOutputs(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	change := ana.IPUser{IP: ip, AtNS: 1_000_000_001, ExpiresNS: 2_000_000_001, Source: "auth", Account: "quoted'\"\\user"}
	db := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "probe" || pass != "test-password" ||
			r.Method != http.MethodPost || r.URL.Query().Get("database") != "analytics" || r.URL.Query().Get("query") != identityInsert {
			t.Error("unexpected ClickHouse request")
		}
		var row identityRow
		if err := json.NewDecoder(r.Body).Decode(&row); err != nil || row.IP != "::ffff:192.0.2.10" ||
			row.Account != change.Account || row.At != "1970-01-01 00:00:01.000000001" ||
			row.Expires != "1970-01-01 00:00:02.000000001" || row.Source != "auth" {
			t.Errorf("unexpected ClickHouse row %+v, error: %v", row, err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer db.Close()

	socket := filepath.Join(t.TempDir(), "dp")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	server := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			server <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(sinkTimeout))
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			server <- err
			return
		}
		var msg struct {
			Version int
			Changes []ana.IPUser
		}
		if err := json.Unmarshal(line, &msg); err != nil || msg.Version != 1 || len(msg.Changes) != 1 ||
			msg.Changes[0] != change {
			server <- fmt.Errorf("unexpected delta %s: %v", line, err)
			return
		}
		_, err = io.WriteString(conn, "OK\n")
		server <- err
	}()
	sink, err := newIdentityOutputs(db.URL+"?database=analytics", socket, "probe", "test-password")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := sink.Store(ctx, []ana.IPUser{change}); err != nil {
		t.Fatal(err)
	}
	if err := sink.Publish(ctx, []ana.IPUser{change}); err != nil {
		t.Fatal(err)
	}
	if err := <-server; err != nil {
		t.Fatal(err)
	}
}

func TestOutputErrors(t *testing.T) {
	db := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer db.Close()
	socket := filepath.Join(t.TempDir(), "absent")
	if _, err := newIdentityOutputs(db.URL+"?query=SELECT+1", socket, "", ""); err == nil {
		t.Fatal("accepted custom ClickHouse SQL")
	}
	sink, err := newIdentityOutputs(db.URL, socket, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Store(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("unexpected ClickHouse error: %v", err)
	}
	if err := sink.Publish(context.Background(), nil); err == nil {
		t.Fatal("missing Unix socket was not reported")
	}
}

type tickSink struct {
	rows      []ana.IPUser
	published chan []ana.IPUser
}

func (s *tickSink) Store(_ context.Context, batch []ana.IPUser) error {
	s.rows = append(s.rows, batch...)
	return nil
}

func (s *tickSink) Publish(_ context.Context, batch []ana.IPUser) error {
	s.published <- batch
	return nil
}

type signalWriter chan struct{}

func (w signalWriter) Write(p []byte) (int, error) {
	w <- struct{}{}
	return len(p), nil
}

func TestRunPublishesOnTickWithoutAnotherWindow(t *testing.T) {
	const line = `{"start_unix_s":1,"duration_s":1,"traffic":[{"kind":"udp_flood","dst_ip":"192.0.2.10","packets":50000}],"identity_events":[{"ts_unix_ns":1000000000,"source":"radius","ip":"192.0.2.10","account":"alice"}]}`
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	if err := run(strings.NewReader(line), io.Discard, logger, ana.DefaultConfig()); err == nil ||
		!strings.Contains(err.Error(), "requires configured") {
		t.Fatalf("non-configured run did not reject identity input: %v", err)
	}
	identity, err := ana.NewIdentityMap(8*3600, 10)
	if err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	defer func() { _ = r.Close(); _ = w.Close() }()
	ticks := make(chan time.Time, 1)
	output := make(signalWriter, 1)
	sink := &tickSink{published: make(chan []ana.IPUser, 2)}
	done := make(chan error, 1)
	go func() { done <- runWithIdentity(r, output, logger, ana.DefaultConfig(), identity, sink, ticks) }()
	if _, err := fmt.Fprintln(w, line); err != nil {
		t.Fatal(err)
	}
	timeout := time.NewTimer(sinkTimeout)
	defer timeout.Stop()
	select {
	case <-output:
	case err := <-done:
		t.Fatalf("input failed: %v", err)
	case <-timeout.C:
		t.Fatal("input was not analyzed")
	}
	ticks <- time.Unix(10, 0)
	select {
	case batch := <-sink.published:
		if len(batch) != 1 || batch[0].Account != "alice" {
			t.Fatalf("unexpected delta %+v", batch)
		}
	case <-timeout.C:
		t.Fatal("tick did not publish during idle input")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || len(sink.rows) != 1 || len(sink.published) != 0 {
		t.Fatalf("unexpected EOF result: %v, store rows %+v", err, sink.rows)
	}
}

func TestRunFlushesAcceptedChangesOnInputError(t *testing.T) {
	const input = `{"start_unix_s":1,"duration_s":1,"identity_events":[{"ts_unix_ns":1000000000,"source":"radius","ip":"192.0.2.10","account":"alice"}]}
{"invalid":true}
`
	identity, err := ana.NewIdentityMap(100, 10)
	if err != nil {
		t.Fatal(err)
	}
	sink := &tickSink{published: make(chan []ana.IPUser, 1)}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	err = runWithIdentity(strings.NewReader(input), io.Discard, logger, ana.DefaultConfig(), identity, sink, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid") || len(sink.rows) != 1 || len(sink.published) != 1 {
		t.Fatalf("expected input error and delivery of accepted changes: %v, stored %d, published %d", err, len(sink.rows), len(sink.published))
	}
}
