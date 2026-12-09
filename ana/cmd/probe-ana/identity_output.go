// author : devin_ai

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/dayao307/probe/ana"
)

const sinkTimeout = 5 * time.Second
const identityInsert = "INSERT INTO ip_user (ip, ts, account, expires_at, source) FORMAT JSONEachRow"

// identityOutputs 连接 ClickHouse 和本地数据面适配器。 / ClickHouse and local dataplane adapter outputs.
type identityOutputs struct {
	clickhouse *url.URL
	client     *http.Client
	socket     string
	user       string
	password   string
}

func newIdentityOutputs(endpoint, socket, user, password string) (*identityOutputs, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Fragment != "" || !goodClickHouseParams(u.Query()) || socket == "" || socket[0] != '/' {
		return nil, fmt.Errorf("IP-account outputs require a valid ClickHouse HTTP(S) URL and absolute Unix socket path")
	}
	query := u.Query()
	query.Set("query", identityInsert)
	u.RawQuery = query.Encode()
	return &identityOutputs{
		clickhouse: u, socket: socket, user: user, password: password,
		client: &http.Client{Timeout: sinkTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func goodClickHouseParams(params url.Values) bool {
	for key, values := range params {
		if key != "database" || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

type identityRow struct {
	IP      string `json:"ip"`
	Account string `json:"account"`
	At      string `json:"ts"`
	Expires string `json:"expires_at"`
	Source  string `json:"source"`
}

func clickHouseTime(ns int64) string {
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05.000000000")
}

func (s *identityOutputs) Store(ctx context.Context, changes []ana.IPUser) error {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, c := range changes {
		if err := enc.Encode(identityRow{
			IP: netip.AddrFrom16(c.IP.As16()).String(), Account: c.Account, At: clickHouseTime(c.AtNS),
			Expires: clickHouseTime(c.ExpiresNS), Source: c.Source,
		}); err != nil {
			return fmt.Errorf("encode ClickHouse identity row: %w", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.clickhouse.String(), &body)
	if err != nil {
		return fmt.Errorf("create ClickHouse request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if s.user != "" {
		req.SetBasicAuth(s.user, s.password)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("send ClickHouse request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ClickHouse INSERT returned HTTP %d", resp.StatusCode)
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1)); err != nil || n != 0 {
		return fmt.Errorf("ClickHouse INSERT did not return an empty success response")
	}
	return nil
}

func (s *identityOutputs) Publish(ctx context.Context, changes []ana.IPUser) error {
	timeout, cancel := context.WithTimeout(ctx, sinkTimeout)
	defer cancel()
	var dial net.Dialer
	conn, err := dial.DialContext(timeout, "unix", s.socket)
	if err != nil {
		return fmt.Errorf("connect to dataplane adapter: %w", err)
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := timeout.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set dataplane adapter deadline: %w", err)
	}
	if err := json.NewEncoder(conn).Encode(struct {
		Version int          `json:"version"`
		Changes []ana.IPUser `json:"changes"`
	}{1, changes}); err != nil {
		return fmt.Errorf("send dataplane delta: %w", err)
	}
	reply, err := bufio.NewReaderSize(conn, 16).ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("read dataplane acknowledgement: %w", err)
	}
	if string(reply) != "OK\n" {
		return fmt.Errorf("dataplane did not acknowledge delta")
	}
	return nil
}
