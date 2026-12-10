// author : devin_ai

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

// clickhouse 是限时 HTTP 客户端 / Context-bounded ClickHouse HTTP client.
type clickhouse struct {
	endpoint *url.URL
	client   *http.Client
	user     string
	password string
	database string
}

func newClickHouse(raw, user, password string) (*clickhouse, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("ClickHouse URL must be an HTTP(S) endpoint without credentials, query or fragment")
	}
	return &clickhouse{endpoint: u, user: user, password: password, client: &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (ch *clickhouse) query(ctx context.Context, sql string, params url.Values, rows io.Reader, iocs []byte) (io.ReadCloser, error) {
	u := *ch.endpoint
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	q.Set("wait_end_of_query", "1")
	if ch.database != "" {
		q.Set("database", ch.database)
	}
	typ := "text/plain"
	switch {
	case iocs != nil:
		// ClickHouse 将外部数据装为本次查询私有的临时表。
		q.Set("query", sql)
		q.Set("offline_ioc_format", "JSONEachRow")
		q.Set("offline_ioc_structure",
			"type String, value String, source String, confidence UInt8, threat_type String, family String, tags Array(String)")
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, err := form.CreateFormFile("offline_ioc", "ioc.jsonl")
		if err != nil {
			return nil, err
		}
		if _, err := part.Write(iocs); err != nil {
			return nil, err
		}
		if err := form.Close(); err != nil {
			return nil, err
		}
		typ, rows = form.FormDataContentType(), &body
	case rows != nil:
		q.Set("query", sql)
	default:
		rows = strings.NewReader(sql)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), rows)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", typ)
	if ch.user != "" || ch.password != "" {
		req.SetBasicAuth(ch.user, ch.password)
	}
	resp, err := ch.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ClickHouse HTTP request: %w", err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-ClickHouse-Exception-Code") != "" {
		defer resp.Body.Close()
		// HTTP 错误详情可能含原始情报、账号或查询数据，不记入日志。
		return nil, fmt.Errorf("ClickHouse HTTP %d (exception code %s)", resp.StatusCode,
			resp.Header.Get("X-ClickHouse-Exception-Code"))
	}
	return resp.Body, nil
}
