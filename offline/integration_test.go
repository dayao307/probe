// author : devin_ai

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClickHouseKafkaIntegration(t *testing.T) {
	chURL, brokers := os.Getenv("T52_TEST_CLICKHOUSE"), os.Getenv("T52_TEST_KAFKA")
	if chURL == "" || brokers == "" {
		t.Skip("requires disposable ClickHouse and Kafka containers")
	}
	ch, err := newClickHouse(chURL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	sql := func(query string, body io.Reader) string {
		t.Helper()
		r, err := ch.query(ctx, query, nil, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	db := "t52_integration_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	sql("CREATE DATABASE "+db, nil)
	t.Cleanup(func() {
		ch.database = ""
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := ch.query(cleanup, "DROP DATABASE "+db, nil, nil, nil)
		if err != nil {
			t.Error(err)
			return
		}
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	ch.database = db
	ddl, err := os.ReadFile("../schema/gen/clickhouse.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(ddl), ";") {
		if strings.TrimSpace(statement) != "" {
			sql(statement, nil)
		}
	}
	sql("INSERT INTO probe_xdr_dns FORMAT JSONEachRow", strings.NewReader(`
{"ts":"2026-12-01 00:00:00.123456789","device_id":"d","record_id":"1","direction":"out","dns_qname":"Old.Example.","dns_answer_ips":["192.0.2.1"]}
{"ts":"2026-12-02 00:00:00","device_id":"d","record_id":"2","direction":"out","dns_qname":"old.example"}
{"ts":"2026-12-02 00:00:01","device_id":"d","record_id":"3","direction":"out","dns_qname":"new.example"}
{"ts":"2026-12-02 00:00:02","device_id":"d","record_id":"4","direction":"out","dns_qname":"NEW.EXAMPLE."}
`))
	sql("INSERT INTO probe_xdr_session FORMAT JSONEachRow", strings.NewReader(`
{"start_ts":"2026-12-01 23:50:00","end_ts":"2026-12-01 23:59:00","device_id":"d","record_id":"interim","session_id":"5","dst_ip":"192.0.2.1","asset_dst":"core'asset","is_final":false,"direction":"out","up_bytes":90,"duration_ms":540000}
`))
	sql("INSERT INTO probe_xdr_http FORMAT JSONEachRow", strings.NewReader(`
{"ts":"2026-12-02 02:00:00","device_id":"d","record_id":"6","http_host":"EXAMPLE.TEST","http_uri":"/Match"}
`))
	sql("INSERT INTO probe_xdr_tls FORMAT JSONEachRow", strings.NewReader(`
{"ts":"2026-12-02 02:00:00","device_id":"d","record_id":"7","tls_sni":"tls.example","tls_ja3":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
`))
	sql("INSERT INTO probe_xdr_auth FORMAT JSONEachRow", strings.NewReader(`
{"ts":"2026-12-02 02:00:00","device_id":"d","record_id":"8","auth_domain":"dom","auth_user":"user","auth_result":"success","geo_src":"A"}
{"ts":"2026-12-02 02:01:00","device_id":"d","record_id":"9","auth_domain":"dom","auth_user":"user","auth_result":"success","geo_src":"B"}
`))
	topic := fmt.Sprintf("t52-integration-%d", time.Now().UnixNano())
	p, err := newKafkaProducer(brokers, topic)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	out := alertOutput{db: ch, kafka: p}
	since, until := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	runTemplate := func(opts metadataOptions, start, end time.Time) {
		t.Helper()
		rule, params, err := opts.template()
		if err != nil {
			t.Fatal(err)
		}
		if err := opts.scan(ctx, ch, out, rule, start, end, time.Minute, params, nil); err != nil {
			t.Fatalf("template %s: %v", opts.rule, err)
		}
	}
	sessionRules := []metadataOptions{
		{rule: "off-hours", asset: "core'asset", timezone: "UTC", workStart: 9, workEnd: 18},
		{rule: "low-rate", duration: time.Minute, maxRate: 200},
	}
	for _, opts := range sessionRules {
		runTemplate(opts, since.Add(-time.Hour), since)
	}
	if early := sql("SELECT count() FROM probe_xdr_alert", nil); early != "0\n" {
		t.Fatalf("interim session produced an alert: %s", early)
	}
	sql("INSERT INTO probe_xdr_session FORMAT JSONEachRow", strings.NewReader(`
{"start_ts":"2026-12-01 23:50:00","end_ts":"2026-12-02 00:00:00","device_id":"d","record_id":"5","session_id":"5","dst_ip":"192.0.2.1","asset_dst":"core'asset","is_final":true,"direction":"out","up_bytes":100,"duration_ms":600000}
`))
	for _, opts := range sessionRules {
		runTemplate(opts, since, until)
	}
	runTemplate(metadataOptions{rule: "new-domain", baseline: 48 * time.Hour}, since, until)
	runTemplate(metadataOptions{rule: "multi-location", locations: 2}, since, until)
	iocs := []byte(`{"type":"ip","value":"192.0.2.1","source":"test"}
{"type":"domain","value":"old.example","source":"test"}
{"type":"url","value":"http://example.test/Match","source":"test"}
{"type":"ja3","value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","source":"test"}
{"type":"domain","value":"absent.example","source":"test"}
`)
	if err := (metadataOptions{}).scan(ctx, ch, out, intelligenceRule, since.Add(-24*time.Hour),
		until, time.Minute, nil, iocs); err != nil {
		t.Fatal(err)
	}
	rows := sql(`SELECT rule_id, ioc, toUnixTimestamp64Nano(ts)
FROM probe_xdr_alert ORDER BY rule_id, ioc FORMAT TSV`, nil)
	want := "0\t192.0.2.1\t1796083200123456789\n" +
		"0\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\t1796176800000000000\n" +
		"0\thttp://example.test/Match\t1796176800000000000\n" +
		"0\told.example\t1796083200123456789\n" +
		"1\t\t1796169601000000000\n2\t\t1796169000000000000\n" +
		"3\t\t1796169000000000000\n4\t\t1796176860000000000\n"
	if rows != want {
		t.Fatalf("unexpected stored results:\n%s\nwant:\n%s", rows, want)
	}
	t.Logf("stored eight historical alerts and acknowledged Kafka deliveries to %s", topic)
}
