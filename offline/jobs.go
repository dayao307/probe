// author : devin_ai

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"time"
)

// metadataOptions 配置历史查询 / Settings for historical metadata jobs.
type metadataOptions struct {
	readURL, iocPath, rule, asset, timezone string
	baseline, duration                      time.Duration
	workStart, workEnd, locations           uint
	maxRate                                 uint64
}

func (o *metadataOptions) flags(f *flag.FlagSet) {
	f.StringVar(&o.readURL, "metadata-url", "", "ClickHouse HTTP(S) endpoint for historical reads (defaults to -clickhouse-url)")
	f.StringVar(&o.iocPath, "ioc-file", "", "JSON array of new IOC entries for -mode=ioc")
	f.StringVar(&o.rule, "metadata-rule", "", "Correlation template: new-domain, off-hours, low-rate or multi-location")
	f.StringVar(&o.asset, "asset", "", "Core destination asset ID for off-hours")
	f.StringVar(&o.timezone, "timezone", "UTC", "IANA timezone for off-hours")
	f.DurationVar(&o.baseline, "baseline", 7*24*time.Hour, "History before the scan window for new-domain")
	f.DurationVar(&o.duration, "min-duration", 10*time.Minute, "Minimum session duration for low-rate")
	f.UintVar(&o.workStart, "work-start", 9, "First working hour for off-hours")
	f.UintVar(&o.workEnd, "work-end", 18, "First non-working hour for off-hours")
	f.UintVar(&o.locations, "min-locations", 2, "Minimum distinct source locations for multi-location")
	f.Uint64Var(&o.maxRate, "max-rate", 1024, "Maximum bytes per second for low-rate")
}

func (o metadataOptions) template() (metadataRule, url.Values, error) {
	rule, ok := correlationRules[o.rule]
	if !ok {
		return metadataRule{}, nil, fmt.Errorf("select a supported -metadata-rule")
	}
	p := make(url.Values)
	switch o.rule {
	case "new-domain":
		if o.baseline <= 0 {
			return rule, nil, fmt.Errorf("-baseline must be positive")
		}
	case "off-hours":
		if o.asset == "" || o.workStart >= o.workEnd || o.workEnd > 24 {
			return rule, nil, fmt.Errorf("off-hours requires -asset and 0 <= -work-start < -work-end <= 24")
		}
		if _, err := time.LoadLocation(o.timezone); err != nil || o.timezone == "Local" || o.timezone == "" {
			return rule, nil, fmt.Errorf("invalid -timezone (expected IANA timezone)")
		}
		p.Set("param_asset", o.asset)
		p.Set("param_timezone", o.timezone)
		p.Set("param_work_start", strconv.FormatUint(uint64(o.workStart), 10))
		p.Set("param_work_end", strconv.FormatUint(uint64(o.workEnd), 10))
	case "low-rate":
		if o.duration.Milliseconds() <= 0 || o.maxRate == 0 {
			return rule, nil, fmt.Errorf("-min-duration must be at least 1ms and -max-rate must be positive")
		}
		p.Set("param_duration_ms", strconv.FormatInt(o.duration.Milliseconds(), 10))
		p.Set("param_max_rate", strconv.FormatUint(o.maxRate, 10))
	case "multi-location":
		if o.locations < 2 || o.locations > 65535 {
			return rule, nil, fmt.Errorf("-min-locations must be between 2 and 65535")
		}
		p.Set("param_locations", strconv.FormatUint(uint64(o.locations), 10))
	}
	return rule, p, nil
}

func (o metadataOptions) run(ctx context.Context, mode string, once bool, since, until time.Time,
	interval, timeout time.Duration, out alertOutput, log *slog.Logger) error {
	reader := out.db
	if o.readURL != "" {
		var err error
		reader, err = newClickHouse(o.readURL, os.Getenv("PROBE_METADATA_USER"), os.Getenv("PROBE_METADATA_PASSWORD"))
		if err != nil {
			return err
		}
	}
	var rule metadataRule
	var settings url.Values
	var iocs []byte
	lookback := interval
	if mode == "ioc" {
		var err error
		if o.iocPath == "" {
			return fmt.Errorf("IOC history requires -ioc-file")
		}
		iocs, err = readIOC(o.iocPath)
		if err != nil || len(iocs) == 0 {
			return err
		}
		rule, once, lookback = intelligenceRule, true, 7*24*time.Hour
	} else {
		var err error
		rule, settings, err = o.template()
		if err != nil {
			return err
		}
	}
	if !until.IsZero() && !once {
		return fmt.Errorf("fixed -until requires -once")
	}
	if since.IsZero() {
		anchor := until
		if anchor.IsZero() {
			anchor = time.Now()
		}
		since = anchor.Add(-lookback)
	}
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for ctx.Err() == nil {
		end := until
		if end.IsZero() {
			end = time.Now()
		}
		err := o.scan(ctx, reader, out, rule, since, end, timeout, settings, iocs)
		if once {
			return err
		}
		if err == nil {
			since = end
		} else if ctx.Err() == nil {
			log.Error("Metadata scan failed", "rule", rule.file, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return nil
}

func (o metadataOptions) scan(ctx context.Context, reader *clickhouse, out alertOutput, rule metadataRule,
	since, until time.Time, timeout time.Duration, settings url.Values, iocs []byte) error {
	if !since.Before(until) {
		return fmt.Errorf("metadata scan requires -since before -until")
	}
	p := timeParams(since, until)
	for k, v := range settings {
		p[k] = v
	}
	if rule.file == "new-domain" {
		p.Set("param_baseline", strconv.FormatInt(since.Add(-o.baseline).UnixNano(), 10))
	}
	job, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	now := time.Now()
	batch := alertBatch{out: out}
	err := queryMetadata(job, reader, rule, p, iocs, func(hit metadataHit) error {
		return batch.add(job, metadataAlert(hit, rule, now))
	})
	if err != nil {
		return err
	}
	return batch.flush(job)
}
