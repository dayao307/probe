package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/dayao307/probe/ana"
)

const maxInput = 64 << 20

func decode(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("预期只有一个 JSON 对象")
	}
	return nil
}

func run(input io.Reader, output io.Writer, logger *slog.Logger, config ana.Config) error {
	return runWithIdentity(input, output, logger, config, nil, nil, nil)
}

type inputWindow struct {
	batch ana.Batch
	line  int
	err   error
}

func readWindows(ctx context.Context, input io.Reader, out chan<- inputWindow) {
	defer close(out)
	send := func(window inputWindow) bool {
		select {
		case out <- window:
			return true
		case <-ctx.Done():
			return false
		}
	}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), maxInput)
	line := 0
	for scanner.Scan() {
		line++
		data := bytes.TrimSpace(scanner.Bytes())
		if len(data) == 0 {
			continue
		}
		var batch ana.Batch
		if err := decode(data, &batch); err != nil {
			send(inputWindow{err: fmt.Errorf("第 %d 行解码窗口: %w", line, err)})
			return
		}
		if !send(inputWindow{batch: batch, line: line}) {
			return
		}
	}
	if err := scanner.Err(); err != nil {
		send(inputWindow{err: fmt.Errorf("读取第 %d 行窗口: %w", line+1, err)})
	}
}

func runWithIdentity(input io.Reader, output io.Writer, logger *slog.Logger, config ana.Config,
	identity *ana.IdentityMap, sink ana.IdentitySink, ticks <-chan time.Time) error {
	engine, err := ana.New(config)
	if err != nil {
		return fmt.Errorf("初始化探测器: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan inputWindow)
	go readWindows(ctx, input, in)
	writer := json.NewEncoder(output)
	finish := func(err error) error {
		if identity == nil {
			return err
		}
		return errors.Join(err, identity.Flush(ctx, sink, time.Now().UnixNano()))
	}
	for {
		select {
		case at, open := <-ticks:
			if !open {
				ticks = nil
				continue
			}
			if err := identity.Flush(ctx, sink, at.UnixNano()); err != nil {
				logger.Warn("IP-account delivery will retry", "error", err)
			}
		case window, open := <-in:
			if !open {
				return finish(nil)
			}
			if window.err != nil {
				return finish(window.err)
			}
			if err := analyzeWindow(engine, identity, writer, logger, window); err != nil {
				return finish(err)
			}
		}
	}
}

func analyzeWindow(engine *ana.Engine, identity *ana.IdentityMap, writer *json.Encoder, logger *slog.Logger, window inputWindow) error {
	batch, line := window.batch, window.line
	if len(batch.Identities) != 0 {
		if identity == nil {
			return fmt.Errorf("line %d: identity_events requires configured IP-account outputs", line)
		}
		if err := identity.Validate(batch); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}
	result, err := engine.Analyze(batch)
	if err != nil {
		return fmt.Errorf("第 %d 行分析窗口: %w", line, err)
	}
	dropped := 0
	if identity != nil {
		dropped, err = identity.Observe(batch)
		if err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
	}
	if result.UntrackedBaselineKeys != 0 || result.UntrackedAuthFailures != 0 ||
		result.UntrackedHeartbeat != 0 || result.UntrackedHistory != 0 || dropped != 0 {
		logger.Warn("Detector state capacity exceeded", "start_unix_s", batch.Start,
			"untracked_baseline_keys", result.UntrackedBaselineKeys,
			"untracked_auth_failures", result.UntrackedAuthFailures,
			"untracked_heartbeat_events", result.UntrackedHeartbeat,
			"untracked_history_keys", result.UntrackedHistory, "untracked_identity_events", dropped)
	}
	for _, finding := range result.Findings {
		if err := writer.Encode(finding); err != nil {
			return fmt.Errorf("第 %d 行输出检测结果: %w", line, err)
		}
	}
	return nil
}

func configured(path string) (ana.Config, error) {
	config := ana.DefaultConfig()
	if path == "" {
		return config, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return config, fmt.Errorf("读取配置: %w", err)
	}
	if err := decode(data, &config); err != nil {
		return config, fmt.Errorf("解析配置: %w", err)
	}
	return config, nil
}

func main() {
	path := flag.String("config", "", "JSON 配置路径；未指定时使用默认值")
	socket := flag.String("ip-user-socket", "", "Absolute Unix socket for the IP-account delta adapter")
	clickhouse := flag.String("clickhouse-url", "", "ClickHouse HTTP(S) URL for ip_user")
	ttl := flag.Int64("ip-user-ttl-s", 8*3600, "IP-account authentication lifetime in seconds")
	keys := flag.Int("ip-user-max-keys", 2_000_000, "Maximum tracked IPs and verified client MACs (each)")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	config, err := configured(*path)
	if err == nil {
		err = runConfigured(config, logger, *clickhouse, *socket, *ttl, *keys)
	}
	if err != nil {
		logger.Error("probe-ana 退出", "error", err)
		os.Exit(1)
	}
}

func runConfigured(config ana.Config, logger *slog.Logger, clickhouse, socket string, ttl int64, keys int) error {
	if clickhouse == "" && socket == "" {
		return run(os.Stdin, os.Stdout, logger, config)
	}
	outputs, err := newIdentityOutputs(clickhouse, socket, os.Getenv("PROBE_CLICKHOUSE_USER"), os.Getenv("PROBE_CLICKHOUSE_PASSWORD"))
	if err != nil {
		return err
	}
	identity, err := ana.NewIdentityMap(ttl, keys)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	return runWithIdentity(os.Stdin, os.Stdout, logger, config, identity, outputs, ticker.C)
}
