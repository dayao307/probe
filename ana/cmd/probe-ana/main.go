package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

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
	engine, err := ana.New(config)
	if err != nil {
		return fmt.Errorf("初始化探测器: %w", err)
	}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), maxInput)
	writer := json.NewEncoder(output)
	line := 0
	for scanner.Scan() {
		line++
		data := bytes.TrimSpace(scanner.Bytes())
		if len(data) == 0 {
			continue
		}
		var batch ana.Batch
		if err := decode(data, &batch); err != nil {
			return fmt.Errorf("第 %d 行解码窗口: %w", line, err)
		}
		result, err := engine.Analyze(batch)
		if err != nil {
			return fmt.Errorf("第 %d 行分析窗口: %w", line, err)
		}
		if result.UntrackedBaselineKeys != 0 || result.UntrackedAuthFailures != 0 {
			logger.Warn("检测状态容量不足", "start_unix_s", batch.Start,
				"untracked_baseline_keys", result.UntrackedBaselineKeys,
				"untracked_auth_failures", result.UntrackedAuthFailures)
		}
		for _, finding := range result.Findings {
			if err := writer.Encode(finding); err != nil {
				return fmt.Errorf("第 %d 行输出检测结果: %w", line, err)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("读取第 %d 行窗口: %w", line+1, err)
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
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	config, err := configured(*path)
	if err == nil {
		err = run(os.Stdin, os.Stdout, logger, config)
	}
	if err != nil {
		logger.Error("probe-ana 退出", "error", err)
		os.Exit(1)
	}
}
