package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultSuricataBinary = "suricata"
	maxStderrCapture      = 8192
)

// minimalSuricataYAML 为未显式指定 -suricata-config 时生成的最小离线配置，
// 仅启用 eve-log 告警输出与常用应用层解析器，关闭 unix-command。
const minimalSuricataYAML = `%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: "any"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: yes
            metadata: yes

app-layer:
  protocols:
    http:
      enabled: yes
    tls:
      enabled: yes
    dns:
      tcp:
        enabled: yes
      udp:
        enabled: yes
    smb:
      enabled: yes
    ftp:
      enabled: yes
    ssh:
      enabled: yes
    smtp:
      enabled: yes

unix-command:
  enabled: no
`

// SuricataConfig 配置 Suricata 7 独立进程封装。
// 严禁链接或拷贝 Suricata 代码，仅通过命令行、PCAP 文件与 EVE JSON 交互。
type SuricataConfig struct {
	Binary      string
	ConfigFile  string
	RulesFile   string
	DetectMode  string
	AllowedSIDs map[uint32]struct{}
	Now         func() time.Time
}

// SuricataRunner 通过独立进程运行 Suricata 7（-r 读 PCAP）并转换 EVE JSON 告警。
type SuricataRunner struct {
	cfg SuricataConfig
}

// NewSuricataRunner 校验并构造 Suricata 7 兼容引擎封装。
func NewSuricataRunner(cfg SuricataConfig) (*SuricataRunner, error) {
	if strings.TrimSpace(cfg.RulesFile) == "" {
		return nil, errors.New("Suricata 运行器缺少规则文件路径")
	}
	if strings.TrimSpace(cfg.Binary) == "" {
		cfg.Binary = defaultSuricataBinary
	}
	if cfg.DetectMode == "" {
		cfg.DetectMode = "offline"
	}
	return &SuricataRunner{cfg: cfg}, nil
}

type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.max {
		remain := b.max - b.buf.Len()
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// Replay 启动独立 Suricata 7 进程扫描单个 PCAP，并将 EVE JSON 告警写入 result。
func (r *SuricataRunner) Replay(ctx context.Context, pcapPath string, result io.Writer) error {
	if strings.TrimSpace(pcapPath) == "" {
		return errors.New("PCAP 路径不能为空")
	}
	tmpDir, err := os.MkdirTemp("", "probe-suricata-*")
	if err != nil {
		return fmt.Errorf("创建 Suricata 临时日志目录: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()
	tmpDir, err = filepath.Abs(tmpDir)
	if err != nil {
		return fmt.Errorf("解析 Suricata 临时日志目录绝对路径: %w", err)
	}

	configPath, overridePath, err := prepareSuricataConfig(r.cfg.ConfigFile, tmpDir)
	if err != nil {
		return err
	}

	args := []string{"-c", configPath}
	if overridePath != "" {
		args = append(args, "--include", overridePath)
	}
	args = append(args,
		"-S", r.cfg.RulesFile,
		"-r", pcapPath,
		"-k", "none",
		"--runmode", "single",
		"--init-errors-fatal",
		"-l", tmpDir,
		"--set", "unix-command.enabled=no",
	)

	cmd := exec.CommandContext(ctx, r.cfg.Binary, args...)
	stderr := &boundedBuffer{max: maxStderrCapture}
	cmd.Stderr = stderr
	cmd.Stdout = io.Discard

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("执行 Suricata 进程中止: %w", ctx.Err())
		}
		detail := strings.TrimSpace(stderr.buf.String())
		if detail != "" {
			return fmt.Errorf("执行 Suricata 进程失败: %w: %s", err, detail)
		}
		return fmt.Errorf("执行 Suricata 进程失败: %w", err)
	}

	evePath := filepath.Join(tmpDir, "eve.json")
	eveFile, err := os.Open(evePath)
	if err != nil {
		return fmt.Errorf("打开 Suricata EVE 输出 %s 失败（请检查 eve-log 配置）: %w", evePath, err)
	}
	defer func() {
		_ = eveFile.Close()
	}()

	_, err = ConvertEVEReader(eveFile, result, EVEConvertOptions{
		DetectMode:  r.cfg.DetectMode,
		PcapRef:     filepath.Base(pcapPath),
		AllowedSIDs: r.cfg.AllowedSIDs,
		Now:         r.cfg.Now,
	})
	if err != nil {
		return fmt.Errorf("转换 Suricata EVE 告警失败: %w", err)
	}
	return nil
}

const suricataEVEOverrideYAML = `%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: yes
            metadata: yes
`

// prepareSuricataConfig 准备本次回扫的 Suricata 配置路径与可选 --include 覆写文件。
// 指定外部配置时保留其为主配置（确保相对 include 与外部文件按原目录解析），
// 再通过 Suricata 7 的 --include 覆写 outputs 到隔离目录的 eve.json。
func prepareSuricataConfig(userConfig, tmpDir string) (string, string, error) {
	if strings.TrimSpace(userConfig) == "" {
		configPath := filepath.Join(tmpDir, "suricata.yaml")
		if err := os.WriteFile(configPath, []byte(minimalSuricataYAML), 0o600); err != nil {
			return "", "", fmt.Errorf("写入默认 Suricata 配置: %w", err)
		}
		return configPath, "", nil
	}
	absUserConfig, err := filepath.Abs(userConfig)
	if err != nil {
		return "", "", fmt.Errorf("解析自定义 Suricata 配置路径: %w", err)
	}
	if _, err := os.Stat(absUserConfig); err != nil {
		return "", "", fmt.Errorf("检查自定义 Suricata 配置 %s: %w", absUserConfig, err)
	}
	overridePath := filepath.Join(tmpDir, "eve-override.yaml")
	if err := os.WriteFile(overridePath, []byte(suricataEVEOverrideYAML), 0o600); err != nil {
		return "", "", fmt.Errorf("写入 Suricata 输出覆写配置: %w", err)
	}
	return absUserConfig, overridePath, nil
}
