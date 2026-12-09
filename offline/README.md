# probe-offline：T3 策略 PCAP 回扫、Suricata 7 兼容引擎与新规则回扫

## 设计说明

`probe-offline` 是 Go 1.22 调度器，支持两类离线 PCAP 检测模式：

1. **T3 规则回扫（`-mode=offline`，默认）**：启动立即执行一批，之后默认每 15 分钟
   执行一批。递归扫描热区或温区挂载目录中已关闭的 `.pcapng` 和 `.pcap`，跳过
   `.part`、索引和符号链接。
2. **新规则回扫 / Retro-hunting（`-mode=retro`）**：针对新规则或 0day 规则单批回扫
   指定时间范围（`-since` / `-until`）内的策略 PCAP，规则无论是否标为 T3 均参与检测，
   产出 `detect_mode=retro` 告警。

### 双引擎自动路由与 GPL 合规

- **自研回扫引擎（`probe-offline-replay`）**：通过 DPDK `net_pcap` 接收报文，复用
  T21 解码、T22 会话表、T40 规则文件解析和 T42 检测运行时。支持 `--check` 静态兼容性
  检查（返回 `0` 表示自研引擎支持，返回 `2` 表示含未支持关键字/应用层缓冲区/流状态，
  返回 `1` 表示语法或文件错误）与 `--mode=offline|retro`。
- **Suricata 7 兼容引擎封装（`suricata.go` / `eve.go`）**：严格遵守 GPLv2 隔离要求，
  **不链接、不拷贝任何 Suricata 源码**，仅通过独立外部进程调用 `suricata -r <pcap> -S <rules> -k none --runmode single --init-errors-fatal -l <tmpDir> --set unix-command.enabled=no`
  交互；每次运行使用独立临时目录隔离，未指定 `-suricata-config` 时自动生成仅启用
  `eve-log`（alert + payload + metadata）与常用应用层解析器的最小 YAML 配置。
- **自动回退（`-engine-mode=auto`，默认）**：扫描前调用 `probe-offline-replay --check`
  检查规则快照；若规则含自研引擎未支持的关键字（如 `dsize`、`byte_test`）、应用层缓冲区
  （如 `http.uri`、`dns.query`、`tls.sni`）或 TCP 握手/重组流状态，自动切换为 Suricata 7
  独立进程回扫，并流式读取 `eve.json` 转换为本产品告警格式。T3 模式下回退 Suricata 时，
  按 `--check` 返回的 T3 SID 列表过滤，避免同快照中的 T1/T2 规则重复发告警。

### 告警格式与原子发布

- 自研回扫与 Suricata EVE 转换均输出与 T12 `schema/fields.yaml` `alert` 公共字段对齐的
  本地 JSONL 投影（含 `record_type`、`session_id`、`ts`、`out_seq`、五元组、`app`、
  `vlan_id`、`rule_id`、`rule_name`、`severity`、`category`、`attack_result`、`cve`、
  `mitre_tactic`、`mitre_technique`、`payload`、`pcap_ref`），附加 `detect_mode`
  （`offline`/`retro`）、`detect_delay_s` 与 `rule_rev`。
- 输出按输入相对路径映射为 `<输入文件名>.jsonl`。仅在子进程成功完成后原子发布，
  零命中也发布空文件；失败或超时不发布，下批重试。

## 构建与运行

从仓库根目录运行（依赖安装与 `PKG_CONFIG_PATH` 见 `docs/HANDOFF.md` 和环境手册）：

```sh
meson setup build/native
meson compile -C build/native probe-offline-replay
(cd offline && go build -o ../build/native/offline/probe-offline .)

# T3 规则回扫（默认 auto：支持则走自研引擎，含未支持关键字自动切换 Suricata 7）
build/native/offline/probe-offline \
  -engine "$PWD/build/native/offline/probe-offline-replay" \
  -suricata suricata \
  -rules /etc/probe/rules-v1.rules -pcap-dir /data/probe/pcap \
  -output-dir /data/offline/result-v1 -timeout 10m -once

# 新规则回扫（指定时间范围，自动路由自研引擎或 Suricata 7，输出 detect_mode=retro）
build/native/offline/probe-offline \
  -mode retro -engine "$PWD/build/native/offline/probe-offline-replay" \
  -suricata suricata \
  -rules /etc/probe/0day.rules -pcap-dir /data/probe/pcap \
  -output-dir /data/offline/retro-0day \
  -since 2026-12-09T00:00:00Z -until 2026-12-09T12:00:00Z
```

去掉 `-once` 即按 `-interval`（默认 15 分钟）周期执行 T3 回扫；`-mode retro` 默认单批
执行完成后退出。`-engine-mode` 支持 `auto`（默认）、`native` 与 `suricata`。

测试命令：
- `(cd offline && go test -cover ./...)` 验证调度、EVE JSON 转换、Suricata 进程封装、
  时间范围筛选、自动切换 Suricata 与 CLI 集成。
- `meson test -C build/native offline-replay --print-errorlogs` 验证自研回扫与 T42
  RTC/pipeline3 一致性、PCAPNG/损坏文件处理、4,097 并发 flowbits、`--mode=retro` 与
  `--check` 兼容性返回码。

## 设计决策与已知限制

- **T26 分片时间筛选**：`-since` / `-until` 优先解析 T26 分片文件名
  `probe-<实例>-<打开时刻ns>-<序号>.pcapng` 中的打开时间戳；非 T26 命名的 PCAP 回退
  使用文件 `ModTime`。
- **T12 结构体投影**：`ctl/internal/xdr` 为 `ctl` 模块内部包且 `schema/` 处于冻结状态，
  本模块暂定义字段名与 T12 `alert` 一致的本地投影结构体 `OfflineAlert`，待接口变更评审
  统一共享类型与 `detect_mode`/`detect_delay_s` 字段。
- **Suricata 7 依赖与合规**：Suricata 7 仅作为外部独立进程调用，本仓库不包含其源码或
  链接依赖；若产品发行包预装 Suricata，须按实现方案 §2.1 附带 GPLv2 许可证与源码获取方式。
- **单进程顺序扫描**：每片独立会话与阈值状态，自研引擎限 65,536 个并发会话；跨分片会话、
  重组与阈值窗口不连续。结果目录应为支持硬链接的本地可信文件系统。
- **原生回扫范围**：当前自研回扫仅提供逐包载荷、五元组、方向和 TCP 标志；含应用层缓冲区、
  TCP 握手状态、重组或未支持关键字的规则在 `auto` 模式下自动交由 Suricata 7 执行。
- **新增第三方依赖**：无。Go 仅使用标准库；C 复用仓库已选的 DPDK 24.11 LTS（BSD-3）、
  libpcap 1.x（BSD-3）、Hyperscan 5.4 / Vectorscan 5.4.x（BSD-3）、PCRE2 ≥10.39（BSD-3）、
  yyjson ≥0.10.0（MIT）。

## 需求对照

| 需求 | 本分片覆盖 |
|---|---|
| 实现方案 §2.1 Suricata 合规 | 仅以独立进程调用 Suricata 7，通过命令行、PCAP 与 EVE JSON 交互，零代码拷贝/链接 |
| 实现方案 §4 T3 规则回扫 | 周期任务、策略 PCAP、T3 选择、自研引擎回扫、未支持规则自动回退 Suricata 7 |
| 实现方案 §4 新规则回扫 | `-mode=retro`、`-since`/`-until` 时间范围筛选、规则含未支持关键字自动改用 Suricata、`detect_mode=retro` |
| DP-IDS-01 / DP-IDS-03 / DP-IDS-05 | 复用 T40/T41/T42 引擎，未支持关键字由 Suricata 7 离线兜底，保证离线规则全兼容 |
| 实现方案 §4.3 情报回溯 / 元数据 SQL / ClickHouse / Kafka | 留待第 3 部分 |

## 进度记录

- 已完成：
  - 第 1 部分：Go 批处理调度、逐包 T3 回扫和本地告警暂存。
  - 第 2 部分：Suricata 7 独立进程封装（`-r` 读 PCAP、EVE JSON → 本产品告警转换）、
    `probe-offline-replay --check` / `--mode=retro`、新规则回扫时间筛选与自动切换 Suricata。
- 未完成：情报回溯（新 IOC 写临时表与历史元数据 JOIN）、元数据 SQL 关联规则模板、
  结果回写 ClickHouse `alert` 表与发 Kafka；共享检测接线与告警接口评审。
- 下一步：第 3 部分（`feature/T52-part3`），见
  [T52 续接提示词](../docs/AI开发提示词.md#t52-probe-offline)「续接提示词（第 3 个会话）」。
