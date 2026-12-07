# T43 控制面 IOC 导入

## 已完成（第 2 部分）

- 实现 `ctl/ioc` Go 包及 CLI `ctl/ioc/cmd/probe-ioc-import`：
  - 支持 **STIX 2.x**（Bundle、单对象 Indicator、`ipv4-addr` / `ipv6-addr` / `domain-name` / `url` / `file` / `x509-certificate` SCO，以及 `identity` 来源解析）、**CSV**（自动去 UTF-8 BOM、列名别名映射）、**JSON / JSONL**（顶层数组、包装对象 `indicators`/`iocs`/`items`、每行 JSON）导入，并支持 `FormatAuto` 自动识别。
  - 统一规范化与校验（`NormalizeAndValidate`），覆盖全部 11 种 IOC 类型（IPv4/IPv6 CIDR、域名精确/后缀、HTTP(S) URL、文件 MD5/SHA1/SHA256、JA3、证书 SHA1/SHA256），与数据面 `dp/detect/ioc_match` 规范严格对齐。
  - 内存去重存储（`Store`）：按 `(kind, depth, canonical_key)` 分配单调递增 IOC ID（1..16,777,215），重复导入按置信度合并元数据（来源、置信度、威胁类型、家族、标签、外部 ID、有效期，对应 DP-IOC-04）。
  - 导出数据面 **PIOC v1** 二进制快照（64 B 小端头 + 变长记录 + payload CRC32 IEEE）与 JSONL 元数据侧车文件，供数据面整表加载后执行 RCU 原子替换。

## 命令示例

```sh
cd ctl
go run ./ioc/cmd/probe-ioc-import -out /tmp/ioc.pioc -meta-out /tmp/ioc.meta.jsonl feed.stix feed.csv feed.json
```

## 当前限制与设计边界

- STIX 2.x 模式解析器覆盖常见等值比较（`=`）及 `OR` / `AND` 连接子句；复合正则 `MATCHES`、时间窗口 `WITHIN` 等高级语法会记录为跳过或无效并计数。
- TAXII 自动拉取/定时同步暂未实现，留待后续控制面同步服务接入。
- 元数据侧车文件（JSONL）已提供 `id -> Metadata` 映射，告警侧在线补全待[接口评审](../../docs/interface-change/T43-IOC数据面接线.md)后接入。

## 验证

- `cd ctl && go test -v -cover ./ioc/...`：覆盖 CSV/BOM、JSON/JSONL、STIX 2.1 Bundle、去重合并、PIOC 快照往返与 CRC 损坏检测，语句覆盖率 80.8%。
- `cd ctl && golangci-lint run --config ../.golangci.yml ./ioc/...`：0 告警。
- `python3 dp/detect/ioc_match/test_ioc_e2e.py ctl build/native/dp/detect/ioc_match/ioc-report`：验证 STIX 2.1 + CSV + JSON 混合导入 -> PIOC 快照 -> C 数据面加载全链路一致。
