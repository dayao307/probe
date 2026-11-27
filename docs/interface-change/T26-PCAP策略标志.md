# T26：PCAP 存储策略标志位与逐包触发语义

## 原因

`dp_flow.cl3.pcap_policy_flags`（检测阶段写、输出阶段读）已在 `flow.h` 中预留，但没有公开位定义；
`pkt_meta` 的 `PKT_META_F_PCAP_CANDIDATE` 也没有写明由谁置位、表示什么。T26 的预触发缓存需要区分
“告警 / IOC / 指定会话 / 禁止存储”，并需要一个逐包的触发点：pipeline 模式下检测阶段可能已被后续报文
推进 flow 标志，PCAP 阶段若只看 flow 标志，触发前缓存窗口会随调度时序漂移（RTC 与 pipeline 结果不一致）。

## 建议

1. 在 `dp/include/flow.h` 正式定义 `pcap_policy_flags` 位（与 `dp/pcap/dp_pcap.h` 现有过渡定义一致）：
   - `DP_PCAP_FLOW_ALERT (1U << 0)`：告警会话；
   - `DP_PCAP_FLOW_IOC (1U << 1)`：IOC 命中会话；
   - `DP_PCAP_FLOW_PIN (1U << 2)`：管理面/规则指定存储的会话；
   - `DP_PCAP_FLOW_SUPPRESS (1U << 3)`：禁止存储（合规豁免）。
2. 在 `dp/include/pkt_meta.h` 注释中明确 `PKT_META_F_PCAP_CANDIDATE`：检测阶段（T40/T41/IOC 匹配）在
   **产生告警或 IOC 命中的那个报文**上置位，同时在 flow 上置对应 `pcap_policy_flags` 位；PCAP 阶段以该报文
   为触发点回放触发前缓存，之后该会话的报文按触发原因持续写入。T24 已对 `detect_store` 报文置该位，
   PCAP 阶段读取过滤决策（`reserved[24..31]`）把这类报文归为“过滤规则存储”而非告警。
3. 沿用 `schema/fields.yaml` 的 `pcap_ref`（pb_id 246）。第 2 部分在 ClickHouse 的 `pcap_index`
   生成 `pcap://<store_id>/<shard>.pcapng#<packet_offset>`，分片迁移后引用仍有效。申请由告警输出或查询侧
   在分片索引可用后，按站点、会话 ID 和告警报文时间关联该引用。告警可能先于分片关闭产生，关联方需支持延迟解析。

## 影响与过渡

- 写入方：T40（规则检测）、T41（IOC/威胁情报）、管理面会话指定（PIN/SUPPRESS）。
- 读取方：T26 `dp_pcap_stage`、告警输出与 PCAP 查询服务。
- 评审通过前，T26 在模块内 `dp_pcap.h` 定义上述位；未置 `PKT_META_F_PCAP_CANDIDATE` 的告警只在会话表满
  （无会话条目）时退化为按 flow 标志立即存储。`DP_FLOW_F_ALERT` / `DP_FLOW_F_PCAP` 仍被兼容读取。
- ABI 无变化（不新增字段，仅定义已有字段的位）。
