# 数据面预处理：T21 第 1 部分

`dp_decode_stage` 使用 T11 的 `dp_stage`，批量接收最多 32 个 mbuf。每包解析结果写入
`pkt_meta`，畸形帧和重复帧返回 `DP_NEXT_DROP`，不释放 mbuf 或读写会话。
`dp_decode_packet()` 也能单独调用，便于回归和下一分片复用。调用方初始化 mbuf
私有区和 `timestamp_tsc`，并在冷路径给每个解码 Worker 分配对齐状态及 NUMA 本地内存；
调用 `dp_decode_worker_init()` 后将状态传入 `ctx->user_data`。已有 T20 生产入口仍用
其计数/哈希阶段；下一分片同内层重分发一起装配解码阶段，不改变当前生产默认行为。

## 设计决策

- **长度和封装**：先限帧为 65,791 B、mbuf 链为 64 段，并检查各段的边界和总长。
  由外到内缩小可读范围，L2、PPP、IP 和 UDP 长度不会读到以太网填充。
  连续头直接引用 mbuf，跨段头才复制到 40 B 栈缓冲区。VLAN、MPLS 各支持 8 层/项，
  IPv6 支持最多 16 个可遍历的扩展头。未知 EtherType、PPP 协议、MPLS 载荷及 IP
  上层协议保留为不透明载荷；PPPoE 发现报文不解析 TAG。ICMPv4/v6 只消费 4 B 公共头，
  消息类型特有的字段保留在载荷中。Echo 请求及响应仍须包含完整 ID 和序列号。
- **元数据**：原样保留线序地址、端口，偏移为主机序、从帧头起算；无已解析 L4
  时 `outer_l4=0`，不改写方向、会话、时间戳或入端口。对称哈希独立排序地址/端口，
  对未解析地址的帧退化到 MAC 对；并非 T20 转发哈希的数值 ABI。IPv4/IPv6 真分片设置
  `PKT_META_F_FRAGMENT`，保留分片数据和协议，暂不读传输头；IPv6 原子分片继续解析。
  VLAN ID 只通过本模块可选的 L2 结果提供，不写冻结的保留区。
- **去重**：Worker 独占四路定长表，冷路径预分配 4 至 65,536 个槽（2 的幂）。
  按整帧内容 CRC32C + 独立 64 位指纹 + 长度匹配，不包含捕获端口或时间戳；
  窗口 1–100 ms，建议默认 10 ms，容量或窗口为 0 时关闭。命中时不刷新时间，避免
  镜像流持续抑制后续重传；时间戳轻微乱序及 TSC 回绕均可处理。桶无空闲/过期槽时
  淘汰最旧槽、计 `dedup_evictions` 并放行新帧。只有同一 Worker 内逐字节相同的
  捕获帧可判重，因此实际部署要求同一帧亲和性；哈希仍有理论碰撞风险。
- **校验和**：按实现方案 3.5 消费 DPDK RX 卸载结果。已解析 IPv4、TCP、UDP 的
  硬件 `BAD` 精确置位（`NONE` 或 `UNKNOWN` 不是 `BAD`）；默认仅标记，初始化
  时可选丢弃。坏校验和包不进入去重表，避免影响正常镜像副本。无硬件结论时不做
  软件校验（普通 PCAP 不携带硬件结果，cmocka 注入标志）。
- **统计与热路径**：计数器包括收包总数、校验错误数、每种丢弃原因和去重淘汰数；
  重复数/收包数可计算去重比例。计数由 Worker 独占，停机或转交后读，不发布共享
  可变指针。热路径不分配、不释放 mbuf、不加锁、不调用系统调用、不打印。

## 需求对照与限制

| 编号 | 本分片 |
|---|---|
| DP-PRE-01 | Ethernet II、802.3 LLC/SNAP、VLAN/QinQ、MPLS、PPPoE |
| DP-PRE-03 | IPv4（含 IHL）、IPv6 逐跳/路由/分片/目的选项/AH，识别不透明 ESP 和无下一头；TCP、UDP、ICMPv4/v6、SCTP 固定头 |
| DP-PRE-05 | Worker 去重、窗口可配、容量和淘汰可统计 |
| DP-PRE-08 | 硬件校验和错误标记、统计与丢弃策略 |
| DP-PRE-02、04 | 第 2 部分：隧道（最多 8 层）、内层五元组重分发、分片重组及重叠逃逸事件 |
| DP-PRE-06、07 | 不属于本分片；规则截断与输出脱敏 |

不支持 IPv6 Jumbo Payload、硬件剥离后恢复 VLAN、MPLS 伪线、解密 ESP、
TCP/IPv4 选项内容及 SCTP chunk 语义。超限和错误以模块丢弃代码上报；
跨阶段 VLAN、丢弃编码见 [接口变更申请](../../docs/interface-change/T21-解码元数据.md)。
无新增第三方依赖；复用仓库的 DPDK 24.11 LTS、libpcap（回归/基准）和 cmocka（单测）。
协议依据：IEEE 802.3/802.1Q、RFC 1042、3032、2516、791、8200、4302、4303、
9293、768、792、4443、9260。

## 验证

`tools/ci_local.sh` 接入解码 cmocka、合成 PCAP 的逐包 JSON 字段比对、
ASan/UBSan 和解码器 libFuzzer 冒烟。PCAP 与期望由
`tests/pcap/decode/make_fixture.py` 生成。完整模糊测试和固定 PCAP 微基准：

```sh
python3 tests/pcap/decode/make_fixture.py --fuzz-corpus build/fuzz/decode-hour
build/fuzz/tests/fuzz/fuzz-decode -max_total_time=3600 -max_len=4096 -print_final_stats=1 build/fuzz/decode-hour
meson test -C build/native --benchmark decode
```

## 进度

- **已完成**：分片 1 的解析、去重、校验和标志、分类统计；单测、PCAP、模糊测试、微基准入口。
- **未完成**：分片 2 的隧道、重组、转发及生产调度装配；鲲鹏原生门禁需同步 bundle 后执行。
- **下一步**：本分片合入后以 `feature/T21-part2` 继续，参见
  `docs/AI开发提示词.md` 的 T21「续接提示词（第 2 个会话）」。
