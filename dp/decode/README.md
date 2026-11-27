# 数据面预处理：T21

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

## 第 2 部分：隧道、重组与重分发

- **隧道解封装**：`parse_frame()` 在内层 L3/L4 之后检查隧道，最多 8 层
  （`DP_DECODE_MAX_TUNNELS`），第 9 层返回 `DP_DECODE_DROP_LIMIT`。支持 GRE v0
  （C/K/S 可选字段，载荷 IPv4/IPv6/TEB/MPLS；路由位与保留位非零则丢弃）、ERSPAN
  I/II/III（GRE 0x88BE/0x22EB，III 支持 O 位 8 B 平台子头）、VXLAN（UDP 4789，
  I 位置位才解封装）、Geneve（UDP 6081，版本 0，选项长度有界）、GTP-U（UDP 2152，
  仅 T-PDU 0xFF；E/S/PN 可选字段与最多 16 个扩展头）、IP-in-IP（协议 4）及
  IPv6-in-IPv4/IPv6（协议 41）。目的端口匹配但头部不合法的 VXLAN/Geneve 按普通
  UDP 处理；GRE、GTP-U T-PDU 长度或字段越界计 `DP_DECODE_DROP_TUNNEL`。
- **元数据**：`outer_l3/outer_l4` 为最外层，`inner_l2/inner_l3/inner_l4` 为最内层；
  五元组、载荷和 `symmetric_hash` 均取最内层，`tunnel_type` 为最外层隧道类型，
  `tunnel_depth` 为层数并置 `PKT_META_F_TUNNEL`。逐层类型、偏移和 ID（VNI、Key、
  TEID、ERSPAN 会话）由 `dp_decode_packet_detail()` 的 `dp_decode_detail` 提供。
- **分片重组**：`reasm.c` 为 Worker 独占四路组相联表，条目数为 2 的幂、每报至多
  64 片、超时 1–30,000 ms（默认 2,000 ms），由调用方冷路径分配并
  `dp_decode_reasm_attach()`。键为地址、IP ID、协议/版本和外层隧道上下文。分片按
  偏移有序链表保存，完成后拼成 mbuf 链（首片保留 L2/L3 头，后续片剥离头部），
  并以 `dp_decode_resume` 从 L3 之后继续解码，因此外层分片的隧道也能解封装。
  桶满淘汰最旧项，超时由每 burst 及 `timer` 回调回收；停机调用
  `dp_decode_worker_flush()` 释放全部暂存 mbuf。暂存片返回 `DP_NEXT_DROP` 且槽位
  置 `NULL`，所有权转入重组表。
- **重叠逃逸**：重叠一致（`DP_ESCAPE_FRAG_OVERLAP`）、重叠内容冲突
  （`DP_ESCAPE_FRAG_CONFLICT`）及末片长度矛盾（`DP_ESCAPE_FRAG_LENGTH`）均生成事件
  写入 Worker 本地定长队列（满时计 `escape_lost`），新片以 `DP_DECODE_DROP_FRAGMENT`
  丢弃，保留先到数据（first-wins），已收数据报继续可完成。
- **内层重分发**：pipeline 模式下解码阶段在转发前写入内层对称哈希，
  `dp_pipeline` 即按内层五元组分发。RTC 模式用 `redist.c` 的 workers×workers
  SPSC `rte_ring` 矩阵：隧道包目标 `dp_decode_redist_target()` 不是本 Worker 时
  批量入队并置空槽位，目标 Worker 用 `dp_decode_redist_poll()` 收取；ring 满计
  `redist_full` 并由调度器按丢弃释放。正反向流量落到同一 Worker。
- **热路径**：重组、事件和重分发均无动态分配、锁、系统调用或日志；循环受片数、
  层数、扩展头数和 burst 上限约束。

## 需求对照与限制

| 编号 | 本分片 |
|---|---|
| DP-PRE-01 | Ethernet II、802.3 LLC/SNAP、VLAN/QinQ、MPLS、PPPoE |
| DP-PRE-03 | IPv4（含 IHL）、IPv6 逐跳/路由/分片/目的选项/AH，识别不透明 ESP 和无下一头；TCP、UDP、ICMPv4/v6、SCTP 固定头 |
| DP-PRE-05 | Worker 去重、窗口可配、容量和淘汰可统计 |
| DP-PRE-08 | 硬件校验和错误标记、统计与丢弃策略 |
| DP-PRE-02 | GRE、ERSPAN I/II/III、VXLAN、GTP-U、IP-in-IP、IPv6-in-IPv4、Geneve，最多 8 层；按内层五元组对称哈希重分发 |
| DP-PRE-04 | IPv4/IPv6 分片重组、超时/容量/片数上限、重叠和长度矛盾逃逸事件 |
| DP-PRE-06、07 | 不属于本分片；规则截断与输出脱敏 |

不支持 IPv6 Jumbo Payload、硬件剥离后恢复 VLAN、MPLS 伪线、解密 ESP、
TCP/IPv4 选项内容及 SCTP chunk 语义。超限和错误以模块丢弃代码上报；
跨阶段 VLAN、丢弃编码见 [接口变更申请](../../docs/interface-change/T21-解码元数据.md)；
隧道枚举、逃逸事件和重组配置见 [接口变更申请](../../docs/interface-change/T21-隧道重组事件.md)。
外层重组后暴露的内层分片不做二次重组，按未重组分片（`PKT_META_F_FRAGMENT`）放行并计 `reasm_nested`；重组不处理 IPv4 选项复制语义及 IPv6 原子分片外的分片头扩展；GTP-U 不解析 GTP-C，
ERSPAN 不导出镜像元数据，NVGRE/MPLS-over-UDP 等其他封装保留为不透明载荷。
无新增第三方依赖；复用仓库的 DPDK 24.11 LTS、libpcap（回归/基准）和 cmocka（单测）。
协议依据：IEEE 802.3/802.1Q、RFC 1042、3032、2516、791、8200、4302、4303、
9293、768、792、4443、9260，以及 GRE RFC 2784/2890、VXLAN RFC 7348、
Geneve RFC 8926、IP-in-IP RFC 2003、RFC 4213、3GPP TS 29.281、ERSPAN draft-foschiano-erspan、
重叠分片 RFC 5722/RFC 1858。

## 验证

`tools/ci_local.sh` 接入解码 cmocka、合成 PCAP 的逐包 JSON 字段比对、
ASan/UBSan 和解码器 libFuzzer 冒烟。PCAP 与期望由
`tests/pcap/decode/make_fixture.py` 生成；第 2 部分 39 包隧道/分片/逃逸回归经
`probe-decode-pcap --stage` 逐字段比对，期望由 `tests/pcap/decode/make_part2.py` 生成。
`test-decode-reasm` 覆盖隧道 ID、多段乱序重组、超时、片数上限、淘汰、事件队列溢出、
配置校验和 RTC 重分发；`fuzz-decode-reasm` 以多帧序列检查重组路径无泄漏。完整模糊测试和固定 PCAP 微基准：

```sh
python3 tests/pcap/decode/make_fixture.py --fuzz-corpus build/fuzz/decode-hour
build/fuzz/tests/fuzz/fuzz-decode -max_total_time=3600 -max_len=4096 -print_final_stats=1 build/fuzz/decode-hour
meson test -C build/native --benchmark decode
```

## 进度

- **已完成**：分片 1 的解析、去重、校验和；分片 2 的 7 类隧道解封装（8 层）、
  分片重组与重叠逃逸事件、内层哈希与 RTC 重分发矩阵，及对应单测、PCAP、模糊测试。
- **未完成**：T20 主入口（`dp/core/main`）尚未装配解码阶段、重组表和重分发矩阵，
  逃逸事件未进入公共事件环；需 interface-change 评审后由 T20/T11 负责方接入。
- **下一步**：T22 dp/flow 会话管理（`feature/T22-part1`）。
