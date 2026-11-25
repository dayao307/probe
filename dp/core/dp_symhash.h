#ifndef PROBE_DP_SYMHASH_H
#define PROBE_DP_SYMHASH_H

/*
 * T20 软件对称哈希：无硬件 RSS（DP_PORT_FB_SW_RSS）或 pipeline 级间分发时，按五元组
 * 计算方向无关的哈希，保证同一会话的上下行报文落到同一会话核/Worker 核。
 *
 * 规则：
 *   - 剥离至多 DP_SYMHASH_MAX_VLAN 层 802.1Q/802.1ad 标签；
 *   - IPv4/IPv6 的 TCP/UDP/SCTP 取 (地址, 端口) 对按字典序排序后与协议号一起做 CRC32C；
 *   - IPv4 分片（MF 置位或偏移非零）只取地址与协议号，首片与后续分片同核，待 T21 重组；
 *   - IPv6 下一头部不是 TCP/UDP/SCTP 时只取地址与下一头部（扩展头不展开）；
 *   - 非 IP 或首段头部不完整时退化为对称 MAC 哈希。
 * 只读首段数据，不修改 mbuf；结果写入 pkt_meta.symmetric_hash。
 *
 * T20 software symmetric hash: used when hardware RSS is unavailable (DP_PORT_FB_SW_RSS) and for
 * inter-stage pipeline dispatch, so both directions of a session land on the same core.
 *   - strips up to DP_SYMHASH_MAX_VLAN 802.1Q/802.1ad tags;
 *   - IPv4/IPv6 TCP/UDP/SCTP: (addr, port) pairs sorted lexicographically, CRC32C with protocol;
 *   - IPv4 fragments (MF set or offset != 0): addresses + protocol only (reassembly is T21);
 *   - IPv6 with a non TCP/UDP/SCTP next header: addresses + next header (no ext-header walk);
 *   - non-IP or truncated headers: symmetric MAC hash.
 * Reads the first segment only and never modifies the mbuf.
 */

#include <stdint.h>

#include <rte_mbuf.h>

#include "dp_stage.h"

#define DP_SYMHASH_MAX_VLAN 2U

/* 计算单包对称哈希 / Compute the symmetric hash of one packet. */
uint32_t dp_symhash_compute(const struct rte_mbuf *mbuf);
/*
 * 阶段形式：为每包写入 pkt_meta.symmetric_hash，下一跳一律 CONTINUE。
 * Stage form: writes pkt_meta.symmetric_hash for every packet, next hop is always CONTINUE.
 */
uint16_t dp_symhash_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                  uint16_t count, uint8_t *next);
extern const struct dp_stage dp_symhash_stage;

#endif
