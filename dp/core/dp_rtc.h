#ifndef PROBE_DP_RTC_H
#define PROBE_DP_RTC_H

/*
 * T20 RTC 调度：Worker 核轮询本核负责的 (端口, 队列)，每批最多 DP_MAX_BURST 个报文，
 * 填写 pkt_meta 后交给 dp_stage_run_rtc 依次调用阶段数组，批处理完成后统一释放 mbuf。
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include <rte_common.h>

#include "dp_conf.h"
#include "dp_stage.h"
#include "stats.h"

struct rte_mbuf;

/* 内建计数阶段的状态：只由所属 Worker 写，Worker 退出后由管理线程读取。 */
struct dp_count_state {
    uint64_t packets;
    uint64_t bytes;
    uint64_t segments;
    /* 每包 CRC32C 之和（模 2^64），与报文到达顺序、核划分无关，用于三模式一致性比对。 */
    uint64_t digest;
    uint64_t truncated;
} __rte_cache_aligned;

struct dp_rtc_worker {
    struct dp_stage_ctx ctx;
    const struct dp_stage *stages;
    uint16_t stage_count;
    uint16_t burst;
    uint16_t port_count;
    uint16_t queue_id;
    uint16_t port_ids[DP_CONF_MAX_PORTS];
    /* 离线模式：所有口连续空闲超过该 TSC 周期数即视为 PCAP 读完；0 表示在线常驻。 */
    uint64_t idle_exit_tsc;
    const _Atomic bool *stop;
    uint64_t bursts;
    uint64_t stage_errors;
    _Atomic bool finished;
    struct dp_stats stats;
    struct dp_count_state count;
} __rte_cache_aligned;

/* 计数阶段：统计包数、字节数、段数并累加摘要，下一跳一律 CONTINUE。 */
uint16_t dp_count_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next);
extern const struct dp_stage dp_count_stage;

/* 单包摘要：按段遍历（最多 DP_RTC_MAX_SEGS 段）计算 CRC32C。 */
#define DP_RTC_MAX_SEGS 64U
uint32_t dp_rtc_packet_digest(const struct rte_mbuf *mbuf, bool *truncated);

int dp_rtc_worker_init(struct dp_rtc_worker *worker, const struct dp_stage *stages,
                       uint16_t stage_count, uint16_t burst, const uint16_t *port_ids,
                       uint16_t port_count, uint16_t queue_id, uint16_t lcore_id, uint16_t numa_id,
                       const _Atomic bool *stop, uint64_t idle_exit_tsc);
/* 处理一批已收到的报文：填写 pkt_meta、运行阶段数组并释放 mbuf。 */
void dp_rtc_process_burst(struct dp_rtc_worker *worker, struct rte_mbuf **packets, uint16_t count,
                          uint16_t port_id, uint64_t now_tsc);
/* 轮询一次全部端口，返回本次收到的报文数。 */
uint32_t dp_rtc_poll_once(struct dp_rtc_worker *worker);
/* rte_eal_remote_launch 入口，arg 为 struct dp_rtc_worker *。 */
int dp_rtc_worker_main(void *arg);

#endif
