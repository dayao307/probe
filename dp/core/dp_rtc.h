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
#include <rte_mbuf.h>

#include "dp_cfgsw.h"
#include "dp_conf.h"
#include "dp_port.h"
#include "dp_stage.h"
#include "dp_stage_internal.h"
#include "pkt_meta.h"
#include "stats.h"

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
    struct dp_stage_ctx *stage_ctx;
    const struct dp_stage *stages;
    uint16_t stage_ctx_stride;
    uint16_t stage_count;
    uint16_t burst;
    uint16_t port_count;
    uint16_t queue_id;
    uint16_t port_ids[DP_CONF_MAX_PORTS];
    /* 离线模式：所有口连续空闲超过该 TSC 周期数即视为 PCAP 读完；0 表示在线常驻。 */
    uint64_t idle_exit_tsc;
    uint64_t timer_period_tsc;
    uint64_t last_timer_tsc;
    const _Atomic bool *stop;
    uint64_t bursts;
    uint64_t stage_errors;
    _Atomic bool finished;
    struct dp_stats stats;
    struct dp_count_state count;
    /* T20 第 3 部分：配置读者与心跳 / Part 3: config reader and heartbeat. */
    struct dp_cfgsw_reader rt;
    struct dp_port_rx_monitor rx_monitor;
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
int dp_rtc_worker_init_stages(struct dp_rtc_worker *worker, const struct dp_stage *stages,
                              struct dp_stage_ctx *stage_ctx, uint16_t stage_count, uint16_t burst,
                              const uint16_t *port_ids, uint16_t port_count, uint16_t queue_id,
                              uint16_t lcore_id, uint16_t numa_id, const _Atomic bool *stop,
                              uint64_t idle_exit_tsc);
/*
 * 处理一批已收到的报文：填写 pkt_meta、运行阶段数组并释放 mbuf。
 * 热路径内联进调用方（轮询循环），与内联调度快速路径共用栈帧；鲲鹏上跨编译单元调用的
 * 寄存器保存与结果结构往返约占 1 ns/包。
 */
static inline void dp_rtc_process_burst(struct dp_rtc_worker *worker, struct rte_mbuf **packets,
                                        uint16_t count, uint16_t port_id, uint64_t now_tsc)
{
    struct dp_stage_run_result result = {0U, 0U, 0U};
    /* 先读入局部变量：pkt_meta 写入可能与 worker 别名，避免逐包重新加载。 */
    const uint16_t queue_id = worker->queue_id;
    const struct dp_stage *stages = worker->stages;
    const uint16_t stage_count = worker->stage_count;
    enum dp_stage_status status;
    uint16_t i;

    if (count == 0U) {
        return;
    }
    if (count > DP_MAX_BURST) {
        /* 调用方违反批量上限：整批丢弃并计数，不进入阶段。 */
        worker->stage_errors++;
        dp_stats_add(&worker->stats, DP_STAT_DROPS, count);
        rte_pktmbuf_free_bulk(packets, count);
        return;
    }
    for (i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);

        pkt_meta_init(meta);
        meta->timestamp_tsc = now_tsc;
        meta->port_id = port_id;
        meta->queue_id = queue_id;
    }
    status = dp_stage_run_rtc_trusted(worker->stage_ctx, worker->stage_ctx_stride, stages,
                                      stage_count, packets, count, &result);
    worker->bursts++;
    dp_stats_add(&worker->stats, DP_STAT_PACKETS, count);
    if (status != DP_STAGE_OK) {
        /* 阶段返回异常：整批计为丢弃，不中断 Worker。 */
        worker->stage_errors++;
        dp_stats_add(&worker->stats, DP_STAT_DROPS, count);
    } else if (result.dropped > 0U) {
        dp_stats_add(&worker->stats, DP_STAT_DROPS, result.dropped);
    }
    /* RTC 最后一级之后报文生命周期结束；PCAP 候选引用由后续任务在阶段内另行加引用。 */
    rte_pktmbuf_free_bulk(packets, count);
}
/* 轮询一次全部端口，返回本次收到的报文数。 */
uint32_t dp_rtc_poll_once(struct dp_rtc_worker *worker);
/* rte_eal_remote_launch 入口，arg 为 struct dp_rtc_worker *。 */
int dp_rtc_worker_main(void *arg);

#endif
