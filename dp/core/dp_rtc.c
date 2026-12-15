#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_rtc.h"
#include "dp_stage_internal.h"

#include <string.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_hash_crc.h>
#include <rte_mbuf.h>

#include "pkt_meta.h"

const struct dp_stage dp_count_stage = {
    .name = "count",
    .process = dp_count_stage_process,
    .flags = 0U,
};

/* 摘要内联实现：截断标志经返回值带回寄存器，避免逐包经栈往返（鲲鹏上对栈布局敏感）。 */
static inline uint32_t rtc_digest(const struct rte_mbuf *mbuf, uint32_t *truncated)
{
    uint32_t crc = 0xffffffffU;
    uint32_t seen = 0U;
    uint32_t segs = 0U;

    while (mbuf != NULL && segs < DP_RTC_MAX_SEGS) {
        uint16_t length = rte_pktmbuf_data_len(mbuf);

        if (length > 0U) {
            crc = rte_hash_crc(rte_pktmbuf_mtod(mbuf, const void *), length, crc);
            seen += length;
        }
        mbuf = mbuf->next;
        segs++;
    }
    *truncated = mbuf != NULL ? 1U : 0U;
    return crc ^ seen;
}

uint32_t dp_rtc_packet_digest(const struct rte_mbuf *mbuf, bool *truncated)
{
    uint32_t cut = 0U;
    uint32_t digest = rtc_digest(mbuf, &cut);

    *truncated = cut != 0U;
    return digest;
}

uint16_t dp_count_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    struct dp_count_state *state;
    uint64_t bytes = 0U;
    uint64_t segments = 0U;
    uint64_t digest = 0U;
    uint64_t truncated = 0U;
    uint16_t i;

    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    /* user_data 指向调用核的 dp_count_state（RTC Worker 与 pipeline 末级共用本阶段）。 */
    state = ctx->user_data;
    /* 局部累加、批末一次写回：避免逐包对 state 的读改写与 next[] 写入互相别名。 */
    for (i = 0U; i < count; i++) {
        const struct rte_mbuf *mbuf = packets[i];
        uint32_t cut = 0U;

        bytes += rte_pktmbuf_pkt_len(mbuf);
        segments += mbuf->nb_segs;
        digest += rtc_digest(mbuf, &cut);
        truncated += cut;
        next[i] = DP_NEXT_CONTINUE;
    }
    state->packets += count;
    state->bytes += bytes;
    state->segments += segments;
    state->digest += digest;
    state->truncated += truncated;
    return count;
}

int dp_rtc_worker_init_stages(struct dp_rtc_worker *worker, const struct dp_stage *stages,
                              struct dp_stage_ctx *stage_ctx, uint16_t stage_count, uint16_t burst,
                              const uint16_t *port_ids, uint16_t port_count, uint16_t queue_id,
                              uint16_t lcore_id, uint16_t numa_id, const _Atomic bool *stop,
                              uint64_t idle_exit_tsc)
{
    uint16_t i;

    if (worker == NULL || stages == NULL || stage_count == 0U || stage_count > DP_STAGE_MAX_COUNT ||
        burst == 0U || burst > DP_MAX_BURST || (port_count > 0U && port_ids == NULL) ||
        port_count > DP_CONF_MAX_PORTS || stop == NULL) {
        return -1;
    }
    for (i = 0U; i < stage_count; i++) {
        if (!dp_stage_valid(&stages[i])) {
            return -1;
        }
    }
    memset(worker, 0, sizeof(*worker));
    worker->ctx.lcore_id = lcore_id;
    worker->ctx.numa_id = numa_id;
    worker->ctx.user_data = &worker->count;
    worker->stage_ctx = stage_ctx == NULL ? &worker->ctx : stage_ctx;
    worker->stage_ctx_stride = stage_ctx != NULL;
    worker->stages = stages;
    worker->stage_count = stage_count;
    worker->burst = burst;
    worker->port_count = port_count;
    worker->queue_id = queue_id;
    for (i = 0U; i < port_count; i++) {
        worker->port_ids[i] = port_ids[i];
    }
    worker->idle_exit_tsc = idle_exit_tsc;
    worker->stop = stop;
    atomic_init(&worker->finished, false);
    dp_stats_init(&worker->stats);
    for (i = 0U; i < stage_count; i++) {
        struct dp_stage_ctx *ctx = &worker->stage_ctx[i * worker->stage_ctx_stride];
        ctx->lcore_id = lcore_id;
        ctx->numa_id = numa_id;
        if (stages[i].timer != NULL) {
            worker->timer_period_tsc = rte_get_tsc_hz() / 1000U;
        }
        if (stages[i].init != NULL && stages[i].init(ctx) != 0) {
            return -1;
        }
    }
    return 0;
}

int dp_rtc_worker_init(struct dp_rtc_worker *worker, const struct dp_stage *stages,
                       uint16_t stage_count, uint16_t burst, const uint16_t *port_ids,
                       uint16_t port_count, uint16_t queue_id, uint16_t lcore_id, uint16_t numa_id,
                       const _Atomic bool *stop, uint64_t idle_exit_tsc)
{
    return dp_rtc_worker_init_stages(worker, stages, NULL, stage_count, burst, port_ids, port_count,
                                     queue_id, lcore_id, numa_id, stop, idle_exit_tsc);
}

uint32_t dp_rtc_poll_once(struct dp_rtc_worker *worker)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint32_t received = 0U;
    uint64_t now = 0U;
    uint16_t i;

    for (i = 0U; i < worker->port_count; i++) {
        uint16_t port_id = worker->port_ids[i];
        uint16_t count = rte_eth_rx_burst(port_id, worker->queue_id, packets, worker->burst);

        if (count > 0U) {
            /* 软件时间戳：每 burst 读取一次 CPU 计数器（DP-IN-05）。 */
            now = rte_rdtsc();
            dp_rtc_process_burst(worker, packets, count, port_id, now);
            if (worker->rt.measure_busy) {
                dp_cfgsw_record_busy(&worker->rt, rte_rdtsc() - now);
            }
            received += count;
        }
    }
    if (worker->timer_period_tsc != 0U) {
        if (received == 0U) {
            now = rte_rdtsc();
        }
        if (now - worker->last_timer_tsc >= worker->timer_period_tsc) {
            dp_stage_tick(&worker->ctx, worker->stage_ctx_stride != 0U ? worker->stage_ctx : NULL,
                          worker->stages, worker->stage_count, now);
            worker->last_timer_tsc = now;
        }
    }
    return received;
}

int dp_rtc_worker_main(void *arg)
{
    struct dp_rtc_worker *worker = arg;
    uint64_t last_activity;

    if (worker == NULL) {
        return -1;
    }
    dp_cfgsw_reader_online(&worker->rt);
    last_activity = rte_rdtsc();
    while (!atomic_load_explicit(worker->stop, memory_order_acquire)) {
        uint32_t received;

        dp_port_rx_monitor_poll(&worker->rx_monitor, worker->port_count, worker->queue_id);
        received = dp_rtc_poll_once(worker);
        dp_cfgsw_reader_round(&worker->rt);
        if (received > 0U) {
            last_activity = rte_rdtsc();
        } else if (worker->idle_exit_tsc != 0U &&
                   rte_rdtsc() - last_activity > worker->idle_exit_tsc) {
            break;
        }
    }
    dp_cfgsw_reader_offline(&worker->rt);
    atomic_store_explicit(&worker->finished, true, memory_order_release);
    return 0;
}
