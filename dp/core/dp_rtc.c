#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_rtc.h"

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

uint32_t dp_rtc_packet_digest(const struct rte_mbuf *mbuf, bool *truncated)
{
    uint32_t crc = 0xffffffffU;
    uint32_t seen = 0U;
    uint32_t segs = 0U;

    *truncated = false;
    while (mbuf != NULL && segs < DP_RTC_MAX_SEGS) {
        uint16_t length = rte_pktmbuf_data_len(mbuf);

        if (length > 0U) {
            crc = rte_hash_crc(rte_pktmbuf_mtod(mbuf, const void *), length, crc);
            seen += length;
        }
        mbuf = mbuf->next;
        segs++;
    }
    if (mbuf != NULL) {
        *truncated = true;
    }
    return crc ^ seen;
}

uint16_t dp_count_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    struct dp_count_state *state;
    uint16_t i;

    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    state = &((struct dp_rtc_worker *)ctx->user_data)->count;
    for (i = 0U; i < count; i++) {
        const struct rte_mbuf *mbuf = packets[i];
        bool truncated;

        state->packets++;
        state->bytes += rte_pktmbuf_pkt_len(mbuf);
        state->segments += mbuf->nb_segs;
        state->digest += dp_rtc_packet_digest(mbuf, &truncated);
        state->truncated += truncated ? 1U : 0U;
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

int dp_rtc_worker_init(struct dp_rtc_worker *worker, const struct dp_stage *stages,
                       uint16_t stage_count, uint16_t burst, const uint16_t *port_ids,
                       uint16_t port_count, uint16_t queue_id, uint16_t lcore_id, uint16_t numa_id,
                       const _Atomic bool *stop, uint64_t idle_exit_tsc)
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
    worker->ctx.user_data = worker;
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
        if (stages[i].init != NULL && stages[i].init(&worker->ctx) != 0) {
            return -1;
        }
    }
    return 0;
}

void dp_rtc_process_burst(struct dp_rtc_worker *worker, struct rte_mbuf **packets, uint16_t count,
                          uint16_t port_id, uint64_t now_tsc)
{
    struct dp_stage_run_result result = {0U, 0U, 0U};
    enum dp_stage_status status;
    uint16_t i;

    if (count == 0U) {
        return;
    }
    for (i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);

        pkt_meta_init(meta);
        meta->timestamp_tsc = now_tsc;
        meta->port_id = port_id;
        meta->queue_id = worker->queue_id;
    }
    status = dp_stage_run_rtc(&worker->ctx, worker->stages, worker->stage_count, packets, count,
                              &result);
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

uint32_t dp_rtc_poll_once(struct dp_rtc_worker *worker)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint32_t received = 0U;
    uint16_t i;

    for (i = 0U; i < worker->port_count; i++) {
        uint16_t port_id = worker->port_ids[i];
        uint16_t count = rte_eth_rx_burst(port_id, worker->queue_id, packets, worker->burst);

        if (count > 0U) {
            /* 软件时间戳：每 burst 读取一次 CPU 计数器（DP-IN-05）。 */
            dp_rtc_process_burst(worker, packets, count, port_id, rte_rdtsc());
            received += count;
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
    last_activity = rte_rdtsc();
    while (!atomic_load_explicit(worker->stop, memory_order_acquire)) {
        if (dp_rtc_poll_once(worker) > 0U) {
            last_activity = rte_rdtsc();
        } else if (worker->idle_exit_tsc != 0U &&
                   rte_rdtsc() - last_activity > worker->idle_exit_tsc) {
            break;
        }
    }
    atomic_store_explicit(&worker->finished, true, memory_order_release);
    return 0;
}
