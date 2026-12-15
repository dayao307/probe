#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_pipeline.h"
#include "dp_stage_internal.h"

#include <stdio.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_malloc.h>
#include <rte_pause.h>

#include "flow.h"
#include "pkt_meta.h"

static _Atomic uint32_t g_pipeline_generation;

static int pipe_fail(char *error, uint32_t capacity, const char *message)
{
    if (error != NULL && capacity > 0U) {
        (void)snprintf(error, capacity, "%s", message);
    }
    return -1;
}

uint64_t dp_pipeline_ring_slots(const struct dp_pipeline_params *params)
{
    uint64_t slots = 0U;
    uint8_t tiers;
    uint8_t t;

    if (params == NULL) {
        return 0U;
    }
    tiers = params->mode == DP_SCHED_PIPELINE3 ? 3U : 2U;
    for (t = 0U; t + 1U < tiers; t++) {
        slots += (uint64_t)params->tier_cores[t] * params->tier_cores[t + 1U] * params->ring_size;
    }
    return slots;
}

static int create_links(struct dp_pipeline *pipeline, const struct dp_pipeline_params *params,
                        char *error, uint32_t capacity)
{
    uint32_t generation =
        atomic_fetch_add_explicit(&g_pipeline_generation, 1U, memory_order_relaxed) & 0xffffU;
    uint32_t high = (uint32_t)(((uint64_t)params->ring_size * params->high_watermark_pct) / 100U);
    uint8_t t;

    if (high == 0U) {
        high = 1U;
    }
    for (t = 0U; t + 1U < pipeline->tier_count; t++) {
        uint16_t producers = pipeline->tier_cores[t];
        uint16_t consumers = pipeline->tier_cores[t + 1U];
        uint32_t count = (uint32_t)producers * consumers;
        uint32_t i;

        pipeline->links[t] =
            rte_zmalloc_socket("probe_pipe_links", sizeof(struct dp_pipe_ring) * count,
                               RTE_CACHE_LINE_SIZE, params->socket_id);
        if (pipeline->links[t] == NULL) {
            return pipe_fail(error, capacity, "failed to allocate inter-stage ring descriptors");
        }
        pipeline->link_rings[t] = count;
        for (i = 0U; i < count; i++) {
            struct dp_pipe_ring *ring = &pipeline->links[t][i];
            char name[64];
            int length = snprintf(name, sizeof(name), "p%ug%ul%u_%u_%u", params->instance_id,
                                  generation, t, i / consumers, i % consumers);

            if (length < 0 || (size_t)length >= RTE_RING_NAMESIZE) {
                return pipe_fail(error, capacity, "inter-stage ring name too long");
            }
            /* 每条 ring 唯一生产者、唯一消费者；EXACT_SZ 使可用容量恰为 ring_size。 */
            ring->ring = rte_ring_create(name, params->ring_size, params->socket_id,
                                         RING_F_SP_ENQ | RING_F_SC_DEQ | RING_F_EXACT_SZ);
            if (ring->ring == NULL) {
                return pipe_fail(error, capacity, "failed to create inter-stage rte_ring");
            }
            ring->capacity = rte_ring_get_capacity(ring->ring);
            ring->high = high;
            ring->low = high / 2U;
        }
    }
    return 0;
}

int dp_pipeline_init(struct dp_pipeline *pipeline, const struct dp_pipeline_params *params,
                     char *error, uint32_t capacity)
{
    uint32_t total = 0U;
    uint16_t reclaim_cores;
    size_t qsbr_size;
    uint16_t c = 0U;
    uint8_t t;

    if (pipeline == NULL || params == NULL || params->stop == NULL ||
        (params->mode != DP_SCHED_PIPELINE2 && params->mode != DP_SCHED_PIPELINE3)) {
        return pipe_fail(error, capacity, "invalid pipeline parameters");
    }
    if (params->burst == 0U || params->burst > DP_MAX_BURST || params->ring_size < 64U ||
        (params->ring_size & (params->ring_size - 1U)) != 0U || params->high_watermark_pct == 0U ||
        params->high_watermark_pct >= 100U || params->port_count > DP_CONF_MAX_PORTS ||
        (params->port_count > 0U && params->port_ids == NULL)) {
        return pipe_fail(error, capacity,
                         "pipeline burst/ring/watermark/port parameter out of range");
    }
    memset(pipeline, 0, sizeof(*pipeline));
    pipeline->tier_count = params->mode == DP_SCHED_PIPELINE3 ? 3U : 2U;
    for (t = 0U; t < pipeline->tier_count; t++) {
        if (params->tier_cores[t] == 0U || params->stage_count[t] > DP_STAGE_MAX_COUNT ||
            (params->stage_count[t] > 0U && params->stages[t] == NULL)) {
            return pipe_fail(error, capacity,
                             "each pipeline tier needs at least 1 core and a valid stage array");
        }
        pipeline->tier_cores[t] = params->tier_cores[t];
        pipeline->tier_base[t] = (uint16_t)total;
        total += params->tier_cores[t];
    }
    if (total > DP_CONF_MAX_LCORES) {
        return pipe_fail(error, capacity, "too many pipeline cores");
    }
    pipeline->core_count = (uint16_t)total;
    pipeline->full_policy = params->full_policy;
    pipeline->wait_tsc = params->wait_tsc;
    pipeline->stop = params->stop;
    pipeline->rx_ring_drop = params->rx_ring_drop;

    qsbr_size = rte_rcu_qsbr_get_memsize(total);
    pipeline->qsbr =
        rte_zmalloc_socket("probe_pipe_qsbr", qsbr_size, RTE_CACHE_LINE_SIZE, params->socket_id);
    if (pipeline->qsbr == NULL || rte_rcu_qsbr_init(pipeline->qsbr, total) != 0) {
        dp_pipeline_free(pipeline);
        return pipe_fail(error, capacity, "failed to initialize QSBR variable");
    }
    reclaim_cores = pipeline->tier_cores[1];
    pipeline->reclaim_storage = rte_zmalloc_socket("probe_pipe_reclaim",
                                                   sizeof(struct dp_reclaim_entry) *
                                                       DP_PIPE_RECLAIM_CAPACITY * reclaim_cores,
                                                   RTE_CACHE_LINE_SIZE, params->socket_id);
    if (pipeline->reclaim_storage == NULL) {
        dp_pipeline_free(pipeline);
        return pipe_fail(error, capacity, "failed to allocate reclaim queues");
    }
    if (create_links(pipeline, params, error, capacity) != 0) {
        dp_pipeline_free(pipeline);
        return -1;
    }
    for (t = 0U; t < pipeline->tier_count; t++) {
        uint16_t i;

        for (i = 0U; i < pipeline->tier_cores[t]; i++, c++) {
            struct dp_pipe_core *core = &pipeline->cores[c];
            uint16_t s;

            core->ctx.lcore_id = params->lcore_ids != NULL ? params->lcore_ids[c] : c;
            core->ctx.numa_id = params->numa_id;
            core->ctx.user_data = &core->count;
            core->stage_ctx = params->stage_ctx == NULL ? NULL : params->stage_ctx[c];
            core->pipeline = pipeline;
            core->stages = params->stages[t];
            core->stage_count = params->stage_count[t];
            core->burst = params->burst;
            core->tier = t;
            core->last = t + 1U == pipeline->tier_count;
            core->index = i;
            core->qsbr_id = c;
            if (t == 0U) {
                core->port_count = params->port_count;
                core->queue_id = i;
                for (s = 0U; s < params->port_count; s++) {
                    core->port_ids[s] = params->port_ids[s];
                }
                core->idle_exit_tsc = params->idle_exit_tsc;
            }
            atomic_init(&core->finished, false);
            dp_stats_init(&core->stats);
            if (t == 1U) {
                core->has_reclaim = true;
                (void)dp_reclaim_init(
                    &core->reclaim, pipeline->qsbr,
                    &pipeline->reclaim_storage[(uint32_t)i * DP_PIPE_RECLAIM_CAPACITY],
                    DP_PIPE_RECLAIM_CAPACITY);
            }
            if (rte_rcu_qsbr_thread_register(pipeline->qsbr, c) != 0) {
                dp_pipeline_free(pipeline);
                return pipe_fail(error, capacity, "failed to register QSBR thread");
            }
            for (s = 0U; s < core->stage_count; s++) {
                struct dp_stage_ctx *ctx =
                    core->stage_ctx == NULL ? &core->ctx : &core->stage_ctx[s];
                ctx->lcore_id = core->ctx.lcore_id;
                ctx->numa_id = core->ctx.numa_id;
                if (!dp_stage_valid(&core->stages[s]) ||
                    (core->stages[s].init != NULL && core->stages[s].init(ctx) != 0)) {
                    dp_pipeline_free(pipeline);
                    return pipe_fail(error, capacity, "pipeline stage init failed");
                }
                if (core->stages[s].timer != NULL) {
                    core->timer_period_tsc = rte_get_tsc_hz() / 1000U;
                }
            }
        }
    }
    return 0;
}

static void release_mbufs(struct rte_mbuf **packets, uint32_t count)
{
    uint32_t i;

    for (i = 0U; i < count; i++) {
        (void)dp_flow_inflight_release(pkt_meta_from_mbuf(packets[i])->flow);
        rte_pktmbuf_free(packets[i]);
    }
}

void dp_pipeline_drain(struct dp_pipeline *pipeline)
{
    uint8_t t;

    if (pipeline == NULL) {
        return;
    }
    for (t = 0U; t < DP_PIPE_MAX_LINKS; t++) {
        uint32_t r;

        if (pipeline->links[t] == NULL) {
            continue;
        }
        for (r = 0U; r < pipeline->link_rings[t]; r++) {
            struct rte_ring *ring = pipeline->links[t][r].ring;
            struct rte_mbuf *packets[DP_MAX_BURST];

            if (ring == NULL) {
                continue;
            }
            for (uint32_t left = rte_ring_count(ring); left > 0U;) {
                const unsigned int got = rte_ring_sc_dequeue_burst(
                    ring, (void **)packets, RTE_MIN(left, DP_MAX_BURST), NULL);
                if (got == 0U) {
                    break;
                }
                release_mbufs(packets, got);
                left -= got;
            }
        }
    }
    if (pipeline->qsbr != NULL) {
        for (uint16_t i = 0U; i < pipeline->core_count; i++) {
            struct dp_pipe_core *core = &pipeline->cores[i];

            if (core->has_reclaim && core->reclaim.entries != NULL) {
                (void)dp_reclaim_drain(&core->reclaim);
            }
        }
    }
}

void dp_pipeline_free(struct dp_pipeline *pipeline)
{
    if (pipeline == NULL) {
        return;
    }
    dp_pipeline_drain(pipeline);
    for (uint8_t t = 0U; t < DP_PIPE_MAX_LINKS; t++) {
        if (pipeline->links[t] == NULL) {
            continue;
        }
        for (uint32_t r = 0U; r < pipeline->link_rings[t]; r++) {
            if (pipeline->links[t][r].ring != NULL) {
                rte_ring_free(pipeline->links[t][r].ring);
            }
        }
        rte_free(pipeline->links[t]);
        pipeline->links[t] = NULL;
        pipeline->link_rings[t] = 0U;
    }
    rte_free(pipeline->reclaim_storage);
    pipeline->reclaim_storage = NULL;
    rte_free(pipeline->qsbr);
    pipeline->qsbr = NULL;
}

/* 线性执行本级阶段：CONTINUE 原位压实，DROP 与非法下一跳移入 drops。 */
static inline uint16_t pipe_run_stages(struct dp_pipe_core *core, struct rte_mbuf **packets,
                                       uint16_t count, struct rte_mbuf **drops, uint16_t *dropped)
{
    uint8_t next[DP_MAX_BURST] __attribute__((aligned(8)));
    uint16_t s;

    for (s = 0U; s < core->stage_count && count > 0U; s++) {
        struct dp_stage_ctx *ctx = core->stage_ctx == NULL ? &core->ctx : &core->stage_ctx[s];
        uint16_t done = core->stages[s].process(ctx, packets, count, next);
        uint16_t keep = 0U;
        uint16_t i;

        if (done != count) {
            core->stage_errors++;
            for (i = 0U; i < count; i++) {
                drops[(*dropped)++] = packets[i];
            }
            return 0U;
        }
        for (i = 0U; i < count; i++) {
            if (next[i] == DP_NEXT_CONTINUE) {
                packets[keep++] = packets[i];
            } else {
                if (next[i] != DP_NEXT_DROP) {
                    core->stage_errors++;
                }
                drops[(*dropped)++] = packets[i];
            }
        }
        count = keep;
    }
    return count;
}

static inline void ring_watermark(struct dp_pipe_ring *ring, uint32_t free_space)
{
    uint32_t used = ring->capacity - free_space;

    if (used > ring->max_used) {
        ring->max_used = used;
    }
    if (!ring->high_state) {
        if (used >= ring->high) {
            ring->high_state = true;
            ring->high_events++;
        }
    } else if (used < ring->low) {
        ring->high_state = false;
    }
}

/* 向一条 ring 发送同一目标的报文组：先加在途计数，满时按策略等待或丢弃。 */
static inline void pipe_send(struct dp_pipe_core *core, struct dp_pipe_ring *ring,
                             struct rte_mbuf **packets, uint16_t count)
{
    const struct dp_pipeline *pipeline = core->pipeline;
    unsigned int free_space = 0U;
    uint16_t kept = 0U;
    uint16_t sent;
    uint16_t i;

    for (i = 0U; i < count; i++) {
        struct dp_flow *flow = pkt_meta_from_mbuf(packets[i])->flow;

        if (flow != NULL && !dp_flow_inflight_acquire(flow)) {
            /* 会话已关闭（或计数饱和）：报文不再进入下游，避免访问待回收对象。 */
            core->flow_closed++;
            dp_stats_add(&core->stats, DP_STAT_DROPS, 1U);
            rte_pktmbuf_free(packets[i]);
            continue;
        }
        packets[kept++] = packets[i];
    }
    if (kept == 0U) {
        return;
    }
    sent =
        (uint16_t)rte_ring_sp_enqueue_burst(ring->ring, (void *const *)packets, kept, &free_space);
    if (sent < kept && pipeline->full_policy == DP_PIPE_FULL_WAIT) {
        uint64_t start = rte_rdtsc();

        while (sent < kept) {
            rte_pause();
            core->wait_spins++;
            sent += (uint16_t)rte_ring_sp_enqueue_burst(ring->ring, (void *const *)(packets + sent),
                                                        kept - sent, &free_space);
            if (rte_rdtsc() - start > pipeline->wait_tsc) {
                break;
            }
        }
    }
    ring->enqueued += sent;
    ring_watermark(ring, free_space);
    if (sent < kept) {
        uint16_t lost = (uint16_t)(kept - sent);

        ring->full_drops += lost;
        dp_stats_add(&core->stats, DP_STAT_RING_FULL, lost);
        dp_stats_add(&core->stats, DP_STAT_DROPS, lost);
        if (core->tier == 0U && pipeline->rx_ring_drop != NULL) {
            pipeline->rx_ring_drop(packets + sent, lost);
        }
        release_mbufs(packets + sent, lost);
    }
}

static inline void pipe_forward(struct dp_pipe_core *core, struct rte_mbuf **packets,
                                uint16_t count)
{
    struct dp_pipeline *pipeline = core->pipeline;
    uint8_t next_tier = (uint8_t)(core->tier + 1U);
    uint16_t consumers = pipeline->tier_cores[next_tier];
    struct dp_pipe_ring *rings = &pipeline->links[core->tier][(uint32_t)core->index * consumers];
    struct rte_mbuf *group[DP_MAX_BURST];
    uint16_t dest[DP_MAX_BURST];
    uint32_t pending;
    uint16_t i;

    if (count == 0U) {
        return;
    }
    if (consumers == 1U) {
        pipe_send(core, &rings[0], packets, count);
        return;
    }
    for (i = 0U; i < count; i++) {
        dest[i] =
            dp_pipe_pick(next_tier, pkt_meta_from_mbuf(packets[i])->symmetric_hash, consumers);
    }
    /* 按目标分组且组内保持到达顺序：同一会话在单条 ring 内先进先出。 */
    pending = count == 32U ? UINT32_MAX : ((1U << count) - 1U);
    while (pending != 0U) {
        uint16_t first = (uint16_t)__builtin_ctz(pending);
        uint16_t target = dest[first];
        uint16_t grouped = 0U;

        for (i = first; i < count; i++) {
            if ((pending & (1U << i)) != 0U && dest[i] == target) {
                group[grouped++] = packets[i];
                pending &= ~(1U << i);
            }
        }
        pipe_send(core, &rings[target], group, grouped);
    }
}

static inline void pipe_process(struct dp_pipe_core *core, struct rte_mbuf **packets,
                                uint16_t count)
{
    struct dp_flow *held[DP_MAX_BURST];
    struct rte_mbuf *drops[DP_MAX_BURST];
    uint16_t dropped = 0U;
    uint16_t alive;
    uint16_t i;

    core->bursts++;
    dp_stats_add(&core->stats, DP_STAT_PACKETS, count);
    if (core->tier > 0U) {
        for (i = 0U; i < count; i++) {
            held[i] = pkt_meta_from_mbuf(packets[i])->flow;
        }
    }
    alive = pipe_run_stages(core, packets, count, drops, &dropped);
    if (core->last) {
        if (alive > 0U) {
            rte_pktmbuf_free_bulk(packets, alive);
        }
    } else {
        pipe_forward(core, packets, alive);
    }
    /* 下一跳已加计数后再释放本跳计数，报文在途期间会话计数不会归零。 */
    if (core->tier > 0U) {
        for (i = 0U; i < count; i++) {
            if (held[i] != NULL) {
                (void)dp_flow_inflight_release(held[i]);
            }
        }
    }
    if (dropped > 0U) {
        dp_stats_add(&core->stats, DP_STAT_DROPS, dropped);
        rte_pktmbuf_free_bulk(drops, dropped);
    }
}

void dp_pipe_ingest(struct dp_pipe_core *core, struct rte_mbuf **packets, uint16_t count,
                    uint16_t port_id, uint64_t now_tsc)
{
    uint16_t i;

    if (count == 0U) {
        return;
    }
    if (count > DP_MAX_BURST) {
        core->stage_errors++;
        dp_stats_add(&core->stats, DP_STAT_DROPS, count);
        rte_pktmbuf_free_bulk(packets, count);
        return;
    }
    for (i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);

        pkt_meta_init(meta);
        meta->timestamp_tsc = now_tsc;
        meta->port_id = port_id;
        meta->queue_id = core->queue_id;
    }
    pipe_process(core, packets, count);
}

uint32_t dp_pipe_core_poll_once(struct dp_pipe_core *core)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    struct dp_pipeline *pipeline = core->pipeline;
    uint32_t received = 0U;
    uint16_t i;

    if (core->tier == 0U) {
        for (i = 0U; i < core->port_count; i++) {
            uint16_t port_id = core->port_ids[i];
            uint16_t count = rte_eth_rx_burst(port_id, core->queue_id, packets, core->burst);

            if (count > 0U) {
                const uint64_t now = rte_rdtsc();
                dp_pipe_ingest(core, packets, count, port_id, now);
                if (core->rt.measure_busy) {
                    dp_cfgsw_record_busy(&core->rt, rte_rdtsc() - now);
                }
                received += count;
            }
        }
    } else {
        uint16_t producers = pipeline->tier_cores[core->tier - 1U];
        uint16_t consumers = pipeline->tier_cores[core->tier];
        struct dp_pipe_ring *links = pipeline->links[core->tier - 1U];
        uint16_t p = core->in_next;

        for (i = 0U; i < producers; i++) {
            struct dp_pipe_ring *ring = &links[(uint32_t)p * consumers + core->index];
            uint16_t count = (uint16_t)rte_ring_sc_dequeue_burst(ring->ring, (void **)packets,
                                                                 core->burst, NULL);

            if (count > 0U) {
                const uint64_t start = core->rt.measure_busy ? rte_rdtsc() : 0U;
                pipe_process(core, packets, count);
                if (core->rt.measure_busy) {
                    dp_cfgsw_record_busy(&core->rt, rte_rdtsc() - start);
                }
                received += count;
            }
            p = (uint16_t)(p + 1U == producers ? 0U : p + 1U);
        }
        /* 轮转起点：避免某个上游 ring 长期优先导致其他 ring 饥饿。 */
        core->in_next = (uint16_t)(core->in_next + 1U == producers ? 0U : core->in_next + 1U);
    }
    return received;
}

uint32_t dp_pipe_core_poll_timed(struct dp_pipe_core *core)
{
    const uint32_t received = dp_pipe_core_poll_once(core);
    if (core->timer_period_tsc != 0U) {
        const uint64_t now = rte_rdtsc();
        if (now - core->last_timer_tsc >= core->timer_period_tsc) {
            dp_stage_tick(&core->ctx, core->stage_ctx, core->stages, core->stage_count, now);
            core->last_timer_tsc = now;
        }
    }
    return received;
}

static bool tier_finished(const struct dp_pipeline *pipeline, uint8_t tier)
{
    uint16_t i;

    for (i = 0U; i < pipeline->tier_cores[tier]; i++) {
        if (!atomic_load_explicit(&pipeline->cores[pipeline->tier_base[tier] + i].finished,
                                  memory_order_acquire)) {
            return false;
        }
    }
    return true;
}

int dp_pipe_core_main(void *arg)
{
    struct dp_pipe_core *core = arg;
    struct dp_pipeline *pipeline;
    uint64_t last_activity;

    if (core == NULL || core->pipeline == NULL) {
        return -1;
    }
    pipeline = core->pipeline;
    rte_rcu_qsbr_thread_online(pipeline->qsbr, core->qsbr_id);
    dp_cfgsw_reader_online(&core->rt);
    last_activity = rte_rdtsc();
    for (;;) {
        uint32_t received;

        if (core->tier == 0U) {
            dp_port_rx_monitor_poll(&core->rx_monitor, core->port_count, core->queue_id);
        }
        received = dp_pipe_core_poll_timed(core);

        rte_rcu_qsbr_quiescent(pipeline->qsbr, core->qsbr_id);
        dp_cfgsw_reader_round(&core->rt);
        if (core->has_reclaim && dp_reclaim_pending(&core->reclaim) > 0U) {
            (void)dp_reclaim_poll(&core->reclaim, DP_PIPE_RECLAIM_POLL_MAX);
        }
        if (core->tier == 0U) {
            if (atomic_load_explicit(pipeline->stop, memory_order_acquire)) {
                break;
            }
            if (received > 0U) {
                last_activity = rte_rdtsc();
            } else if (core->idle_exit_tsc != 0U &&
                       rte_rdtsc() - last_activity > core->idle_exit_tsc) {
                break;
            }
        } else if (received == 0U && tier_finished(pipeline, (uint8_t)(core->tier - 1U))) {
            /* 上游已全部退出：其最后一次入队先于 finished 发布，再轮询一遍确认 ring 已空。 */
            if (dp_pipe_core_poll_timed(core) == 0U) {
                break;
            }
        }
    }
    dp_cfgsw_reader_offline(&core->rt);
    rte_rcu_qsbr_thread_offline(pipeline->qsbr, core->qsbr_id);
    atomic_store_explicit(&core->finished, true, memory_order_release);
    return 0;
}

bool dp_pipeline_finished(const struct dp_pipeline *pipeline)
{
    uint8_t t;

    for (t = 0U; t < pipeline->tier_count; t++) {
        if (!tier_finished(pipeline, t)) {
            return false;
        }
    }
    return true;
}

static bool ring_sample(const struct dp_pipe_ring *link, bool *pressured)
{
    const struct rte_ring *ring = link->ring;
    unsigned int attempt;

    for (attempt = 0U; attempt < 3U; attempt++) {
        uint32_t cons = rte_atomic_load_explicit(&ring->cons.tail, rte_memory_order_acquire);
        uint32_t prod = rte_atomic_load_explicit(&ring->prod.tail, rte_memory_order_acquire);
        uint32_t used = prod - cons;

        /* 确认生产者读数两侧的消费位置一致 / Bracket the producer sample with consumer reads. */
        rte_atomic_thread_fence(rte_memory_order_acquire);
        if (cons == rte_atomic_load_explicit(&ring->cons.tail, rte_memory_order_relaxed) &&
            used <= link->capacity) {
            *pressured = used >= link->high;
            return true;
        }
    }
    return false;
}

uint32_t dp_pipeline_pressure(const struct dp_pipeline *pipeline, bool *complete)
{
    uint32_t pressured = 0U;
    uint8_t t;

    *complete = true;
    for (t = 0U; t < DP_PIPE_MAX_LINKS; t++) {
        uint32_t r;

        for (r = 0U; r < pipeline->link_rings[t]; r++) {
            const struct dp_pipe_ring *ring = &pipeline->links[t][r];
            bool high;

            if (!ring_sample(ring, &high)) {
                *complete = false;
            } else if (high) {
                pressured++;
            }
        }
    }
    return pressured;
}

void dp_pipeline_totals(const struct dp_pipeline *pipeline, struct dp_pipeline_totals *totals)
{
    uint16_t i;
    uint8_t t;

    memset(totals, 0, sizeof(*totals));
    for (i = 0U; i < pipeline->core_count; i++) {
        const struct dp_pipe_core *core = &pipeline->cores[i];

        totals->packets += core->count.packets;
        totals->bytes += core->count.bytes;
        totals->segments += core->count.segments;
        totals->digest += core->count.digest;
        totals->truncated += core->count.truncated;
        if (core->tier == 0U) {
            totals->rx_packets += dp_stats_read(&core->stats, DP_STAT_PACKETS);
        }
        totals->drops += dp_stats_read(&core->stats, DP_STAT_DROPS);
        totals->ring_full += dp_stats_read(&core->stats, DP_STAT_RING_FULL);
        totals->stage_errors += core->stage_errors;
        totals->bursts += core->bursts;
        totals->flow_closed += core->flow_closed;
        totals->wait_spins += core->wait_spins;
        if (core->has_reclaim) {
            totals->reclaim_deferred += core->reclaim.deferred;
            totals->reclaim_done += core->reclaim.reclaimed;
            totals->reclaim_full += core->reclaim.full;
        }
    }
    for (t = 0U; t < DP_PIPE_MAX_LINKS; t++) {
        uint32_t r;

        for (r = 0U; r < pipeline->link_rings[t]; r++) {
            const struct dp_pipe_ring *ring = &pipeline->links[t][r];

            totals->ring_enqueued += ring->enqueued;
            totals->ring_high_events += ring->high_events;
            if (ring->max_used > totals->ring_max_used) {
                totals->ring_max_used = ring->max_used;
            }
            totals->rings++;
        }
    }
}
