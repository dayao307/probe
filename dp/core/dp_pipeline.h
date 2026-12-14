#ifndef PROBE_DP_PIPELINE_H
#define PROBE_DP_PIPELINE_H

/*
 * T20 pipeline 调度（实现方案 3.1 节）。
 *
 * 级（tier）编号：0 = RX 核；pipeline2 的 1 = Worker 核；pipeline3 的 1 = 会话核、2 = 检测核。
 * 相邻两级之间按“生产核 × 消费核”建立 SPSC rte_ring 矩阵，每条 ring 只有一个生产者和一个
 * 消费者，入队/出队走 rte_ring 的 release/acquire 尾指针语义完成 mbuf 所有权交接。
 *
 * 分发：
 *   - RX → 第 1 级：pkt_meta.symmetric_hash 乘法映射到 [0, n)，同一会话两个方向同核；
 *   - 第 1 级 → 第 2 级：对 hash 再做一次 CRC32C 混洗后映射，避免与第 1 级取同一段高位
 *     导致检测核负载倾斜；同一会话仍固定到同一检测核，满足“会话核唯一修改者”的约定。
 *
 * 水位与反压：
 *   - 生产者每次入队后用返回的剩余空间计算占用；占用 ≥ 高水位（ring_size × pct）记一次
 *     高水位事件，回落到高水位一半以下解除（滞回），供后续过载状态机使用；
 *   - ring 满时 DROP 策略立即丢弃并计 DP_STAT_RING_FULL；WAIT 策略（离线回放默认）在
 *     wait_tsc 周期内自旋重试，超时仍丢弃计数，绝不无限阻塞上游。
 *
 * 在途计数：报文带 pkt_meta.flow 进入下一级前 dp_flow_inflight_acquire，下一级处理完
 * （转发出去或释放）后 dp_flow_inflight_release；转发时先由下一跳加计数再释放本跳计数，
 * 因此报文在 pipeline 中任意时刻都至少持有一次计数。acquire 失败（会话已关闭）的报文丢弃。
 *
 * QSBR：全部 pipeline 核注册到同一 rte_rcu_qsbr，每轮轮询后报告静默点；第 1 级（会话
 * 归属核）各带一个 dp_reclaim_queue，在轮询间隙非阻塞地执行已过宽限期的释放回调。
 *
 * 阶段：每级可配置独立阶段数组（可为空）；只支持 CONTINUE/DROP，跨核场景下的
 * DP_NEXT_STAGE 跳转记为 stage_errors 并丢包（跳转留在单级内由后续任务按需扩展）。
 *
 * T20 pipeline scheduling (design 3.1).
 * Tiers: 0 = RX; pipeline2 tier 1 = worker; pipeline3 tier 1 = session, tier 2 = detect.
 * Adjacent tiers are connected by a producer x consumer matrix of SPSC rte_rings; mbuf ownership
 * moves through the ring's release/acquire tail updates.
 * Dispatch: RX -> tier 1 maps pkt_meta.symmetric_hash onto [0, n) by multiplication; tier 1 ->
 * tier 2 re-mixes the hash with CRC32C first so detect cores are not skewed; a session always
 * maps to the same core, keeping the session core the sole writer.
 * Watermark/back-pressure: after each enqueue the producer derives occupancy from the returned
 * free space; reaching the high watermark (ring_size x pct) records an event, falling below half of
 * it clears the state (hysteresis). When a ring is full, DROP drops immediately and counts
 * DP_STAT_RING_FULL; WAIT (offline replay default) spins for at most wait_tsc cycles, then drops.
 * Inflight: a packet carrying pkt_meta.flow is acquired before entering the next tier and released
 * after that tier finishes; the next hop acquires before this hop releases, so a packet always
 * holds at least one reference. Packets whose session is closed (acquire fails) are dropped.
 * QSBR: every pipeline core reports a quiescent state after each poll; tier-1 (session owner)
 * cores carry a dp_reclaim_queue polled non-blockingly between bursts.
 * Stages: each tier has its own (possibly empty) stage array; only CONTINUE/DROP are supported,
 * DP_NEXT_STAGE jumps across cores count as stage_errors and drop the packet.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include <rte_common.h>
#include <rte_hash_crc.h>
#include <rte_mbuf.h>
#include <rte_rcu_qsbr.h>
#include <rte_ring.h>

#include "dp_conf.h"
#include "dp_reclaim.h"
#include "dp_rtc.h"
#include "dp_stage.h"
#include "stats.h"

#define DP_PIPE_MAX_TIERS 3U
#define DP_PIPE_MAX_LINKS (DP_PIPE_MAX_TIERS - 1U)
#define DP_PIPE_RECLAIM_CAPACITY 1024U
#define DP_PIPE_RECLAIM_POLL_MAX 8U
#define DP_PIPE_ERR_MAX 160U

enum dp_pipe_full_policy {
    DP_PIPE_FULL_DROP = 0,
    DP_PIPE_FULL_WAIT,
};

/*
 * 单条级间 ring：除 ring 本身外的字段只由生产核写，管理线程在核退出后读取。
 * One inter-stage ring: fields other than ring are written by the producer only and read by the
 * management thread after the cores exit.
 */
struct dp_pipe_ring {
    struct rte_ring *ring;
    uint32_t capacity;
    uint32_t high;
    uint32_t low;
    uint32_t max_used;
    bool high_state;
    uint64_t enqueued;
    uint64_t full_drops;
    uint64_t high_events;
} __rte_cache_aligned;

struct dp_pipeline;

/* pipeline 中的一个数据面核 / One data-plane core in the pipeline. */
struct dp_pipe_core {
    /* 必须为首成员：阶段通过 dp_pipe_core_from_ctx 取回所属核。
     * Must be the first member: stages recover the core via dp_pipe_core_from_ctx. */
    struct dp_stage_ctx ctx;
    struct dp_stage_ctx *stage_ctx;
    struct dp_pipeline *pipeline;
    const struct dp_stage *stages;
    uint16_t stage_count;
    uint16_t burst;
    uint8_t tier;
    bool last;
    bool has_reclaim;
    uint16_t index;
    uint16_t qsbr_id;
    uint16_t in_next;
    uint16_t port_count;
    uint16_t queue_id;
    uint16_t port_ids[DP_CONF_MAX_PORTS];
    uint64_t idle_exit_tsc;
    uint64_t timer_period_tsc;
    uint64_t last_timer_tsc;
    uint64_t bursts;
    uint64_t stage_errors;
    uint64_t flow_closed;
    uint64_t wait_spins;
    _Atomic bool finished;
    struct dp_stats stats;
    struct dp_count_state count;
    struct dp_reclaim_queue reclaim;
    /* T20 第 3 部分：配置读者与心跳（静默点已由 pipeline QSBR 报告）。
     * Part 3: config reader and heartbeat (quiescent states go to the pipeline QSBR). */
    struct dp_cfgsw_reader rt;
    struct dp_port_rx_monitor rx_monitor;
} __rte_cache_aligned;

/* dp_pipeline_init 参数 / Parameters of dp_pipeline_init. */
struct dp_pipeline_params {
    enum dp_sched_mode mode;
    uint16_t tier_cores[DP_PIPE_MAX_TIERS];
    const struct dp_stage *stages[DP_PIPE_MAX_TIERS];
    uint16_t stage_count[DP_PIPE_MAX_TIERS];
    /* 按级排序，每核一组可选上下文，调用方保留到退出。 / Optional per-core stage
     * context arrays in tier order; caller owns them until exit. */
    struct dp_stage_ctx *const *stage_ctx;
    /* 按级顺序排列的 lcore 号（共 Σtier_cores 个）；NULL 时用核序号。
     * lcore ids in tier order (sum of tier_cores entries); NULL uses the core index. */
    const uint16_t *lcore_ids;
    /* RX 级轮询的端口；第 i 个 RX 核轮询 RX 队列 i。测试可置 0 并用 dp_pipe_ingest 注入。
     * Ports polled by the RX tier; RX core i polls queue i. Tests may pass 0 and inject. */
    const uint16_t *port_ids;
    uint16_t port_count;
    uint16_t burst;
    uint32_t ring_size;
    uint8_t high_watermark_pct;
    enum dp_pipe_full_policy full_policy;
    uint64_t wait_tsc;
    uint64_t idle_exit_tsc;
    uint16_t instance_id;
    uint16_t numa_id;
    int socket_id;
    const _Atomic bool *stop;
    void (*rx_ring_drop)(struct rte_mbuf **packets, uint16_t count);
};

/* pipeline 实例（静态存放）/ Pipeline instance (statically allocated). */
struct dp_pipeline {
    uint8_t tier_count;
    uint16_t tier_cores[DP_PIPE_MAX_TIERS];
    uint16_t tier_base[DP_PIPE_MAX_TIERS];
    uint16_t core_count;
    enum dp_pipe_full_policy full_policy;
    uint64_t wait_tsc;
    const _Atomic bool *stop;
    void (*rx_ring_drop)(struct rte_mbuf **packets, uint16_t count);
    struct rte_rcu_qsbr *qsbr;
    /* links[t] 连接第 t 级与第 t+1 级，下标为 生产核序号 × 消费级核数 + 消费核序号。
     * links[t] joins tier t and t+1, indexed producer * consumer_count + consumer. */
    struct dp_pipe_ring *links[DP_PIPE_MAX_LINKS];
    uint32_t link_rings[DP_PIPE_MAX_LINKS];
    struct dp_reclaim_entry *reclaim_storage;
    struct dp_pipe_core cores[DP_CONF_MAX_LCORES];
};

/* 汇总统计（核退出后读取）/ Aggregated counters (read after the cores exit). */
struct dp_pipeline_totals {
    uint64_t packets;
    uint64_t bytes;
    uint64_t segments;
    uint64_t digest;
    uint64_t truncated;
    uint64_t rx_packets;
    uint64_t drops;
    uint64_t stage_errors;
    uint64_t bursts;
    uint64_t ring_full;
    uint64_t ring_enqueued;
    uint64_t ring_high_events;
    uint64_t flow_closed;
    uint64_t wait_spins;
    uint64_t reclaim_deferred;
    uint64_t reclaim_done;
    uint64_t reclaim_full;
    uint32_t ring_max_used;
    uint32_t rings;
};

/*
 * 第 next_tier 级的目标核：同一 hash 恒定映射，两级使用不同混洗。
 * Target core in next_tier: stable per hash, each tier uses a different mix.
 */
static inline uint16_t dp_pipe_pick(uint8_t next_tier, uint32_t hash, uint16_t cores)
{
    if (next_tier >= 2U) {
        hash = rte_hash_crc_4byte(hash, 0x9e3779b9U);
    }
    return (uint16_t)(((uint64_t)hash * cores) >> 32);
}

/* 仅接受核的默认上下文 / Recover the owning core from its default context only. */
static inline struct dp_pipe_core *dp_pipe_core_from_ctx(struct dp_stage_ctx *ctx)
{
    return (struct dp_pipe_core *)(void *)ctx;
}

/* 第 tier 级第 index 个核 / Core index of tier. */
static inline struct dp_pipe_core *dp_pipeline_core(struct dp_pipeline *pipeline, uint8_t tier,
                                                    uint16_t index)
{
    return &pipeline->cores[pipeline->tier_base[tier] + index];
}

/*
 * 级间 ring 总槽位数，用于启动前核算 mbuf 池是否足以填满全部 ring。
 * Total inter-stage ring slots, used to check the mbuf pool can fill every ring.
 */
uint64_t dp_pipeline_ring_slots(const struct dp_pipeline_params *params);
/* 创建 ring/QSBR/回收队列并初始化各核与阶段 / Create rings, QSBR, reclaim queues and init cores. */
int dp_pipeline_init(struct dp_pipeline *pipeline, const struct dp_pipeline_params *params,
                     char *error, uint32_t capacity);
/* 核退出后释放在途引用并执行回收，保留队列供阶段冲刷。 / After core exit, drop inflight
 * references and reclaim while keeping queues available for the stage flush. */
void dp_pipeline_drain(struct dp_pipeline *pipeline);
/*
 * 核全部退出后调用：清空残留 ring（释放 mbuf 与在途计数）、执行剩余回收、释放资源。
 * Call after all cores exit: drain rings (free mbufs, drop inflight refs), run pending
 * reclamation and release resources.
 */
void dp_pipeline_free(struct dp_pipeline *pipeline);
/*
 * RX 级处理一批已收到的报文（rx_burst 之后的全部逻辑），测试与基准直接注入。
 * RX-tier processing of a received burst (everything after rx_burst); used for injection.
 */
void dp_pipe_ingest(struct dp_pipe_core *core, struct rte_mbuf **packets, uint16_t count,
                    uint16_t port_id, uint64_t now_tsc);
/*
 * 轮询一次输入（RX 级为端口，其余为上游 ring），返回本次处理的报文数。
 * Poll inputs once (ports for RX, upstream rings otherwise); returns packets processed.
 */
uint32_t dp_pipe_core_poll_once(struct dp_pipe_core *core);
/* 生产轮询额外按 TSC 调用定时器；离线注入可独立控制时钟。
 * Production polling also runs TSC-based timers; injection can control its own clock. */
uint32_t dp_pipe_core_poll_timed(struct dp_pipe_core *core);
/* rte_eal_remote_launch 入口 / Launch entry; arg is struct dp_pipe_core *. */
int dp_pipe_core_main(void *arg);
/* 全部核已退出 / True when every core has exited. */
bool dp_pipeline_finished(const struct dp_pipeline *pipeline);
/*
 * 统计占用 ≥ 高水位的有效样本；complete 表示所有 ring 样本有效。
 * Count valid samples at or above high water; complete means every ring sample was valid.
 */
uint32_t dp_pipeline_pressure(const struct dp_pipeline *pipeline, bool *complete);
/* 汇总全部核与 ring 的计数 / Sum counters over every core and ring. */
void dp_pipeline_totals(const struct dp_pipeline *pipeline, struct dp_pipeline_totals *totals);

#endif
