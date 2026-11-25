#ifndef PROBE_DP_RECLAIM_H
#define PROBE_DP_RECLAIM_H

/*
 * T20 QSBR 延迟回收：会话核（唯一修改者）关闭会话后，把释放动作连同 rte_rcu_qsbr
 * 令牌放入本核固定容量 FIFO；只有当全部已注册的数据面核都越过令牌对应的静默点后，
 * 才在会话核本地执行回调（例如把 dp_flow 归还空闲链）。
 *
 * 与 inflight 计数的配合（dp_flow_retire）：
 *   1. 回收队列先保证有空位，否则返回 QUEUE_FULL，会话保持可用，下次老化再试；
 *   2. dp_flow_try_release 以 CAS 把 inflight 0 → CLOSED，非零返回 BUSY（仍有报文在途）；
 *   3. 关闭成功后入队并 rte_rcu_qsbr_start 取令牌：此后下游核即使仍持有指针，
 *      也只会在下一个静默点前读到 CLOSED 状态，静默点之后才真正复用内存。
 * 队列单线程使用（所属会话核），不加锁、不分配内存。
 *
 * T20 QSBR deferred reclamation: after the session core (sole writer) closes a session it pushes
 * the release callback plus an rte_rcu_qsbr token into a fixed-capacity per-core FIFO; the
 * callback runs on the session core only after every registered data-plane core has passed the
 * quiescent state matching the token.
 * Interaction with the inflight counter (dp_flow_retire):
 *   1. make sure the queue has room first, otherwise return QUEUE_FULL and keep the session;
 *   2. dp_flow_try_release CASes inflight 0 -> CLOSED, non-zero returns BUSY (packets in flight);
 *   3. after closing, enqueue and take a token via rte_rcu_qsbr_start; downstream cores holding a
 *      stale pointer only see CLOSED until their next quiescent state, memory is reused after it.
 * Single-threaded (owner core), lock-free and allocation-free.
 */

#include <stdbool.h>
#include <stdint.h>

#include <rte_rcu_qsbr.h>

#include "flow.h"

/* 宽限期结束后的释放回调 / Release callback invoked after the grace period. */
typedef void (*dp_reclaim_fn)(void *ptr, void *arg);

/* 一条待回收记录 / One pending reclamation entry. */
struct dp_reclaim_entry {
    uint64_t token;
    dp_reclaim_fn fn;
    void *ptr;
    void *arg;
};

/*
 * 固定容量回收 FIFO；deferred/reclaimed/full 为累计计数。
 * Fixed-capacity reclaim FIFO; deferred/reclaimed/full are cumulative counters.
 */
struct dp_reclaim_queue {
    struct rte_rcu_qsbr *qsbr;
    struct dp_reclaim_entry *entries;
    uint32_t capacity;
    uint32_t head;
    uint32_t count;
    uint64_t deferred;
    uint64_t reclaimed;
    uint64_t full;
};

/* dp_flow_retire 结果 / Result of dp_flow_retire. */
enum dp_flow_retire_status {
    DP_FLOW_RETIRE_DEFERRED = 0,
    DP_FLOW_RETIRE_BUSY,
    DP_FLOW_RETIRE_QUEUE_FULL,
    DP_FLOW_RETIRE_INVALID,
};

/* 绑定 QSBR 变量与外部预分配存储 / Bind the QSBR variable and caller-provided storage. */
int dp_reclaim_init(struct dp_reclaim_queue *queue, struct rte_rcu_qsbr *qsbr,
                    struct dp_reclaim_entry *storage, uint32_t capacity);
/*
 * 登记一次延迟释放；队列满返回 false 且 full 计数加一，调用方不得释放对象。
 * Register a deferred release; returns false (and bumps full) when the queue is full, in which
 * case the caller must not free the object.
 */
bool dp_reclaim_defer(struct dp_reclaim_queue *queue, dp_reclaim_fn fn, void *ptr, void *arg);
/*
 * 非阻塞：按 FIFO 执行至多 max 个已过宽限期的回调，返回执行个数。
 * Non-blocking: run up to max callbacks whose grace period has elapsed, in FIFO order.
 */
uint32_t dp_reclaim_poll(struct dp_reclaim_queue *queue, uint32_t max);
/*
 * 冷路径（退出时）：阻塞等待宽限期并执行全部回调。
 * Cold path (shutdown): block until grace periods end and run every callback.
 */
uint32_t dp_reclaim_drain(struct dp_reclaim_queue *queue);
/* 待回收条目数 / Number of pending entries. */
static inline uint32_t dp_reclaim_pending(const struct dp_reclaim_queue *queue)
{
    return queue->count;
}
/* 关闭会话并登记延迟回收（见文件头）/ Close a session and defer its release (see header). */
enum dp_flow_retire_status dp_flow_retire(struct dp_reclaim_queue *queue, struct dp_flow *flow,
                                          dp_reclaim_fn fn, void *arg);

#endif
