#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_reclaim.h"

#include <string.h>

int dp_reclaim_init(struct dp_reclaim_queue *queue, struct rte_rcu_qsbr *qsbr,
                    struct dp_reclaim_entry *storage, uint32_t capacity)
{
    if (queue == NULL || qsbr == NULL || storage == NULL || capacity == 0U) {
        return -1;
    }
    memset(queue, 0, sizeof(*queue));
    queue->qsbr = qsbr;
    queue->entries = storage;
    queue->capacity = capacity;
    return 0;
}

bool dp_reclaim_defer(struct dp_reclaim_queue *queue, dp_reclaim_fn fn, void *ptr, void *arg)
{
    struct dp_reclaim_entry *entry;

    if (queue == NULL || fn == NULL) {
        return false;
    }
    if (queue->count == queue->capacity) {
        queue->full++;
        return false;
    }
    entry = &queue->entries[(queue->head + queue->count) % queue->capacity];
    entry->fn = fn;
    entry->ptr = ptr;
    entry->arg = arg;
    /* start 内含 release 语义：关闭写入（CLOSED）先于令牌对其他核可见。 */
    entry->token = rte_rcu_qsbr_start(queue->qsbr);
    queue->count++;
    queue->deferred++;
    return true;
}

static uint32_t reclaim_run(struct dp_reclaim_queue *queue, uint32_t max, bool wait)
{
    uint32_t done = 0U;

    if (queue == NULL) {
        return 0U;
    }
    while (queue->count > 0U && done < max) {
        struct dp_reclaim_entry *entry = &queue->entries[queue->head];

        if (rte_rcu_qsbr_check(queue->qsbr, entry->token, wait) != 1) {
            break;
        }
        entry->fn(entry->ptr, entry->arg);
        queue->head = (queue->head + 1U) % queue->capacity;
        queue->count--;
        queue->reclaimed++;
        done++;
    }
    return done;
}

uint32_t dp_reclaim_poll(struct dp_reclaim_queue *queue, uint32_t max)
{
    return reclaim_run(queue, max, false);
}

uint32_t dp_reclaim_drain(struct dp_reclaim_queue *queue)
{
    return reclaim_run(queue, UINT32_MAX, true);
}

enum dp_flow_retire_status dp_flow_retire(struct dp_reclaim_queue *queue, struct dp_flow *flow,
                                          dp_reclaim_fn fn, void *arg)
{
    if (queue == NULL || flow == NULL || fn == NULL) {
        return DP_FLOW_RETIRE_INVALID;
    }
    if (queue->count == queue->capacity) {
        (void)dp_reclaim_poll(queue, queue->capacity);
        if (queue->count == queue->capacity) {
            queue->full++;
            return DP_FLOW_RETIRE_QUEUE_FULL;
        }
    }
    if (!dp_flow_try_release(flow)) {
        return DP_FLOW_RETIRE_BUSY;
    }
    (void)dp_reclaim_defer(queue, fn, flow, arg);
    return DP_FLOW_RETIRE_DEFERRED;
}
