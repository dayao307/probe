#ifndef PROBE_DP_ORDERED_H
#define PROBE_DP_ORDERED_H

#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>

#define DP_ORDERED_TOKEN_BITS 16U
#define DP_ORDERED_MAX_TICKET (UINT64_MAX >> DP_ORDERED_TOKEN_BITS)
#define DP_ORDERED_RETRIES 16U

struct dp_ordered {
    _Atomic uint64_t head, tail;
    _Atomic uint64_t rejected, expired;
    _Atomic uint64_t *cells;
    uint64_t waiting_since;
    uint32_t capacity;
    bool waiting;
};

enum dp_ordered_result {
    DP_ORDERED_IDLE,
    DP_ORDERED_READY,
    DP_ORDERED_EXPIRED,
};

static inline bool dp_ordered_init(struct dp_ordered *order, _Atomic uint64_t *cells,
                                   uint32_t capacity)
{
    if (cells == NULL || capacity == 0U || (capacity & (capacity - 1U)) != 0U) {
        return false;
    }
    atomic_init(&order->head, 0U);
    atomic_init(&order->tail, 0U);
    atomic_init(&order->rejected, 0U);
    atomic_init(&order->expired, 0U);
    order->cells = cells;
    order->capacity = capacity;
    order->waiting = false;
    for (uint32_t i = 0U; i < capacity; i++) {
        atomic_init(&cells[i], (uint64_t)i << DP_ORDERED_TOKEN_BITS);
    }
    return true;
}

static inline uint32_t dp_ordered_reserve_batch(struct dp_ordered *order, uint32_t count,
                                                uint64_t *first)
{
    uint64_t head = atomic_load_explicit(&order->head, memory_order_acquire);
    for (unsigned i = 0U; count != 0U && i < DP_ORDERED_RETRIES; i++) {
        const uint64_t tail = atomic_load_explicit(&order->tail, memory_order_acquire);
        if (head < tail) {
            head = atomic_load_explicit(&order->head, memory_order_acquire);
            continue;
        }
        if (head - tail >= order->capacity || head >= DP_ORDERED_MAX_TICKET - order->capacity) {
            break;
        }
        uint64_t available = order->capacity - (head - tail);
        const uint64_t remaining = DP_ORDERED_MAX_TICKET - order->capacity - head;
        available = available < remaining ? available : remaining;
        const uint32_t reserved = available < count ? (uint32_t)available : count;
        if (atomic_compare_exchange_weak_explicit(&order->head, &head, head + reserved,
                                                  memory_order_acq_rel, memory_order_acquire)) {
            *first = head;
            if (reserved < count) {
                atomic_fetch_add_explicit(&order->rejected, count - reserved, memory_order_relaxed);
            }
            return reserved;
        }
    }
    if (count != 0U) {
        atomic_fetch_add_explicit(&order->rejected, count, memory_order_relaxed);
    }
    return 0U;
}

/* token 由生产者预分配，非零。发布成功后由消费者接管其载荷。 */
static inline bool dp_ordered_publish(struct dp_ordered *order, uint64_t ticket, uint16_t token)
{
    if (token == 0U || ticket >= DP_ORDERED_MAX_TICKET ||
        ticket >= atomic_load_explicit(&order->head, memory_order_acquire)) {
        return false;
    }
    uint64_t empty = ticket << DP_ORDERED_TOKEN_BITS;
    return atomic_compare_exchange_strong_explicit(&order->cells[ticket & (order->capacity - 1U)],
                                                   &empty, empty | token, memory_order_acq_rel,
                                                   memory_order_acquire);
}

/* 仅一个消费者；只提交队头。超时从观察到待提交队头开始计。 */
static inline enum dp_ordered_result dp_ordered_take(struct dp_ordered *order, uint64_t now,
                                                     uint64_t timeout, uint64_t *ticket,
                                                     uint16_t *token)
{
    const uint64_t tail = atomic_load_explicit(&order->tail, memory_order_relaxed);
    if (tail == atomic_load_explicit(&order->head, memory_order_acquire)) {
        return DP_ORDERED_IDLE;
    }
    _Atomic uint64_t *cell = &order->cells[tail & (order->capacity - 1U)];
    uint64_t value = atomic_load_explicit(cell, memory_order_acquire);
    if ((uint16_t)value == 0U) {
        if (!order->waiting) {
            order->waiting_since = now;
            order->waiting = true;
        }
        if (now < order->waiting_since || now - order->waiting_since < timeout) {
            return DP_ORDERED_IDLE;
        }
    }
    value = atomic_exchange_explicit(cell, (tail + order->capacity) << DP_ORDERED_TOKEN_BITS,
                                     memory_order_acq_rel);
    order->waiting = false;
    atomic_store_explicit(&order->tail, tail + 1U, memory_order_release);
    *ticket = tail;
    *token = (uint16_t)value;
    if (*token == 0U) {
        atomic_fetch_add_explicit(&order->expired, 1U, memory_order_relaxed);
        return DP_ORDERED_EXPIRED;
    }
    return DP_ORDERED_READY;
}

#endif
