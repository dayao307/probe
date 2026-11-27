#include "output.h"

#include <string.h>

bool dp_output_queue_init(struct dp_output_queue *queue, struct dp_event_slot *ready,
                          struct dp_event_slot *recycle, uint8_t *arena, size_t arena_size,
                          uint32_t capacity, uint32_t stride)
{
    if (queue == NULL || ready == recycle || arena == NULL || stride < DP_EVENT_HEADER_SIZE ||
        stride > DP_EVENT_MAX_BYTES || capacity > arena_size / stride ||
        !dp_event_ring_init(&queue->ready, ready, capacity) ||
        !dp_event_ring_init(&queue->free, recycle, capacity)) {
        return false;
    }
    queue->stride = stride;
    atomic_init(&queue->full, 0U);
    atomic_init(&queue->invalid, 0U);
    for (uint32_t i = 0; i < capacity; i++) {
        const struct dp_event_slot slot = {arena + (size_t)i * stride, stride};
        if (!dp_event_ring_push(&queue->free, &slot)) {
            return false;
        }
    }
    return true;
}

bool dp_output_submit(struct dp_output_queue *queue, const uint8_t *event, uint32_t length)
{
    struct dp_event_slot slot;
    if (queue == NULL) {
        return false;
    }
    if (event == NULL || length < DP_EVENT_HEADER_SIZE || length > queue->stride) {
        atomic_fetch_add_explicit(&queue->invalid, 1U, memory_order_relaxed);
        return false;
    }
    if (!dp_event_ring_pop(&queue->free, &slot)) {
        atomic_fetch_add_explicit(&queue->full, 1U, memory_order_relaxed);
        return false;
    }
    memcpy((uint8_t *)slot.data, event, length);
    slot.length = length;
    return dp_event_ring_push(&queue->ready, &slot);
}

bool dp_output_take(struct dp_output_queue *queue, struct dp_event_slot *slot)
{
    return queue != NULL && dp_event_ring_pop(&queue->ready, slot);
}

void dp_output_release(struct dp_output_queue *queue, const struct dp_event_slot *slot)
{
    const struct dp_event_slot recycled = {slot->data, queue->stride};
    (void)dp_event_ring_push(&queue->free, &recycled);
}
