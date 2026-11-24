#include "flow.h"

#include <string.h>

void dp_flow_init(struct dp_flow *flow, uint32_t hash_position, uint64_t session_id)
{
    if (flow == NULL) {
        return;
    }
    memset(flow, 0, sizeof(*flow));
    flow->cl0.hash_position = hash_position;
    flow->cl0.state = DP_FLOW_STATE_NEW;
    flow->cl0.session_id = session_id;
    atomic_init(&flow->cl0.inflight, 0U);
}

bool dp_flow_inflight_acquire(struct dp_flow *flow)
{
    uint32_t current;

    if (flow == NULL) {
        return false;
    }
    current = atomic_load_explicit(&flow->cl0.inflight, memory_order_relaxed);
    while (current < DP_FLOW_INFLIGHT_MAX) {
        if (atomic_compare_exchange_weak_explicit(&flow->cl0.inflight, &current, current + 1U,
                                                  memory_order_acq_rel, memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

bool dp_flow_inflight_release(struct dp_flow *flow)
{
    uint32_t current;

    if (flow == NULL) {
        return false;
    }
    current = atomic_load_explicit(&flow->cl0.inflight, memory_order_relaxed);
    while (current > 0U && current != DP_FLOW_INFLIGHT_CLOSED) {
        if (atomic_compare_exchange_weak_explicit(&flow->cl0.inflight, &current, current - 1U,
                                                  memory_order_acq_rel, memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

bool dp_flow_try_release(struct dp_flow *flow)
{
    uint32_t expected = 0U;
    bool released;

    if (flow == NULL) {
        return false;
    }
    released = atomic_compare_exchange_strong_explicit(&flow->cl0.inflight, &expected,
                                                       DP_FLOW_INFLIGHT_CLOSED,
                                                       memory_order_acq_rel, memory_order_relaxed);
    if (released) {
        flow->cl0.state = DP_FLOW_STATE_CLOSING;
    }
    return released;
}

bool dp_flow_can_release(const struct dp_flow *flow)
{
    uint32_t current;

    if (flow == NULL) {
        return false;
    }
    current = atomic_load_explicit(&flow->cl0.inflight, memory_order_acquire);
    return current == 0U || current == DP_FLOW_INFLIGHT_CLOSED;
}

uint32_t dp_flow_inflight_count(const struct dp_flow *flow)
{
    uint32_t current;

    if (flow == NULL) {
        return 0U;
    }
    current = atomic_load_explicit(&flow->cl0.inflight, memory_order_acquire);
    return current == DP_FLOW_INFLIGHT_CLOSED ? 0U : current;
}

uint64_t dp_flow_counter48_load(const uint8_t value[6])
{
    uint64_t result = 0U;
    size_t i;

    if (value == NULL) {
        return 0U;
    }
    for (i = 0U; i < 6U; i++) {
        result |= (uint64_t)value[i] << (i * 8U);
    }
    return result;
}

bool dp_flow_counter48_add(uint8_t value[6], uint64_t amount)
{
    uint64_t current;
    size_t i;

    if (value == NULL) {
        return false;
    }
    current = dp_flow_counter48_load(value);
    if (amount > DP_FLOW_COUNTER48_MAX - current) {
        return false;
    }
    current += amount;
    for (i = 0U; i < 6U; i++) {
        value[i] = (uint8_t)(current >> (i * 8U));
    }
    return true;
}

bool dp_session_id_encode(const struct dp_session_id_fields *fields, uint64_t *session_id)
{
    if (fields == NULL || session_id == NULL || fields->instance_id > 3U ||
        fields->sequence > DP_SESSION_SEQUENCE_MAX) {
        return false;
    }
    *session_id = ((uint64_t)fields->startup_seconds << 32U) |
                  ((uint64_t)fields->instance_id << 30U) | ((uint64_t)fields->lcore_id << 22U) |
                  (uint64_t)fields->sequence;
    return true;
}

bool dp_session_id_decode(uint64_t session_id, struct dp_session_id_fields *fields)
{
    if (fields == NULL) {
        return false;
    }
    fields->startup_seconds = (uint32_t)(session_id >> 32U);
    fields->instance_id = (uint8_t)((session_id >> 30U) & 0x3U);
    fields->lcore_id = (uint8_t)((session_id >> 22U) & 0xffU);
    fields->sequence = (uint32_t)(session_id & DP_SESSION_SEQUENCE_MAX);
    return true;
}

bool dp_session_id_generator_next(struct dp_session_id_generator *generator,
                                  uint32_t startup_seconds, uint64_t *session_id)
{
    struct dp_session_id_fields fields;

    if (generator == NULL || session_id == NULL || generator->instance_id > 3U) {
        return false;
    }
    if (!generator->initialized || generator->current_second != startup_seconds) {
        generator->current_second = startup_seconds;
        generator->next_sequence = 0U;
        generator->initialized = true;
    }
    if (generator->next_sequence > DP_SESSION_SEQUENCE_MAX) {
        return false;
    }
    fields.startup_seconds = startup_seconds;
    fields.instance_id = generator->instance_id;
    fields.lcore_id = generator->lcore_id;
    fields.sequence = generator->next_sequence;
    if (!dp_session_id_encode(&fields, session_id)) {
        return false;
    }
    generator->next_sequence++;
    return true;
}
