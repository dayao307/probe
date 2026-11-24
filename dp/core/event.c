#include "event.h"

#include <string.h>

static void write_u16_le(uint8_t *output, uint16_t value)
{
    output[0] = (uint8_t)value;
    output[1] = (uint8_t)(value >> 8U);
}

static void write_u32_le(uint8_t *output, uint32_t value)
{
    output[0] = (uint8_t)value;
    output[1] = (uint8_t)(value >> 8U);
    output[2] = (uint8_t)(value >> 16U);
    output[3] = (uint8_t)(value >> 24U);
}

static void write_u64_le(uint8_t *output, uint64_t value)
{
    size_t i;

    for (i = 0U; i < 8U; i++) {
        output[i] = (uint8_t)(value >> (i * 8U));
    }
}

static uint16_t read_u16_le(const uint8_t *input)
{
    return (uint16_t)((uint16_t)input[0] | ((uint16_t)input[1] << 8U));
}

static uint32_t read_u32_le(const uint8_t *input)
{
    return (uint32_t)input[0] | ((uint32_t)input[1] << 8U) | ((uint32_t)input[2] << 16U) |
           ((uint32_t)input[3] << 24U);
}

static uint64_t read_u64_le(const uint8_t *input)
{
    uint64_t value = 0U;
    size_t i;

    for (i = 0U; i < 8U; i++) {
        value |= (uint64_t)input[i] << (i * 8U);
    }
    return value;
}

static bool valid_event_type(uint16_t type)
{
    return type >= DP_EVENT_SESSION && type <= DP_EVENT_STAT;
}

enum dp_event_status dp_event_header_encode(uint8_t output[DP_EVENT_HEADER_SIZE],
                                            const struct dp_event_header *header)
{
    if (output == NULL || header == NULL) {
        return DP_EVENT_ERR_ARGUMENT;
    }
    if (header->magic != DP_EVENT_MAGIC || header->version != DP_EVENT_VERSION ||
        !valid_event_type(header->type) || header->length < DP_EVENT_HEADER_SIZE ||
        header->length > DP_EVENT_MAX_BYTES) {
        return DP_EVENT_ERR_FORMAT;
    }
    write_u32_le(output, header->magic);
    write_u16_le(output + 4U, header->version);
    write_u16_le(output + 6U, header->type);
    write_u32_le(output + 8U, header->length);
    write_u16_le(output + 12U, header->lcore_id);
    write_u16_le(output + 14U, header->flags);
    write_u64_le(output + 16U, header->tsc);
    write_u64_le(output + 24U, header->session_id);
    return DP_EVENT_OK;
}

enum dp_event_status dp_event_header_decode(const uint8_t *input, size_t input_length,
                                            struct dp_event_header *header)
{
    if (input == NULL || header == NULL) {
        return DP_EVENT_ERR_ARGUMENT;
    }
    if (input_length < DP_EVENT_HEADER_SIZE) {
        return DP_EVENT_ERR_TRUNCATED;
    }
    if (input_length > DP_EVENT_MAX_BYTES) {
        return DP_EVENT_ERR_OVERSIZE;
    }
    header->magic = read_u32_le(input);
    header->version = read_u16_le(input + 4U);
    header->type = read_u16_le(input + 6U);
    header->length = read_u32_le(input + 8U);
    header->lcore_id = read_u16_le(input + 12U);
    header->flags = read_u16_le(input + 14U);
    header->tsc = read_u64_le(input + 16U);
    header->session_id = read_u64_le(input + 24U);
    if (header->magic != DP_EVENT_MAGIC || header->version != DP_EVENT_VERSION ||
        !valid_event_type(header->type) || header->length < DP_EVENT_HEADER_SIZE ||
        header->length > DP_EVENT_MAX_BYTES) {
        return DP_EVENT_ERR_FORMAT;
    }
    if (header->length > input_length) {
        return DP_EVENT_ERR_TRUNCATED;
    }
    if (header->length != input_length) {
        return DP_EVENT_ERR_FORMAT;
    }
    return DP_EVENT_OK;
}

enum dp_event_status dp_event_tlvs_encode(uint8_t *output, size_t output_capacity,
                                          const struct dp_event_tlv *tlvs, size_t tlv_count,
                                          size_t *written)
{
    size_t total = 0U;
    size_t i;
    size_t cursor = 0U;

    if (written != NULL) {
        *written = 0U;
    }
    if (written == NULL || (tlvs == NULL && tlv_count != 0U) ||
        (output == NULL && (output_capacity != 0U || tlv_count != 0U))) {
        return DP_EVENT_ERR_ARGUMENT;
    }
    if (tlv_count > DP_EVENT_MAX_TLVS) {
        return DP_EVENT_ERR_CAPACITY;
    }
    for (i = 0U; i < tlv_count; i++) {
        if (tlvs[i].length > 0U && tlvs[i].value == NULL) {
            return DP_EVENT_ERR_ARGUMENT;
        }
        total += 4U + tlvs[i].length;
        if (total > DP_EVENT_MAX_BYTES - DP_EVENT_HEADER_SIZE) {
            return DP_EVENT_ERR_OVERSIZE;
        }
    }
    if (total > output_capacity) {
        return DP_EVENT_ERR_NO_SPACE;
    }
    for (i = 0U; i < tlv_count; i++) {
        write_u16_le(output + cursor, tlvs[i].field_id);
        write_u16_le(output + cursor + 2U, tlvs[i].length);
        cursor += 4U;
        if (tlvs[i].length > 0U) {
            memcpy(output + cursor, tlvs[i].value, tlvs[i].length);
            cursor += tlvs[i].length;
        }
    }
    *written = total;
    return DP_EVENT_OK;
}

enum dp_event_status dp_event_tlvs_decode(const uint8_t *input, size_t input_length,
                                          struct dp_event_tlv *tlvs, size_t tlv_capacity,
                                          size_t *tlv_count)
{
    size_t cursor = 0U;
    size_t count = 0U;

    if (tlv_count != NULL) {
        *tlv_count = 0U;
    }
    if (tlv_count == NULL || (input == NULL && input_length != 0U) ||
        (tlvs == NULL && tlv_capacity != 0U)) {
        return DP_EVENT_ERR_ARGUMENT;
    }
    if (input_length > DP_EVENT_MAX_BYTES - DP_EVENT_HEADER_SIZE) {
        return DP_EVENT_ERR_OVERSIZE;
    }
    while (cursor < input_length) {
        uint16_t field_id;
        uint16_t value_length;

        if (input_length - cursor < 4U) {
            return DP_EVENT_ERR_TRUNCATED;
        }
        if (count >= DP_EVENT_MAX_TLVS || count >= tlv_capacity) {
            return DP_EVENT_ERR_CAPACITY;
        }
        field_id = read_u16_le(input + cursor);
        value_length = read_u16_le(input + cursor + 2U);
        cursor += 4U;
        if ((size_t)value_length > input_length - cursor) {
            return DP_EVENT_ERR_TRUNCATED;
        }
        tlvs[count].field_id = field_id;
        tlvs[count].length = value_length;
        tlvs[count].value = input + cursor;
        cursor += value_length;
        count++;
    }
    *tlv_count = count;
    return DP_EVENT_OK;
}

bool dp_event_ring_init(struct dp_event_spsc_ring *ring, struct dp_event_slot *slots,
                        uint32_t capacity)
{
    if (ring == NULL || slots == NULL || capacity < 2U || capacity > DP_EVENT_RING_MAX_CAPACITY ||
        (capacity & (capacity - 1U)) != 0U) {
        return false;
    }
    ring->slots = slots;
    ring->capacity = capacity;
    ring->mask = capacity - 1U;
    atomic_init(&ring->head, 0U);
    atomic_init(&ring->tail, 0U);
    return true;
}

bool dp_event_ring_push(struct dp_event_spsc_ring *ring, const struct dp_event_slot *event)
{
    uint32_t head;
    uint32_t tail;

    if (ring == NULL || event == NULL || ring->slots == NULL ||
        event->length > DP_EVENT_MAX_BYTES || (event->data == NULL && event->length != 0U)) {
        return false;
    }
    head = atomic_load_explicit(&ring->head, memory_order_relaxed);
    tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    if ((uint32_t)(head - tail) >= ring->capacity) {
        return false;
    }
    ring->slots[head & ring->mask] = *event;
    atomic_store_explicit(&ring->head, head + 1U, memory_order_release);
    return true;
}

bool dp_event_ring_pop(struct dp_event_spsc_ring *ring, struct dp_event_slot *event)
{
    uint32_t head;
    uint32_t tail;

    if (ring == NULL || event == NULL || ring->slots == NULL) {
        return false;
    }
    tail = atomic_load_explicit(&ring->tail, memory_order_relaxed);
    head = atomic_load_explicit(&ring->head, memory_order_acquire);
    if (tail == head) {
        return false;
    }
    *event = ring->slots[tail & ring->mask];
    atomic_store_explicit(&ring->tail, tail + 1U, memory_order_release);
    return true;
}
