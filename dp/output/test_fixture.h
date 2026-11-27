#ifndef PROBE_OUTPUT_TEST_FIXTURE_H
#define PROBE_OUTPUT_TEST_FIXTURE_H

#include "gen/xdr_fields.h"
#include "output.h"

#define SAMPLE_SIZE 256U
#define SAMPLE_NS UINT64_C(1700000000123456789)

/* 仅测试用的二进制事件生成器。 / Binary-event producer for tests only. */
static inline uint32_t sample_event(uint8_t data[SAMPLE_SIZE], uint16_t type, uint64_t id,
                                    const struct dp_event_tlv *fields, size_t count)
{
    size_t used;
    if (dp_event_tlvs_encode(data + DP_EVENT_HEADER_SIZE, SAMPLE_SIZE - DP_EVENT_HEADER_SIZE,
                             fields, count, &used) != DP_EVENT_OK) {
        return 0U;
    }
    const struct dp_event_header header = {
        .magic = DP_EVENT_MAGIC,
        .version = DP_EVENT_VERSION,
        .type = type,
        .length = (uint32_t)(DP_EVENT_HEADER_SIZE + used),
        .session_id = id,
    };
    return dp_event_header_encode(data, &header) == DP_EVENT_OK ? header.length : 0U;
}

static inline void sample_le(uint8_t *data, size_t length, uint64_t value)
{
    for (size_t i = 0; i < length; i++) {
        data[i] = (uint8_t)(value >> (8U * i));
    }
}

static inline uint32_t sample_session(uint8_t data[SAMPLE_SIZE], uint64_t id, uint32_t bytes)
{
    uint8_t time[8], length[8];
    sample_le(time, sizeof(time), SAMPLE_NS);
    sample_le(length, sizeof(length), bytes);
    const struct dp_event_tlv fields[] = {
        {DP_XDR_SESSION_FIELD_DEVICE_ID, 4U, (const uint8_t *)"test"},
        {DP_XDR_SESSION_FIELD_LINK_TAG, 3U, (const uint8_t *)"lan"},
        {DP_XDR_SESSION_FIELD_TS, sizeof(time), time},
        {DP_XDR_SESSION_FIELD_UP_BYTES, sizeof(length), length},
    };
    return sample_event(data, DP_EVENT_SESSION, id, fields, sizeof(fields) / sizeof(fields[0]));
}

struct sample_queue {
    struct dp_output_queue queue;
    struct dp_event_slot ready[8], recycle[8];
    uint8_t arena[8U * SAMPLE_SIZE];
};

static inline bool sample_queue_init(struct sample_queue *f)
{
    return dp_output_queue_init(&f->queue, f->ready, f->recycle, f->arena, sizeof(f->arena), 8U,
                                SAMPLE_SIZE);
}

#endif
