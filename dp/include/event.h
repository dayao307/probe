#ifndef PROBE_EVENT_H
#define PROBE_EVENT_H

#include <stdbool.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define DP_EVENT_MAGIC UINT32_C(0x50524245)
#define DP_EVENT_VERSION 1U
#define DP_EVENT_HEADER_SIZE 32U
#define DP_EVENT_MAX_BYTES (64U * 1024U)
#define DP_EVENT_MAX_TLVS 256U
#define DP_EVENT_PUBLIC_FIELD_MAX 255U
#define DP_EVENT_RING_MAX_CAPACITY 4096U

enum dp_event_type {
    DP_EVENT_SESSION = 1,
    DP_EVENT_XDR,
    DP_EVENT_ALERT,
    DP_EVENT_FILE,
    DP_EVENT_STAT,
};

enum dp_event_status {
    DP_EVENT_OK = 0,
    DP_EVENT_ERR_ARGUMENT,
    DP_EVENT_ERR_TRUNCATED,
    DP_EVENT_ERR_OVERSIZE,
    DP_EVENT_ERR_CAPACITY,
    DP_EVENT_ERR_FORMAT,
    DP_EVENT_ERR_NO_SPACE,
};

struct dp_event_header {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t length;
    uint16_t lcore_id;
    uint16_t flags;
    uint64_t tsc;
    uint64_t session_id;
};

struct dp_event_tlv {
    uint16_t field_id;
    uint16_t length;
    const uint8_t *value;
};

struct dp_event_slot {
    const uint8_t *data;
    uint32_t length;
};

struct dp_event_spsc_ring {
    struct dp_event_slot *slots;
    uint32_t capacity;
    uint32_t mask;
    _Atomic uint32_t head;
    _Atomic uint32_t tail;
};

_Static_assert(sizeof(struct dp_event_header) == DP_EVENT_HEADER_SIZE,
               "event header must be 32 bytes");

enum dp_event_status dp_event_header_encode(uint8_t output[DP_EVENT_HEADER_SIZE],
                                            const struct dp_event_header *header);
enum dp_event_status dp_event_header_decode(const uint8_t *input, size_t input_length,
                                            struct dp_event_header *header);
enum dp_event_status dp_event_tlvs_encode(uint8_t *output, size_t output_capacity,
                                          const struct dp_event_tlv *tlvs, size_t tlv_count,
                                          size_t *written);
enum dp_event_status dp_event_tlvs_decode(const uint8_t *input, size_t input_length,
                                          struct dp_event_tlv *tlvs, size_t tlv_capacity,
                                          size_t *tlv_count);
bool dp_event_ring_init(struct dp_event_spsc_ring *ring, struct dp_event_slot *slots,
                        uint32_t capacity);
bool dp_event_ring_push(struct dp_event_spsc_ring *ring, const struct dp_event_slot *event);
bool dp_event_ring_pop(struct dp_event_spsc_ring *ring, struct dp_event_slot *event);

#endif
