#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

#include <cmocka.h>

#include "event.h"

static void test_header_and_tlv_roundtrip(void **state)
{
    const uint8_t value[] = {0x41U, 0x42U, 0x43U};
    const struct dp_event_tlv input_tlvs[] = {
        {.field_id = 1U, .length = sizeof(value), .value = value},
        {.field_id = 255U, .length = 0U, .value = NULL},
    };
    uint8_t encoded[64];
    uint8_t header_bytes[DP_EVENT_HEADER_SIZE];
    struct dp_event_tlv output_tlvs[DP_EVENT_MAX_TLVS];
    struct dp_event_header header = {
        .magic = DP_EVENT_MAGIC,
        .version = DP_EVENT_VERSION,
        .type = DP_EVENT_XDR,
        .length = DP_EVENT_HEADER_SIZE,
        .lcore_id = 12U,
        .flags = 3U,
        .tsc = 987654U,
        .session_id = UINT64_C(0x1020304050607080),
    };
    struct dp_event_header decoded_header;
    size_t written;
    size_t decoded_count;

    (void)state;
    assert_int_equal(dp_event_tlvs_encode(encoded, sizeof(encoded), input_tlvs, 2U, &written),
                     DP_EVENT_OK);
    assert_int_equal(written, 11);
    assert_int_equal(dp_event_header_encode(header_bytes, &header), DP_EVENT_OK);
    assert_int_equal(dp_event_header_decode(header_bytes, sizeof(header_bytes), &decoded_header),
                     DP_EVENT_OK);
    assert_int_equal(decoded_header.session_id, header.session_id);
    assert_int_equal(decoded_header.length, header.length);
    assert_int_equal(
        dp_event_tlvs_decode(encoded, written, output_tlvs, DP_EVENT_MAX_TLVS, &decoded_count),
        DP_EVENT_OK);
    assert_int_equal(decoded_count, 2);
    assert_int_equal(output_tlvs[0].field_id, 1);
    assert_int_equal(output_tlvs[0].length, sizeof(value));
    assert_memory_equal(output_tlvs[0].value, value, sizeof(value));
    assert_int_equal(output_tlvs[1].field_id, 255);
}

static void test_event_rejects_truncated_and_oversize(void **state)
{
    const uint8_t truncated[] = {0x01U, 0x00U, 0x04U, 0x00U, 0xaaU};
    uint8_t oversized[DP_EVENT_MAX_BYTES];
    struct dp_event_tlv decoded[DP_EVENT_MAX_TLVS];
    size_t count;

    (void)state;
    assert_int_equal(
        dp_event_tlvs_decode(truncated, sizeof(truncated), decoded, DP_EVENT_MAX_TLVS, &count),
        DP_EVENT_ERR_TRUNCATED);
    assert_int_equal(
        dp_event_tlvs_decode(oversized, sizeof(oversized), decoded, DP_EVENT_MAX_TLVS, &count),
        DP_EVENT_ERR_OVERSIZE);
    assert_int_equal(dp_event_header_decode(oversized, 31U, &(struct dp_event_header){0}),
                     DP_EVENT_ERR_TRUNCATED);
}

static void test_event_spsc_ring(void **state)
{
    struct dp_event_slot slots[2];
    struct dp_event_spsc_ring ring;
    const uint8_t bytes[] = {0x11U};
    struct dp_event_slot event = {.data = bytes, .length = sizeof(bytes)};
    struct dp_event_slot output;

    (void)state;
    assert_true(dp_event_ring_init(&ring, slots, 2U));
    assert_false(dp_event_ring_pop(&ring, &output));
    assert_true(dp_event_ring_push(&ring, &event));
    assert_true(dp_event_ring_push(&ring, &event));
    assert_false(dp_event_ring_push(&ring, &event));
    assert_true(dp_event_ring_pop(&ring, &output));
    assert_ptr_equal(output.data, bytes);
    assert_int_equal(output.length, sizeof(bytes));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_header_and_tlv_roundtrip),
        cmocka_unit_test(test_event_rejects_truncated_and_oversize),
        cmocka_unit_test(test_event_spsc_ring),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
