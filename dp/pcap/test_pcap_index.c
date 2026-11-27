#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <cmocka.h>

#include "pcap_archive.h"

static void test_shard_identity(void **state)
{
    (void)state;
    struct pcap_shard shard;
    assert_true(
        pcap_shard_parse("probe-65535-18446744073709551615-4294967295.pcapng", ".pcapng", &shard));
    assert_int_equal(shard.instance, UINT16_MAX);
    assert_int_equal(shard.opened_ns, UINT64_MAX);
    assert_int_equal(shard.sequence, UINT32_MAX);
    assert_false(
        pcap_shard_parse("probe-65536-18446744073709551615-4294967295.pcapng", ".pcapng", &shard));
    assert_false(pcap_shard_parse("probe-1-18446744073709551616-000001.pcapng", ".pcapng", &shard));
    assert_false(
        pcap_shard_parse("probe-1-00000000000000000001-000001.pcapng.part", ".pcapng", &shard));
    assert_true(pcap_store_id_valid("sensor_1-A"));
    assert_false(pcap_store_id_valid("../sensor"));
}

static void test_index_header(void **state)
{
    (void)state;
    uint8_t data[DP_PCAP_INDEX_HEADER_SIZE] = {
        [8] = 1, [12] = 80, [16] = 7, [20] = 2, [24] = 3, [32] = 1, [40] = 4, [43] = 128};
    struct pcap_index_meta meta;
    memcpy(data, DP_PCAP_INDEX_MAGIC, 8);
    assert_true(pcap_index_decode_header(data, 64 + 80, &meta));
    assert_int_equal(meta.records, 1);
    assert_int_equal(meta.sequence, 7);
    assert_int_equal(meta.instance, 2);
    assert_int_equal(meta.opened_ns, 3);
    assert_int_equal(meta.reason_hint, DP_PCAP_INDEX_REASON_MASK_VALID | 4);
    assert_false(pcap_index_decode_header(data, 64 + 79, &meta));
    assert_false(pcap_index_decode_header(data, 64 + 160, &meta));
    data[8] = 2;
    assert_false(pcap_index_decode_header(data, 64 + 80, &meta));
}

static void test_index_row(void **state)
{
    (void)state;
    uint8_t data[DP_PCAP_INDEX_RECORD_SIZE] = {[16] = 48,
                                               [24] = 36,
                                               [28] = 10,
                                               [64] = 0xbb,
                                               [65] = 1,
                                               [68] = 6,
                                               [71] = DP_PCAP_REASON_ALERT,
                                               [76] = 4};
    struct dp_pcap_index_record row;
    assert_true(pcap_index_decode_row(data, 84, 48, &row));
    assert_int_equal(row.block_len, 36);
    assert_int_equal(row.src_port, 443);
    assert_false(pcap_index_decode_row(data, 83, 0, &row));
    assert_false(pcap_index_decode_row(data, 84, 52, &row));
    data[76] = 11;
    assert_false(pcap_index_decode_row(data, 84, 0, &row));
    memset(data + 16, 0xff, 8);
    assert_false(pcap_index_decode_row(data, UINT64_MAX, 0, &row));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_shard_identity),
        cmocka_unit_test(test_index_header),
        cmocka_unit_test(test_index_row),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
