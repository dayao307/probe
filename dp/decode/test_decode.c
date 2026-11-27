#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include <cmocka.h>
#include <rte_byteorder.h>

#include "test_mbuf.h"

static void ipv4(uint8_t *frame, uint16_t length, uint8_t proto)
{
    frame[12] = 8U;
    frame[13] = 0U;
    frame[14] = 0x45U;
    frame[16] = (uint8_t)(length >> 8);
    frame[17] = (uint8_t)length;
    frame[23] = proto;
    frame[26] = 192U;
    frame[30] = 198U;
}

static void test_bounds(void **state)
{
    (void)state;
    uint8_t frame[54] = {0};
    ipv4(frame, 40U, 6U);
    frame[46] = 0x50U;
    struct rte_mbuf mbuf;
    struct pkt_meta meta = {
        .timestamp_tsc = 10U, .port_id = 7U, .flags = PKT_META_F_PCAP_CANDIDATE};
    for (uint16_t length = 0U; length < sizeof(frame); ++length) {
        decode_test_mbuf(&mbuf, frame, length);
        assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_TRUNCATED);
        assert_true(meta.flags & PKT_META_F_TRUNCATED);
    }
    decode_test_mbuf(&mbuf, frame, sizeof(frame));
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.flags, PKT_META_F_PCAP_CANDIDATE);
    assert_int_equal(meta.offsets.outer_l3, 14U);
    assert_int_equal(meta.offsets.outer_l4, 34U);
    assert_int_equal(meta.payload_offset, sizeof(frame));
    assert_int_equal(meta.payload_length, 0U);
    assert_int_equal(meta.timestamp_tsc, 10U);
    assert_int_equal(meta.port_id, 7U);
    frame[46] = 0x40U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_L4);
    frame[46] = 0xf0U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_L4);
    frame[14] = 0x44U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV4);
    frame[14] = 0x4fU;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV4);
    mbuf.nb_segs = DP_DECODE_MAX_SEGS + 1U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_LIMIT);
    mbuf.nb_segs = 1U;
    mbuf.data_off = 1U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_TRUNCATED);
    mbuf.data_off = 0U;
    mbuf.next = &mbuf;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_TRUNCATED);
    assert_int_equal(dp_decode_packet(NULL, &meta, NULL), DP_DECODE_DROP_TRUNCATED);
    assert_int_equal(dp_decode_packet(&mbuf, NULL, NULL), DP_DECODE_DROP_L2);
}

static void test_scatter_and_symmetric_hash(void **state)
{
    (void)state;
    uint8_t frame[50] = {0};
    ipv4(frame, 35U, 17U);
    frame[14] = 0x46U;
    frame[38] = 0x12U;
    frame[39] = 0x34U;
    frame[41] = 0x35U;
    frame[43] = 10U;
    struct pkt_meta meta = {0};
    struct rte_mbuf first, last;
    uint32_t hash = 0U;
    for (uint16_t split = 0U; split <= sizeof(frame); ++split) {
        decode_test_mbuf(&first, frame, split);
        decode_test_mbuf(&last, frame + split, sizeof(frame) - split);
        first.next = &last;
        first.nb_segs = 2U;
        first.pkt_len = sizeof(frame);
        assert_int_equal(dp_decode_packet(&first, &meta, NULL), DP_DECODE_OK);
        assert_int_equal(rte_be_to_cpu_16(meta.key.src_port), 0x1234U);
        assert_int_equal(rte_be_to_cpu_16(meta.key.dst_port), 53U);
        assert_int_equal(meta.offsets.outer_l4, 38U);
        assert_int_equal(meta.payload_offset, 46U);
        assert_int_equal(meta.payload_length, 2U);
        if (split == 0U) {
            hash = meta.symmetric_hash;
        } else {
            assert_int_equal(meta.symmetric_hash, hash);
        }
    }
    frame[26] = 198U;
    frame[30] = 192U;
    frame[38] = 0U;
    frame[39] = 53U;
    frame[40] = 0x12U;
    frame[41] = 0x34U;
    assert_int_equal(dp_decode_packet(&first, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.symmetric_hash, hash);
    frame[43] = 7U;
    assert_int_equal(dp_decode_packet(&first, &meta, NULL), DP_DECODE_DROP_L4);
    frame[43] = 12U;
    assert_int_equal(dp_decode_packet(&first, &meta, NULL), DP_DECODE_DROP_L4);
}

static void test_l2_limits(void **state)
{
    (void)state;
    uint8_t frame[54] = {0};
    struct rte_mbuf mbuf;
    struct pkt_meta meta = {0};
    struct dp_decode_l2 l2;
    decode_test_mbuf(&mbuf, frame, sizeof(frame));
    for (unsigned i = 0U; i < 9U; ++i) {
        frame[12U + 4U * i] = 0x81U;
        frame[15U + 4U * i] = (uint8_t)i;
    }
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_DROP_LIMIT);
    assert_int_equal(l2.vlan_count, DP_DECODE_MAX_VLANS);
    frame[44] = 0x08U;
    frame[45] = 6U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_OK);
    assert_int_equal(l2.vlan_id[7], 7U);
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x88U;
    frame[13] = 0x48U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_DROP_LIMIT);
    frame[44] = 1U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_OK);
    assert_int_equal(l2.mpls_count, DP_DECODE_MAX_MPLS);
    frame[13] = 0x64U;
    frame[14] = 0x11U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_DROP_L2);
    frame[17] = 1U;
    frame[19] = 41U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_DROP_TRUNCATED);
    frame[19] = 1U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_DROP_L2);
    frame[13] = 0x63U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_OK);
    assert_int_equal(meta.payload_length, 1U);
    frame[12] = 5U;
    frame[13] = 0xddU;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, &l2), DP_DECODE_DROP_L2);
}

static void test_pppoe_compressed_protocol(void **state)
{
    (void)state;
    uint8_t frame[61] = {[12] = 0x88U, [13] = 0x64U, [14] = 0x11U, [17] = 1U};
    struct rte_mbuf mbuf;
    struct pkt_meta meta = {0};

    frame[19] = 21U;
    frame[20] = 0x21U;
    frame[21] = 0x45U;
    frame[24] = 20U;
    decode_test_mbuf(&mbuf, frame, sizeof(frame));
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.key.ip_version, 4U);
    assert_int_equal(meta.offsets.outer_l3, 21U);
    assert_int_equal(meta.payload_offset, 41U);

    memset(frame + 21U, 0, sizeof(frame) - 21U);
    frame[19] = 41U;
    frame[20] = 0x57U;
    frame[21] = 0x60U;
    frame[27] = 59U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.key.ip_version, 6U);
    assert_int_equal(meta.offsets.outer_l3, 21U);
    assert_int_equal(meta.payload_offset, 61U);

    frame[19] = 1U;
    frame[20] = 0x23U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.key.ip_version, 0U);
    assert_int_equal(meta.payload_offset, 21U);
    assert_int_equal(meta.payload_length, 0U);
    frame[20] = 0x22U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_L2);
}

static void test_ipv6_extensions(void **state)
{
    (void)state;
    uint8_t frame[54U + 17U * 8U] = {0};
    frame[12] = 0x86U;
    frame[13] = 0xddU;
    frame[14] = 0x60U;
    frame[19] = 17U * 8U;
    frame[20] = 60U;
    for (unsigned i = 0U; i < 17U; ++i) {
        frame[54U + i * 8U] = 60U;
    }
    struct rte_mbuf mbuf;
    struct pkt_meta meta = {0};
    decode_test_mbuf(&mbuf, frame, sizeof(frame));
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_LIMIT);
    frame[54] = 0U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV6);
    frame[54] = 59U;
    frame[56] = 2U;
    frame[57] = 5U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV6);
    frame[57] = 4U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.payload_length, 0U);
    frame[20] = 51U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV6);
    frame[55] = 2U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.payload_offset, 70U);
    frame[19] = 0U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV6);
    frame[20] = 59U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.payload_offset, 54U);
}

static void test_icmp_common_header(void **state)
{
    (void)state;
    uint8_t frame[60] = {0};
    struct rte_mbuf mbuf;
    struct pkt_meta meta = {0};
    decode_test_mbuf(&mbuf, frame, sizeof(frame));

    ipv4(frame, 24U, 1U);
    frame[34] = 253U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.key.l4_proto, 1U);
    assert_int_equal(meta.offsets.outer_l4, 34U);
    assert_int_equal(meta.payload_offset, 38U);
    assert_int_equal(meta.payload_length, 0U);
    frame[17] = 23U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_L4);

    memset(frame, 0, sizeof(frame));
    frame[12] = 0x86U;
    frame[13] = 0xddU;
    frame[14] = 0x60U;
    frame[19] = 6U;
    frame[20] = 58U;
    frame[54] = 155U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_int_equal(meta.key.l4_proto, 58U);
    assert_int_equal(meta.offsets.outer_l4, 54U);
    assert_int_equal(meta.payload_offset, 58U);
    assert_int_equal(meta.payload_length, 2U);
    frame[19] = 3U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_L4);
}

static void test_icmp_echo_length(void **state)
{
    (void)state;
    uint8_t v4[42] = {0};
    uint8_t v6[62] = {[12] = 0x86U, [13] = 0xddU, [14] = 0x60U, [20] = 58U};
    struct decode_test_packet v4_pkt = {0}, v6_pkt = {0};
    struct rte_mbuf *packets[] = {&v4_pkt.mbuf, &v6_pkt.mbuf};
    uint8_t next[2];
    struct dp_decode_worker worker;
    struct dp_stage_ctx ctx = {.user_data = &worker};
    ipv4(v4, 28U, 1U);
    decode_test_mbuf(&v4_pkt.mbuf, v4, sizeof(v4));
    decode_test_mbuf(&v6_pkt.mbuf, v6, sizeof(v6));
    assert_true(dp_decode_worker_init(&worker, NULL, 0U, 0U, 0U, false));

    for (unsigned reply = 0U; reply < 2U; ++reply) {
        v4[34] = reply ? 0U : 8U;
        v6[54] = reply ? 129U : 128U;
        for (uint8_t size = 4U; size < 8U; ++size) {
            v4[17] = 20U + size;
            v6[19] = size;
            assert_int_equal(dp_decode_stage.process(&ctx, packets, 2U, next), 2U);
            assert_int_equal(next[0], DP_NEXT_DROP);
            assert_int_equal(next[1], DP_NEXT_DROP);
            assert_int_equal(v4_pkt.meta.drop_reason, DP_DECODE_DROP_L4);
            assert_int_equal(v6_pkt.meta.drop_reason, DP_DECODE_DROP_L4);
        }
        v4[17] = 28U;
        v6[19] = 8U;
        assert_int_equal(dp_decode_stage.process(&ctx, packets, 2U, next), 2U);
        assert_int_equal(next[0], DP_NEXT_CONTINUE);
        assert_int_equal(next[1], DP_NEXT_CONTINUE);
        assert_int_equal(v4_pkt.meta.payload_length, 4U);
        assert_int_equal(v6_pkt.meta.payload_length, 4U);
    }
    assert_int_equal(worker.counters.dropped[DP_DECODE_DROP_L4], 16U);
}

static void test_fragments(void **state)
{
    (void)state;
    uint8_t frame[70] = {0};
    struct rte_mbuf mbuf;
    struct pkt_meta meta = {0};
    decode_test_mbuf(&mbuf, frame, sizeof(frame));
    ipv4(frame, 28U, 17U);
    frame[20] = 0x20U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_true(meta.flags & PKT_META_F_FRAGMENT);
    assert_int_equal(meta.offsets.outer_l4, 0U);
    assert_int_equal(meta.payload_offset, 34U);
    assert_int_equal(meta.payload_length, 8U);
    frame[21] = 1U;
    frame[17] = 27U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV4);
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x86U;
    frame[13] = 0xddU;
    frame[14] = 0x60U;
    frame[19] = 16U;
    frame[20] = 44U;
    frame[54] = 17U;
    frame[57] = 9U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_true(meta.flags & PKT_META_F_FRAGMENT);
    assert_int_equal(meta.payload_offset, 62U);
    assert_int_equal(meta.payload_length, 8U);
    frame[19] = 15U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_DROP_IPV6);
    frame[19] = 16U;
    frame[57] = 0U;
    frame[67] = 8U;
    assert_int_equal(dp_decode_packet(&mbuf, &meta, NULL), DP_DECODE_OK);
    assert_false(meta.flags & PKT_META_F_FRAGMENT);
    assert_int_equal(meta.offsets.outer_l4, 62U);
}

static void test_stage_checksum(void **state)
{
    (void)state;
    struct dp_decode_worker worker;
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct decode_test_packet pkt = {0};
    uint8_t frame[42] = {0};
    struct rte_mbuf *packets[] = {&pkt.mbuf};
    struct dp_stage_run_result result;
    ipv4(frame, 28U, 17U);
    frame[39] = 8U;
    decode_test_mbuf(&pkt.mbuf, frame, sizeof(frame));
    assert_true(dp_decode_worker_init(&worker, NULL, 0U, 0U, 0U, false));
    pkt.mbuf.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_BAD | RTE_MBUF_F_RX_L4_CKSUM_NONE;
    assert_int_equal(dp_stage_run_rtc(&ctx, &dp_decode_stage, 1U, packets, 1U, &result),
                     DP_STAGE_OK);
    assert_int_equal(result.completed, 1U);
    assert_true(pkt.meta.flags & PKT_META_F_CKSUM_ERROR);
    assert_int_equal(worker.counters.checksum_errors, 1U);
    assert_true(dp_decode_worker_init(&worker, NULL, 0U, 0U, 0U, true));
    pkt.mbuf.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_NONE | RTE_MBUF_F_RX_L4_CKSUM_BAD;
    assert_int_equal(dp_stage_run_rtc(&ctx, &dp_decode_stage, 1U, packets, 1U, &result),
                     DP_STAGE_OK);
    assert_int_equal(result.dropped, 1U);
    assert_int_equal(pkt.meta.drop_reason, DP_DECODE_DROP_CHECKSUM);
    assert_int_equal(worker.counters.dropped[DP_DECODE_DROP_CHECKSUM], 1U);
    pkt.mbuf.ol_flags = RTE_MBUF_F_RX_IP_CKSUM_NONE | RTE_MBUF_F_RX_L4_CKSUM_NONE;
    assert_int_equal(dp_stage_run_rtc(&ctx, &dp_decode_stage, 1U, packets, 1U, &result),
                     DP_STAGE_OK);
    assert_int_equal(result.completed, 1U);
    assert_false(pkt.meta.flags & PKT_META_F_CKSUM_ERROR);
    frame[39] = 7U;
    assert_int_equal(dp_stage_run_rtc(&ctx, &dp_decode_stage, 1U, packets, 1U, &result),
                     DP_STAGE_OK);
    assert_int_equal(result.dropped, 1U);
    assert_int_equal(worker.counters.dropped[DP_DECODE_DROP_L4], 1U);
}

static void test_dedup(void **state)
{
    (void)state;
    struct dp_decode_worker worker, independent;
    struct dp_decode_dedup_entry entries[4], other[4];
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct decode_test_packet pkt = {0};
    struct rte_mbuf *packets[] = {&pkt.mbuf};
    uint8_t next[1];
    uint8_t frame[43] = {0};
    ipv4(frame, 29U, 17U);
    frame[39] = 9U;
    assert_false(dp_decode_worker_init(&worker, entries, 3U, 10U, 1000U, false));
    assert_false(dp_decode_worker_init(&worker, entries, 4U, 101U, 1000U, false));
    assert_false(dp_decode_worker_init(&worker, entries, 4U, 10U, 999U, false));
    assert_true(dp_decode_worker_init(&worker, entries, 4U, 10U, 1000U, false));
    assert_true(dp_decode_worker_init(&independent, other, 4U, 10U, 1000U, false));
    decode_test_mbuf(&pkt.mbuf, frame, sizeof(frame));
    pkt.meta.timestamp_tsc = UINT64_MAX - 3U;
    assert_int_equal(dp_decode_stage.process(&ctx, packets, 1U, next), 1U);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    pkt.meta.timestamp_tsc = 6U;
    pkt.meta.port_id = 3U;
    assert_int_equal(dp_decode_stage.process(&ctx, packets, 1U, next), 1U);
    assert_int_equal(next[0], DP_NEXT_DROP);
    assert_true(pkt.meta.flags & PKT_META_F_DUPLICATE);
    assert_int_equal(pkt.meta.drop_reason, DP_DECODE_DROP_DUPLICATE);
    assert_int_equal(worker.counters.dropped[DP_DECODE_DROP_DUPLICATE], 1U);
    ctx.user_data = &independent;
    assert_int_equal(dp_decode_stage.process(&ctx, packets, 1U, next), 1U);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    ctx.user_data = &worker;
    pkt.meta.timestamp_tsc = 7U;
    assert_int_equal(dp_decode_stage.process(&ctx, packets, 1U, next), 1U);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    for (unsigned i = 1U; i <= 4U; ++i) {
        frame[42] = (uint8_t)i;
        assert_int_equal(dp_decode_stage.process(&ctx, packets, 1U, next), 1U);
        assert_int_equal(next[0], DP_NEXT_CONTINUE);
    }
    assert_int_equal(worker.counters.dedup_evictions, 1U);
    assert_int_equal(dp_decode_stage.process(&ctx, packets, DP_MAX_BURST + 1U, next), 0U);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_bounds),
        cmocka_unit_test(test_scatter_and_symmetric_hash),
        cmocka_unit_test(test_l2_limits),
        cmocka_unit_test(test_ipv6_extensions),
        cmocka_unit_test(test_fragments),
        cmocka_unit_test(test_stage_checksum),
        cmocka_unit_test(test_dedup),
        cmocka_unit_test(test_pppoe_compressed_protocol),
        cmocka_unit_test(test_icmp_common_header),
        cmocka_unit_test(test_icmp_echo_length),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
