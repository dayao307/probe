/* author : devin_ai */
#define _GNU_SOURCE
#include "basic_test.h"

#include <setjmp.h>
#include <stdarg.h>
#include <string.h>
#include <cmocka.h>

#include "basic.h"
#include "event.h"
#include "flow.h"
#include "gen/xdr_fields.h"
#include "pkt_meta.h"

struct result {
    struct basic_record last;
    unsigned count;
};

static void save(void *arg, const struct basic_record *r)
{
    struct result *out = arg;
    out->last = *r;
    ++out->count;
}

static struct basic_input start(struct result *out, uint16_t text_max)
{
    struct basic_config cfg;
    assert_true(basic_config_default(&cfg, 1000U));
    cfg.buckets = 1U;
    cfg.field_max[BASIC_HOSTNAME] = text_max;
    cfg.emit = save;
    cfg.arg = out;
    struct basic_input in = {.worker = basic_worker_create(&cfg),
                             .tsc = 100U,
                             .session_id = 1U,
                             .addr_len = 4U,
                             .src = {192U, 0U, 2U, 1U},
                             .dst = {192U, 0U, 2U, 2U}};
    assert_non_null(in.worker);
    return in;
}

static void reverse(struct basic_input *in)
{
    uint8_t addr[16];
    memcpy(addr, in->src, sizeof(addr));
    memcpy(in->src, in->dst, sizeof(in->src));
    memcpy(in->dst, addr, sizeof(in->dst));
    const uint16_t port = in->src_port;
    in->src_port = in->dst_port;
    in->dst_port = port;
}

static void dhcp(void **unused)
{
    (void)unused;
    struct result out = {0};
    struct basic_input in = start(&out, 3U);
    in.l4 = 17U;
    uint8_t p[262] = {[0] = 1, [1] = 1, [2] = 6, [7] = 5, [28] = 2, [33] = 9, [236] = 0x63,
                      0x82,    0x53,    0x63,    53,      1,        3,        12,
                      4,       'h',     'o',     's',     't',      60,       2,
                      'p',     'c',     255};
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 253U), PROTO_PARSE_REJECT);
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 254U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 0);
    p[0] = 2U;
    p[242] = 5U;
    p[16] = 203U;
    p[19] = 8U;
    p[243] = 51U;
    p[244] = 4U;
    memset(p + 245U, 0, 4U);
    p[248] = 64U;
    p[249] = 255U;
    reverse(&in);
    in.tsc = 123U;
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 250U), PROTO_PARSE_OK);
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 250U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.last.resp_time_ms, 23U);
    assert_true(out.last.has_ip);
    assert_int_equal(out.last.ip[3], 8U);
    assert_int_equal(out.last.lease, 64U);
    assert_true(out.last.text[BASIC_HOSTNAME].truncated);
    assert_memory_equal(out.last.text[BASIC_HOSTNAME].bytes, "hos", 3U);
    assert_memory_equal(out.last.text[BASIC_VENDOR_CLASS].bytes, "pc", 2U);
    uint8_t event[2048];
    assert_true(basic_record_event(&out.last, in.tsc, 0U, event, sizeof(event)) > 0U);
    assert_int_equal(basic_record_event(&out.last, in.tsc, 0U, event, 1U), 0U);
    reverse(&in);
    p[0] = 1U;
    p[7] = 6U;
    p[242] = 8U;
    p[243] = 255U;
    memset(p + 16U, 0, 4U);
    memcpy(p + 12U, in.src, 4U);
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 244U), PROTO_PARSE_OK);
    reverse(&in);
    p[0] = 2U;
    p[242] = 5U;
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 244U), PROTO_PARSE_OK);
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 244U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1U);
    reverse(&in);
    p[0] = 1U;
    p[7] = 7U;
    p[242] = 3U;
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 244U), PROTO_PARSE_OK);
    reverse(&in);
    memset(in.dst, 255, 4U);
    p[0] = 2U;
    p[242] = 6U;
    assert_int_equal(basic_feed(&in, BASIC_DHCP, p, 244U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 2U);
    const uint8_t client[] = {192U, 0U, 2U, 1U};
    assert_memory_equal(out.last.src, client, sizeof(client));
    basic_worker_destroy(in.worker);
}

static void ordered_dhcp(void **unused)
{
    (void)unused;
    struct result out = {0};
    struct basic_input in = start(&out, BASIC_TEXT);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("ordered-dhcp", 63, 0, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert_non_null(pool);
    struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
    assert_non_null(packet);
    const uint16_t length = 14U + 244U;
    uint8_t *data = (uint8_t *)rte_pktmbuf_append(packet, length);
    assert_non_null(data);
    memset(data, 0, length);
    data[12] = 8U;
    uint8_t *p = data + 14U;
    p[0] = 1U;
    p[1] = 1U;
    p[2] = 6U;
    p[7] = 1U;
    p[28] = 2U;
    memcpy(p + 236U, (const uint8_t[]){0x63, 0x82, 0x53, 0x63, 53, 1, 3, 255}, 8U);
    struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
    pkt_meta_init(meta);
    meta->key.ip_version = 4U;
    meta->key.l4_proto = 17U;
    meta->key.src_port = rte_cpu_to_be_16(68U);
    meta->key.dst_port = rte_cpu_to_be_16(67U);
    memcpy(&meta->key.address.ipv4.src, in.src, 4U);
    meta->payload_offset = 14U;
    meta->payload_length = 244U;
    meta->timestamp_tsc = 100U;
    struct dp_flow request, reply;
    dp_flow_init(&request, 0U, 1U);
    dp_flow_init(&reply, 0U, 2U);
    meta->flow = &request;
    for (uint8_t i = 1U; i <= 5U; i++) {
        p[33] = i;
        basic_dhcp_commit(in.worker, packet);
    }
    assert_int_equal(basic_worker_stats(in.worker)->dhcp_full, 1U);
    assert_int_equal(out.count, 0U);

    meta->flow = &reply;
    meta->key.src_port = rte_cpu_to_be_16(67U);
    meta->key.dst_port = rte_cpu_to_be_16(68U);
    meta->key.address.ipv4.dst = UINT32_MAX;
    meta->timestamp_tsc = 101U;
    p[0] = 2U;
    p[33] = 1U;
    p[242] = 6U;
    struct dp_stage_ctx stage = {.user_data = in.worker};
    uint8_t next;
    assert_int_equal(basic_stage_without_dhcp.process(&stage, &packet, 1U, &next), 1U);
    assert_int_equal(out.count, 0U);
    basic_dhcp_commit(in.worker, packet);
    basic_dhcp_commit(in.worker, packet);
    assert_int_equal(out.count, 1U);
    assert_int_equal(out.last.session_id, 2U);
    assert_memory_equal(out.last.src, in.src, 4U);
    assert_int_equal(out.last.txn_seq, 1U);

    rte_pktmbuf_free(packet);
    rte_mempool_free(pool);
    basic_worker_destroy(in.worker);
}

static void arp(void **unused)
{
    (void)unused;
    struct result out = {0};
    struct basic_input in = start(&out, 256U);
    uint8_t p[] = {0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0,   0, 0, 1,
                   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1};
    assert_int_equal(basic_feed(&in, BASIC_ARP, p, sizeof(p) - 1U), PROTO_PARSE_REJECT);
    assert_int_equal(basic_feed(&in, BASIC_ARP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 0);
    memcpy(p + 14U, p + 24U, 4U);
    assert_int_equal(basic_feed(&in, BASIC_ARP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(basic_feed(&in, BASIC_ARP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1);
    p[13] = 3U;
    assert_int_equal(basic_feed(&in, BASIC_ARP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 2);
    assert_true(out.last.has_prev_mac);
    assert_int_equal(out.last.prev_mac[5], 1U);
    ++in.scope;
    assert_int_equal(basic_feed(&in, BASIC_ARP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 3);
    assert_false(out.last.has_prev_mac);
    basic_worker_destroy(in.worker);
}

static void icmp(void **unused)
{
    (void)unused;
    struct result out = {0};
    struct basic_input in = start(&out, 256U);
    in.l4 = 1U;
    uint8_t p[] = {8, 0, 0, 0, 0, 5, 0, 0};
    assert_int_equal(basic_feed(&in, BASIC_ICMP, p, 7U), PROTO_PARSE_REJECT);
    for (unsigned i = 0; i < 5U; ++i) {
        p[7] = (uint8_t)i;
        ++in.tsc;
        assert_int_equal(basic_feed(&in, BASIC_ICMP, p, sizeof(p)), PROTO_PARSE_OK);
    }
    assert_int_equal(basic_worker_stats(in.worker)->displaced, 1U);
    reverse(&in);
    p[0] = 0U;
    p[7] = 0U;
    assert_int_equal(basic_feed(&in, BASIC_ICMP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 0);
    p[7] = 2U;
    assert_int_equal(basic_feed(&in, BASIC_ICMP, p, sizeof(p)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.last.resp_time_ms, 2U);
    basic_close(in.worker, in.session_id);
    assert_int_equal(basic_worker_stats(in.worker)->expired, 3U);
    assert_int_equal(basic_feed(&in, BASIC_ICMP, p, BASIC_MAX_PACKET + 1U), PROTO_PARSE_LIMIT);
    basic_worker_destroy(in.worker);
}

static void vlan(void **unused)
{
    (void)unused;
    struct basic_record record = {.proto = BASIC_ARP, .vlan_count = 2, .vlan_ids = {257, 0}};
    uint8_t event[256];
    const size_t length = basic_record_event(&record, 0U, 0U, event, sizeof(event));
    assert_true(length > DP_EVENT_HEADER_SIZE);
    struct dp_event_tlv tlvs[24];
    size_t count;
    assert_int_equal(dp_event_tlvs_decode(event + DP_EVENT_HEADER_SIZE,
                                          length - DP_EVENT_HEADER_SIZE, tlvs, RTE_DIM(tlvs),
                                          &count),
                     DP_EVENT_OK);
    bool found = false;
    for (size_t i = 0; i < count; ++i) {
        if (tlvs[i].field_id == DP_XDR_SESSION_FIELD_VLAN_ID) {
            const uint8_t tags[] = {1, 1, 0, 0};
            assert_int_equal(tlvs[i].length, sizeof(tags));
            assert_memory_equal(tlvs[i].value, tags, sizeof(tags));
            found = true;
        }
    }
    assert_true(found);
    record.vlan_count = BASIC_MAX_VLANS + 1U;
    assert_int_equal(basic_record_event(&record, 0U, 0U, event, sizeof(event)), 0U);
}

static void ntp(void **unused)
{
    (void)unused;
    struct result out = {0};
    struct basic_input in = start(&out, 256U);
    in.l4 = 17U;
    uint8_t req[48] = {[0] = 0x23, [47] = 5}, rsp[48] = {[0] = 0x24, [1] = 2, [31] = 6};
    assert_int_equal(basic_feed(&in, BASIC_NTP, req, 47U), PROTO_PARSE_REJECT);
    assert_int_equal(basic_feed(&in, BASIC_NTP, req, 48U), PROTO_PARSE_OK);
    reverse(&in);
    assert_int_equal(basic_feed(&in, BASIC_NTP, rsp, 48U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 0U);
    rsp[31] = 5U;
    assert_int_equal(basic_feed(&in, BASIC_NTP, rsp, 48U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1U);
    assert_int_equal(out.last.version, 4U);
    assert_int_equal(out.last.mode, 4U);
    assert_int_equal(out.last.stratum, 2U);
    rsp[31] = 0U;
    assert_int_equal(basic_feed(&in, BASIC_NTP, rsp, 48U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1U);
    reverse(&in);
    req[47] = 0U;
    assert_int_equal(basic_feed(&in, BASIC_NTP, req, 48U), PROTO_PARSE_OK);
    reverse(&in);
    assert_int_equal(basic_feed(&in, BASIC_NTP, rsp, 48U), PROTO_PARSE_OK);
    assert_int_equal(out.count, 2U);
    basic_worker_destroy(in.worker);
}

static void snmp(void **unused)
{
    (void)unused;
    struct result out = {0};
    struct basic_input in = start(&out, 256U);
    in.l4 = 17U;
    uint8_t v1[] = {0x30, 0x16, 2, 1, 0, 4, 4, 't', 'e', 's', 't',  0xa0,
                    0x0b, 2,    1, 7, 2, 1, 0, 2,   1,   0,   0x30, 0};
    assert_int_equal(basic_feed(&in, BASIC_SNMP, v1, sizeof(v1) - 1U), PROTO_PARSE_REJECT);
    assert_int_equal(basic_feed(&in, BASIC_SNMP, v1, sizeof(v1)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 0U);
    reverse(&in);
    v1[11] = 0xa2;
    assert_int_equal(basic_feed(&in, BASIC_SNMP, v1, sizeof(v1)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1U);
    assert_memory_equal(out.last.text[BASIC_COMMUNITY].bytes, "***", 3U);
    uint8_t v3[] = {0x30, 0x32, 2, 1,    3,    0x30, 0x0d, 2,   1,    1, 2, 2, 5, 0, 4, 1, 7, 2,
                    1,    3,    4, 0x1b, 0x30, 0x19, 4,    5,   0x80, 0, 0, 0, 1, 2, 1, 0, 2, 1,
                    0,    4,    6, 'o',  'p',  'e',  'r',  'a', 't',  4, 0, 4, 0, 4, 1, 0};
    reverse(&in);
    assert_int_equal(basic_feed(&in, BASIC_SNMP, v3, sizeof(v3)), PROTO_PARSE_OK);
    reverse(&in);
    v3[16] = 3U;
    assert_int_equal(basic_feed(&in, BASIC_SNMP, v3, sizeof(v3)), PROTO_PARSE_OK);
    assert_int_equal(out.count, 2U);
    assert_int_equal(out.last.type, 9U);
    assert_int_equal(out.last.text[BASIC_USERNAME].len, 6U);
    assert_memory_equal(out.last.text[BASIC_USERNAME].bytes, "operat", 6U);
    basic_worker_destroy(in.worker);
}

int main(void)
{
    if (basic_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {cmocka_unit_test(dhcp), cmocka_unit_test(ordered_dhcp),
                                       cmocka_unit_test(arp),  cmocka_unit_test(icmp),
                                       cmocka_unit_test(ntp),  cmocka_unit_test(snmp),
                                       cmocka_unit_test(vlan)};
    const int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
