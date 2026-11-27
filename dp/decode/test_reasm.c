#define _GNU_SOURCE

#include <pcap/pcap.h>
#include <sched.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>
#include <rte_mempool.h>

#include "reasm.h"

#define MAX_FRAMES 64U
#define POOL_SIZE 511U
#define HZ UINT64_C(1000000000)

static uint8_t g_frames[MAX_FRAMES][512];
static uint16_t g_lengths[MAX_FRAMES];
static unsigned g_count;
static struct rte_mempool *g_pool;

/* 按 split 拆成两段的 mbuf。 / Copy a frame into one or two segments. */
static struct rte_mbuf *make(const uint8_t *data, uint16_t length, uint16_t split, uint64_t tsc)
{
    struct rte_mbuf *head = rte_pktmbuf_alloc(g_pool);
    assert_non_null(head);
    uint16_t first = split != 0U && split < length ? split : length;
    memcpy(rte_pktmbuf_append(head, first), data, first);
    if (first < length) {
        struct rte_mbuf *tail = rte_pktmbuf_alloc(g_pool);
        assert_non_null(tail);
        memcpy(rte_pktmbuf_append(tail, (uint16_t)(length - first)), data + first, length - first);
        assert_int_equal(rte_pktmbuf_chain(head, tail), 0);
    }
    struct pkt_meta *meta = pkt_meta_from_mbuf(head);
    pkt_meta_init(meta);
    meta->timestamp_tsc = tsc;
    return head;
}

static struct rte_mbuf *frame(unsigned index, uint16_t split, uint64_t tsc)
{
    assert_true(index < g_count);
    return make(g_frames[index], g_lengths[index], split, tsc);
}

struct fixture {
    struct dp_decode_worker worker;
    struct dp_decode_reasm_entry entries[16];
    struct dp_decode_frag frags[16 * 4];
    struct dp_decode_escape escapes[2];
};

static struct fixture *setup(uint32_t entries, uint16_t max_frags)
{
    static struct fixture f;
    struct dp_decode_reasm_config config = {.entries = f.entries,
                                            .frags = f.frags,
                                            .entry_count = entries,
                                            .max_frags = max_frags,
                                            .timeout_ms = 100U,
                                            .escapes = f.escapes,
                                            .escape_capacity = 2U};
    assert_true(dp_decode_worker_init(&f.worker, NULL, 0U, 0U, 0U, false));
    assert_true(dp_decode_reasm_attach(&f.worker, &config, HZ));
    return &f;
}

static uint8_t run(struct dp_decode_worker *worker, struct rte_mbuf **slot)
{
    struct dp_stage_ctx ctx = {.user_data = worker};
    uint8_t next;
    assert_int_equal(dp_decode_stage.process(&ctx, slot, 1U, &next), 1U);
    return next;
}

static void finish(struct dp_decode_worker *worker)
{
    dp_decode_worker_flush(worker);
    assert_int_equal(rte_mempool_avail_count(g_pool), POOL_SIZE);
}

static void test_tunnel_ids(void **state)
{
    (void)state;
    static const struct {
        unsigned index;
        uint8_t type;
        uint32_t id;
    } cases[] = {{1U, DP_TUNNEL_GRE, 42U},          {5U, DP_TUNNEL_ERSPAN, 0x123U},
                 {6U, DP_TUNNEL_ERSPAN, 0x077U},    {7U, DP_TUNNEL_VXLAN, 5000U},
                 {9U, DP_TUNNEL_GENEVE, 77U},       {11U, DP_TUNNEL_GTPU, 0x01020304U},
                 {12U, DP_TUNNEL_GTPU, 0x0A0B0C0DU}};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct rte_mbuf *m = frame(cases[i].index, 37U, 1U);
        struct pkt_meta meta = {0};
        struct dp_decode_detail detail;
        assert_int_equal(dp_decode_packet_detail(m, &meta, &detail, NULL), DP_DECODE_OK);
        assert_int_equal(detail.tunnel_count, 1U);
        assert_int_equal(detail.tunnels[0].type, cases[i].type);
        assert_int_equal(detail.tunnels[0].has_id, 1U);
        assert_int_equal(detail.tunnels[0].id, cases[i].id);
        assert_int_equal(meta.tunnel_type, cases[i].type);
        rte_pktmbuf_free(m);
    }
    struct rte_mbuf *m = frame(17U, 100U, 1U);
    struct pkt_meta meta = {0};
    struct dp_decode_detail detail;
    assert_int_equal(dp_decode_packet_detail(m, &meta, &detail, NULL), DP_DECODE_OK);
    assert_int_equal(detail.tunnel_count, DP_DECODE_MAX_TUNNELS);
    for (unsigned i = 0; i < DP_DECODE_MAX_TUNNELS; ++i) {
        assert_int_equal(detail.tunnels[i].type, DP_TUNNEL_IPIP);
        assert_int_equal(detail.tunnels[i].offset, 34U + 20U * i);
    }
    rte_pktmbuf_free(m);
    assert_int_equal(rte_mempool_avail_count(g_pool), POOL_SIZE);
}

static void test_multiseg_reassembly(void **state)
{
    (void)state;
    struct fixture *f = setup(16U, 4U);
    /* 第 25/26 包是三片乱序数据报的末片和首片，第 27 包为中间片。 */
    struct rte_mbuf *slot[3] = {frame(25U, 20U, 1U), frame(26U, 40U, 2U), frame(27U, 15U, 3U)};
    assert_int_equal(run(&f->worker, &slot[0]), DP_NEXT_DROP);
    assert_int_equal(run(&f->worker, &slot[1]), DP_NEXT_DROP);
    assert_null(slot[0]);
    assert_null(slot[1]);
    assert_int_equal(run(&f->worker, &slot[2]), DP_NEXT_CONTINUE);
    struct pkt_meta *meta = pkt_meta_from_mbuf(slot[2]);
    assert_int_equal(meta->payload_offset, 42U);
    assert_int_equal(meta->payload_length, 32U);
    assert_int_equal(meta->timestamp_tsc, 3U);
    assert_int_equal(slot[2]->pkt_len, 74U);
    uint8_t copy[32];
    const uint8_t *bytes = rte_pktmbuf_read(slot[2], 42U, 32U, copy);
    for (unsigned i = 0; i < 32U; ++i) {
        assert_int_equal(bytes[i], i);
    }
    assert_int_equal(f->worker.counters.reasm_held, 2U);
    assert_int_equal(f->worker.counters.reasm_completed, 1U);
    rte_pktmbuf_free(slot[2]);
    finish(&f->worker);
}

static void test_timeout_and_limits(void **state)
{
    (void)state;
    struct fixture *f = setup(4U, 2U);
    struct rte_mbuf *m = frame(23U, 0U, 10U);
    assert_int_equal(run(&f->worker, &m), DP_NEXT_DROP);
    dp_decode_reasm_expire(&f->worker, 10U + HZ / 10U, 4U);
    assert_int_equal(f->worker.counters.reasm_timeouts, 0U);
    dp_decode_reasm_expire(&f->worker, 11U + HZ / 10U, 4U);
    assert_int_equal(f->worker.counters.reasm_timeouts, 1U);
    assert_int_equal(rte_mempool_avail_count(g_pool), POOL_SIZE);
    /* 同一数据报超过 max_frags=2：整报释放。 */
    struct rte_mbuf *a = frame(25U, 0U, 20U);
    struct rte_mbuf *b = frame(26U, 0U, 21U);
    struct rte_mbuf *c = frame(27U, 0U, 22U);
    assert_int_equal(run(&f->worker, &a), DP_NEXT_DROP);
    assert_int_equal(run(&f->worker, &b), DP_NEXT_DROP);
    assert_int_equal(run(&f->worker, &c), DP_NEXT_DROP);
    assert_non_null(c);
    assert_int_equal(f->worker.counters.reasm_limits, 1U);
    rte_pktmbuf_free(c);
    /* 4 路单桶：第 5 个数据报淘汰最旧项。 */
    unsigned firsts[] = {23U, 26U, 28U, 30U, 32U};
    for (unsigned i = 0; i < 5U; ++i) {
        struct rte_mbuf *p = frame(firsts[i], 0U, 30U + i);
        assert_int_equal(run(&f->worker, &p), DP_NEXT_DROP);
    }
    assert_int_equal(f->worker.counters.reasm_evictions, 1U);
    finish(&f->worker);
}

static void test_escape_overflow(void **state)
{
    (void)state;
    struct fixture *f = setup(16U, 4U);
    struct rte_mbuf *held = frame(35U, 0U, 1U);
    assert_int_equal(run(&f->worker, &held), DP_NEXT_DROP);
    for (unsigned i = 0; i < 3U; ++i) {
        struct rte_mbuf *dup = frame(36U, 0U, 2U + i);
        assert_int_equal(run(&f->worker, &dup), DP_NEXT_DROP);
        assert_non_null(dup);
        assert_int_equal(pkt_meta_from_mbuf(dup)->drop_reason, DP_DECODE_DROP_FRAGMENT);
        rte_pktmbuf_free(dup);
    }
    assert_int_equal(f->worker.counters.escape_events, 3U);
    assert_int_equal(f->worker.counters.escape_lost, 1U);
    struct dp_decode_escape event;
    assert_true(dp_decode_escape_pop(&f->worker, &event));
    assert_int_equal(event.kind, DP_ESCAPE_FRAG_OVERLAP);
    assert_int_equal(event.ident, 0x4444U);
    assert_true(dp_decode_escape_pop(&f->worker, &event));
    assert_false(dp_decode_escape_pop(&f->worker, &event));
    finish(&f->worker);
}

static void test_attach_rejects(void **state)
{
    (void)state;
    static struct fixture f;
    struct dp_decode_reasm_config ok = {.entries = f.entries,
                                        .frags = f.frags,
                                        .entry_count = 16U,
                                        .max_frags = 4U,
                                        .timeout_ms = 100U};
    struct dp_decode_reasm_config bad[5];
    for (unsigned i = 0; i < 5U; ++i) {
        bad[i] = ok;
    }
    bad[0].entry_count = 12U;
    bad[1].max_frags = 1U;
    bad[2].timeout_ms = 0U;
    bad[3].escape_capacity = 3U;
    bad[4].frags = NULL;
    for (unsigned i = 0; i < 5U; ++i) {
        assert_true(dp_decode_worker_init(&f.worker, NULL, 0U, 0U, 0U, false));
        assert_false(dp_decode_reasm_attach(&f.worker, &bad[i], HZ));
    }
    assert_true(dp_decode_reasm_attach(&f.worker, &ok, HZ));
    assert_false(dp_decode_reasm_attach(&f.worker, &ok, HZ));
}

/* 改写 VXLAN 内层 TCP 端口，reverse 时交换内层地址与端口。 */
static struct rte_mbuf *vxlan_flow(uint16_t port, bool reverse)
{
    uint8_t data[512];
    memcpy(data, g_frames[7], g_lengths[7]);
    uint8_t *ip = data + 64U;
    uint8_t *tcp = data + 84U;
    uint16_t sport = port;
    uint16_t dport = 80U;
    if (reverse) {
        uint8_t tmp[4];
        memcpy(tmp, ip + 12U, 4U);
        memcpy(ip + 12U, ip + 16U, 4U);
        memcpy(ip + 16U, tmp, 4U);
        sport = 80U;
        dport = port;
    }
    tcp[0] = (uint8_t)(sport >> 8);
    tcp[1] = (uint8_t)sport;
    tcp[2] = (uint8_t)(dport >> 8);
    tcp[3] = (uint8_t)dport;
    return make(data, g_lengths[7], 0U, 1U);
}

static void test_redistribution(void **state)
{
    (void)state;
    enum { WORKERS = 4 };
    static struct dp_decode_worker workers[WORKERS];
    struct dp_decode_redist redist;
    assert_int_equal(dp_decode_redist_init(&redist, "t21rd", WORKERS, 64U, SOCKET_ID_ANY), 0);
    for (uint16_t i = 0; i < WORKERS; ++i) {
        assert_true(dp_decode_worker_init(&workers[i], NULL, 0U, 0U, 0U, false));
        assert_true(dp_decode_worker_redist(&workers[i], &redist, i));
    }
    struct dp_stage_ctx ctx[2] = {{.user_data = &workers[0]}, {.user_data = &workers[1]}};
    struct rte_mbuf *burst[DP_MAX_BURST];
    uint8_t next[DP_MAX_BURST];
    uint16_t expected[WORKERS] = {0};
    uint16_t local = 0U;
    for (uint16_t i = 0; i < 16U; ++i) {
        burst[2U * i] = vxlan_flow((uint16_t)(2000U + i), false);
        burst[2U * i + 1U] = vxlan_flow((uint16_t)(2000U + i), true);
    }
    /* 正反向分别由 Worker 0 和 Worker 1 收到，结果必须落到同一目标。 */
    struct rte_mbuf *forward[16];
    struct rte_mbuf *reverse[16];
    for (uint16_t i = 0; i < 16U; ++i) {
        forward[i] = burst[2U * i];
        reverse[i] = burst[2U * i + 1U];
    }
    assert_int_equal(dp_decode_stage.process(&ctx[0], forward, 16U, next), 16U);
    for (uint16_t i = 0; i < 16U; ++i) {
        if (forward[i] != NULL) {
            assert_int_equal(next[i], DP_NEXT_CONTINUE);
            local++;
            rte_pktmbuf_free(forward[i]);
        }
    }
    assert_int_equal(dp_decode_stage.process(&ctx[1], reverse, 16U, next), 16U);
    for (uint16_t i = 0; i < 16U; ++i) {
        uint32_t hash = pkt_meta_from_mbuf(burst[2U * i])->symmetric_hash;
        assert_int_equal(hash, pkt_meta_from_mbuf(burst[2U * i + 1U])->symmetric_hash);
        uint16_t target = dp_decode_redist_target(hash, WORKERS);
        expected[target] = (uint16_t)(expected[target] + 2U);
        assert_true((reverse[i] == NULL) == (target != 1U));
        if (reverse[i] != NULL) {
            rte_pktmbuf_free(reverse[i]);
        }
    }
    uint16_t total = 0U;
    for (uint16_t w = 0; w < WORKERS; ++w) {
        uint16_t got = dp_decode_redist_poll(&workers[w], burst, DP_MAX_BURST);
        uint16_t kept = w == 0U ? local : w == 1U ? (uint16_t)(expected[1] / 2U) : 0U;
        for (uint16_t i = 0; i < got; ++i) {
            assert_int_equal(
                dp_decode_redist_target(pkt_meta_from_mbuf(burst[i])->symmetric_hash, WORKERS), w);
        }
        assert_int_equal(got + kept, expected[w]);
        total = (uint16_t)(total + got);
        rte_pktmbuf_free_bulk(burst, got);
    }
    assert_int_equal(total, workers[0].counters.redirected + workers[1].counters.redirected);
    /* 非隧道报文不重分发。 */
    struct rte_mbuf *plain = frame(13U, 0U, 1U);
    assert_int_equal(dp_decode_stage.process(&ctx[0], &plain, 1U, next), 1U);
    assert_non_null(plain);
    rte_pktmbuf_free(plain);
    dp_decode_redist_free(&redist);
    /* ring 满：容量 2 只能入队 1 个，其余计 redist_full 并由调度器释放。 */
    assert_int_equal(dp_decode_redist_init(&redist, "t21rf", 2U, 2U, SOCKET_ID_ANY), 0);
    assert_true(dp_decode_worker_init(&workers[0], NULL, 0U, 0U, 0U, false));
    assert_true(dp_decode_worker_redist(&workers[0], &redist, 0U));
    uint16_t moved = 0U;
    for (uint16_t i = 0; i < DP_MAX_BURST; ++i) {
        burst[i] = vxlan_flow((uint16_t)(3000U + i), false);
    }
    assert_int_equal(dp_decode_stage.process(&ctx[0], burst, DP_MAX_BURST, next), DP_MAX_BURST);
    for (uint16_t i = 0; i < DP_MAX_BURST; ++i) {
        moved = (uint16_t)(moved + (burst[i] == NULL));
        if (burst[i] != NULL) {
            rte_pktmbuf_free(burst[i]);
        }
    }
    assert_int_equal(moved, 1U);
    assert_int_equal(workers[0].counters.redirected, 1U);
    assert_true(workers[0].counters.redist_full > 0U);
    dp_decode_redist_free(&redist);
    assert_int_equal(rte_mempool_avail_count(g_pool), POOL_SIZE);
}

static int load(const char *path)
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, error);
    struct pcap_pkthdr *header;
    const u_char *data;
    if (capture == NULL) {
        return -1;
    }
    while (g_count < MAX_FRAMES && pcap_next_ex(capture, &header, &data) == 1) {
        if (header->caplen > sizeof(g_frames[0])) {
            break;
        }
        memcpy(g_frames[g_count], data, header->caplen);
        g_lengths[g_count++] = (uint16_t)header->caplen;
    }
    pcap_close(capture);
    return g_count >= 39U ? 0 : -1;
}

int main(int argc, char **argv)
{
    int cpu = sched_getcpu();
    if (argc != 2 || cpu < 0 || load(argv[1]) != 0) {
        return 1;
    }
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char *eal[] = {"test-decode-reasm", "--lcores",       cores,           "--no-huge", "--no-pci",
                   "--no-shconf",       "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)(sizeof(eal) / sizeof(eal[0]) - 1U), eal) < 0) {
        return 1;
    }
    g_pool = rte_pktmbuf_pool_create("test_reasm", POOL_SIZE, 0U, PKT_META_PRIV_SIZE,
                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (g_pool == NULL) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_tunnel_ids),         cmocka_unit_test(test_multiseg_reassembly),
        cmocka_unit_test(test_timeout_and_limits), cmocka_unit_test(test_escape_overflow),
        cmocka_unit_test(test_attach_rejects),     cmocka_unit_test(test_redistribution),
    };
    int result = cmocka_run_group_tests(tests, NULL, NULL);
    rte_mempool_free(g_pool);
    (void)rte_eal_cleanup();
    return result;
}
