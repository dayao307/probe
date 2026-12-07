/* T26 第 1 部分单元测试：策略、PCAPNG 编码、预触发缓存、写盘线程。
 * Unit tests for policy, PCAPNG encoding, pre-trigger cache and the writer. */
#include <dirent.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>
#include <pcap/pcap.h>

#include "filter.h"
#include "pcap_trigger.h"
#include "test_pcap_support.h"

static struct rte_mempool *pool;
static struct dp_flow flows[8] __rte_cache_aligned;

static struct dp_pcap_worker_params worker_params(void)
{
    return (struct dp_pcap_worker_params){.sessions = 64U,
                                          .pre_capacity = 8U,
                                          .held_budget = 256U,
                                          .idle_tsc = 1000U,
                                          .sweep_budget = 64U,
                                          .socket_id = SOCKET_ID_ANY};
}

static struct rte_ring *test_ring(const char *name, unsigned int size)
{
    return rte_ring_create_elem(name, sizeof(struct dp_pcap_req), size, SOCKET_ID_ANY,
                                RING_F_SP_ENQ | RING_F_SC_DEQ);
}

static unsigned int drain(struct rte_ring *ring, struct dp_pcap_req *out, unsigned int capacity)
{
    unsigned int n = rte_ring_sc_dequeue_burst_elem(ring, out, sizeof(*out), capacity, NULL);

    return n;
}

static uint32_t tag_of(const struct rte_mbuf *m)
{
    uint32_t tag;

    memcpy(&tag, rte_pktmbuf_mtod(m, const uint8_t *), sizeof(tag));
    return tag;
}

static void reset_flows(void)
{
    memset(flows, 0, sizeof(flows));
    for (unsigned int i = 0U; i < RTE_DIM(flows); i++) {
        flows[i].cl0.first_tsc = 100U + i;
        flows[i].cl0.session_id = 1000U + i;
    }
}

static void test_policy_defaults(void **state)
{
    struct dp_pcap_policy policy;

    (void)state;
    dp_pcap_policy_default(&policy);
    assert_int_equal(policy.first_n, 16);
    assert_true(dp_pcap_policy_valid(&policy, 32U));
    assert_false(dp_pcap_policy_valid(&policy, 16U));
    policy.snaplen = 10U;
    assert_false(dp_pcap_policy_valid(&policy, 32U));
    dp_pcap_policy_default(&policy);
    policy.enable_mask |= 1U << 30;
    assert_false(dp_pcap_policy_valid(&policy, 32U));
    dp_pcap_policy_default(&policy);
    policy.rule_count = 1U;
    policy.rules[0].ip_version = 5U;
    assert_false(dp_pcap_policy_valid(&policy, 32U));
    assert_false(dp_pcap_policy_valid(NULL, 32U));
}

static void test_policy_parse(void **state)
{
    static const char text[] = "# 注释\nfirst_n=4\npre_packets = 8\nsnaplen=256\n"
                               "enable=alert,session\nsession=10.0.0.0/8,443,6\n"
                               "session=2001:db8::/32\npost_packets=100\nsession_max_bytes=4096\n";
    struct dp_pcap_policy policy;
    char error[128];

    (void)state;
    assert_true(dp_pcap_policy_parse(text, strlen(text), &policy, error, sizeof(error)));
    assert_int_equal(policy.first_n, 4);
    assert_int_equal(policy.pre_packets, 8);
    assert_int_equal(policy.snaplen, 256);
    assert_int_equal(policy.rule_count, 2);
    assert_int_equal(policy.rules[0].prefix_len, 8);
    assert_int_equal(policy.rules[0].port, 443);
    assert_int_equal(policy.rules[1].ip_version, 6);
    assert_int_equal(policy.enable_mask,
                     (1U << DP_PCAP_REASON_ALERT) | (1U << DP_PCAP_REASON_SESSION));
    assert_int_equal(policy.session_max_bytes, 4096);
    assert_false(dp_pcap_policy_parse("first_n=99999", 13U, &policy, error, sizeof(error)));
    assert_false(dp_pcap_policy_parse("bogus=1", 7U, &policy, error, sizeof(error)));
    assert_false(dp_pcap_policy_parse("session=1.2.3.4/40", 18U, &policy, error, sizeof(error)));
    assert_false(dp_pcap_policy_parse("enable=foo", 10U, &policy, error, sizeof(error)));
    assert_false(dp_pcap_policy_parse("snaplen", 7U, &policy, error, sizeof(error)));
    assert_true(dp_pcap_policy_parse("enable=none", 11U, &policy, error, sizeof(error)));
    assert_int_equal(policy.enable_mask, 0);
}

static void test_policy_match(void **state)
{
    struct dp_pcap_policy policy;
    struct pkt_flow_key key = {.ip_version = 4U, .l4_proto = 6U};
    char error[64];
    static const char text[] = "session=192.0.2.0/24,80,6\nsession=2001:db8::1\n";

    (void)state;
    assert_true(dp_pcap_policy_parse(text, strlen(text), &policy, error, sizeof(error)));
    key.address.ipv4.src = rte_cpu_to_be_32(0x0A000001U);
    key.address.ipv4.dst = rte_cpu_to_be_32(0xC0000209U);
    key.src_port = rte_cpu_to_be_16(40000U);
    key.dst_port = rte_cpu_to_be_16(80U);
    assert_true(dp_pcap_policy_match(&policy, &key));
    key.dst_port = rte_cpu_to_be_16(81U);
    assert_false(dp_pcap_policy_match(&policy, &key));
    key.dst_port = rte_cpu_to_be_16(80U);
    key.l4_proto = 17U;
    assert_false(dp_pcap_policy_match(&policy, &key));
    memset(&key, 0, sizeof(key));
    key.ip_version = 6U;
    key.address.ipv6.dst[0] = 0x20U;
    key.address.ipv6.dst[1] = 0x01U;
    key.address.ipv6.dst[2] = 0x0dU;
    key.address.ipv6.dst[3] = 0xb8U;
    key.address.ipv6.dst[15] = 1U;
    assert_true(dp_pcap_policy_match(&policy, &key));
    key.address.ipv6.dst[15] = 2U;
    assert_false(dp_pcap_policy_match(&policy, &key));
}

static void test_pcapng_encode(void **state)
{
    uint8_t file[512];
    uint8_t payload[61];
    struct dp_pcapng_summary summary;
    size_t pos;
    size_t epb;

    (void)state;
    memset(payload, 0xAB, sizeof(payload));
    pos = dp_pcapng_shb(file, sizeof(file), "probe-test");
    assert_true(pos > 0U && pos % 4U == 0U);
    pos += dp_pcapng_idb(file + pos, sizeof(file) - pos, 65535U, "if0");
    epb = dp_pcapng_epb(file + pos, sizeof(file) - pos, 0U, UINT64_C(1700000000123456789), payload,
                        sizeof(payload), 100U);
    assert_int_equal(epb, dp_pcapng_epb_size(sizeof(payload)));
    pos += epb;
    assert_true(dp_pcapng_validate(file, pos, &summary));
    assert_int_equal(summary.packets, 1);
    assert_int_equal(summary.bytes, sizeof(payload));
    assert_int_equal(summary.interfaces, 1);
    assert_false(dp_pcapng_validate(file, pos - 4U, NULL));
    file[pos - 1U] ^= 0x01U;
    assert_false(dp_pcapng_validate(file, pos, NULL));
    assert_int_equal(dp_pcapng_epb(file, 16U, 0U, 0U, payload, sizeof(payload), 100U), 0);
    assert_int_equal(dp_pcapng_epb(file, sizeof(file), 0U, 0U, payload, 10U, 5U), 0);
    assert_int_equal(dp_pcapng_shb(file, 8U, "x"), 0);
}

static void free_reqs(struct dp_pcap_req *reqs, unsigned int n)
{
    for (unsigned int i = 0U; i < n; i++) {
        rte_pktmbuf_free(reqs[i].mbuf);
    }
}

static void test_worker_first_n_and_alert_replay(void **state)
{
    struct dp_pcap_policy policy;
    struct dp_pcap_policy_store store;
    struct dp_pcap_worker worker;
    struct dp_pcap_worker_params params = worker_params();
    struct rte_ring *ring = test_ring("t_ring_a", 256U);
    struct dp_pcap_req reqs[64];
    struct rte_mbuf *m;
    unsigned int avail = rte_mempool_avail_count(pool);
    unsigned int n;

    (void)state;
    reset_flows();
    dp_pcap_policy_default(&policy);
    policy.first_n = 2U;
    policy.pre_packets = 4U;
    dp_pcap_policy_store_init(&store, &policy);
    assert_true(dp_pcap_worker_init(&worker, "t_sess_a", &params, &store, ring));
    for (uint32_t i = 1U; i <= 8U; i++) {
        m = pcap_test_packet(pool, &flows[0], 64U, 200U + i, i);
        assert_non_null(m);
        dp_pcap_worker_process(&worker, &m, 1U);
        rte_pktmbuf_free(m); /* 模拟流水线末端释放 / pipeline end frees */
    }
    n = drain(ring, reqs, RTE_DIM(reqs));
    assert_int_equal(n, 2);
    assert_int_equal(reqs[0].reason, DP_PCAP_REASON_FIRST_N);
    assert_int_equal(tag_of(reqs[1].mbuf), 2);
    assert_int_equal(reqs[1].session_id, 1000U);
    free_reqs(reqs, n);
    assert_int_equal(worker.held, 4);
    assert_int_equal(worker.stats.cache_evicted, 2);
    assert_int_equal(worker.stats.by_reason[DP_PCAP_REASON_FIRST_N], 2);
    flows[0].cl3.pcap_policy_flags = DP_PCAP_FLOW_ALERT;
    m = pcap_test_packet(pool, &flows[0], 64U, 299U, 99U);
    dp_pcap_worker_process(&worker, &m, 1U); /* 无触发包标志：仅缓存 / no trigger flag */
    rte_pktmbuf_free(m);
    assert_int_equal(drain(ring, reqs, RTE_DIM(reqs)), 0);
    m = pcap_test_packet(pool, &flows[0], 64U, 300U, 9U);
    ((struct pkt_meta *)rte_mbuf_to_priv(m))->flags |= PKT_META_F_PCAP_CANDIDATE;
    dp_pcap_worker_process(&worker, &m, 1U);
    rte_pktmbuf_free(m);
    n = drain(ring, reqs, RTE_DIM(reqs));
    assert_int_equal(n, 5);
    for (unsigned int i = 0U; i < 4U; i++) {
        assert_int_equal(reqs[i].reason, DP_PCAP_REASON_PRE_TRIGGER);
        assert_int_equal(tag_of(reqs[i].mbuf), i == 3U ? 99U : 6U + i);
        assert_int_equal(rte_mbuf_refcnt_read(reqs[i].mbuf), 1);
    }
    assert_int_equal(reqs[4].reason, DP_PCAP_REASON_ALERT);
    free_reqs(reqs, n);
    assert_int_equal(worker.held, 0);
    m = pcap_test_packet(pool, &flows[0], 64U, 301U, 10U);
    dp_pcap_worker_process(&worker, &m, 1U);
    rte_pktmbuf_free(m);
    n = drain(ring, reqs, RTE_DIM(reqs));
    assert_int_equal(n, 1);
    assert_int_equal(reqs[0].reason, DP_PCAP_REASON_ALERT);
    free_reqs(reqs, n);
    dp_pcap_worker_destroy(&worker);
    rte_ring_free(ring);
    assert_int_equal(rte_mempool_avail_count(pool), avail);
}

static void test_worker_ring_full_and_budget(void **state)
{
    struct dp_pcap_policy policy;
    struct dp_pcap_policy_store store;
    struct dp_pcap_worker worker;
    struct dp_pcap_worker_params params = worker_params();
    struct rte_ring *ring = test_ring("t_ring_b", 8U);
    struct rte_mbuf *burst[32];
    struct dp_pcap_req reqs[16];
    struct dp_pcap_worker_stats stats;
    unsigned int avail = rte_mempool_avail_count(pool);
    unsigned int n;

    (void)state;
    reset_flows();
    dp_pcap_policy_default(&policy);
    policy.first_n = 0U;
    dp_pcap_policy_store_init(&store, &policy);
    params.held_budget = 2U;
    assert_true(dp_pcap_worker_init(&worker, "t_sess_b", &params, &store, ring));
    flows[1].cl0.flags = DP_FLOW_F_ALERT;
    for (uint32_t i = 0U; i < 32U; i++) {
        burst[i] = pcap_test_packet(pool, &flows[1], 128U, 10U + i, i);
        assert_non_null(burst[i]);
    }
    ((struct pkt_meta *)rte_mbuf_to_priv(burst[0]))->flags |= PKT_META_F_PCAP_CANDIDATE;
    dp_pcap_worker_process(&worker, burst, 32U);
    rte_pktmbuf_free_bulk(burst, 32U);
    dp_pcap_worker_stats_read(&worker, &stats);
    assert_int_equal(stats.queued, 7);
    assert_int_equal(stats.ring_full_drop, 25);
    n = drain(ring, reqs, RTE_DIM(reqs));
    free_reqs(reqs, n);
    for (uint32_t i = 0U; i < 4U; i++) {
        burst[i] = pcap_test_packet(pool, &flows[2], 128U, 10U + i, i);
    }
    dp_pcap_worker_process(&worker, burst, 4U);
    rte_pktmbuf_free_bulk(burst, 4U);
    dp_pcap_worker_stats_read(&worker, &stats);
    assert_int_equal(stats.cached, 2);
    assert_int_equal(stats.cache_budget_drop, 2);
    dp_pcap_worker_tick(&worker, 10000U);
    dp_pcap_worker_stats_read(&worker, &stats);
    assert_int_equal(stats.sessions_expired, 2);
    assert_int_equal(worker.held, 0);
    dp_pcap_worker_destroy(&worker);
    rte_ring_free(ring);
    assert_int_equal(rte_mempool_avail_count(pool), avail);
}

static void test_worker_session_rules(void **state)
{
    struct dp_pcap_policy policy;
    struct dp_pcap_policy_store store;
    struct dp_pcap_worker worker;
    struct dp_pcap_worker_params params = worker_params();
    struct rte_ring *ring = test_ring("t_ring_c", 64U);
    struct dp_pcap_req reqs[16];
    struct rte_mbuf *m;
    struct dp_stage_ctx ctx = {0};
    uint8_t next[4] = {9U, 9U, 9U, 9U};
    char error[64];
    unsigned int n;
    static const char text[] = "first_n=0\nsession=192.0.2.0/24\n";

    (void)state;
    reset_flows();
    assert_true(dp_pcap_policy_parse(text, strlen(text), &policy, error, sizeof(error)));
    dp_pcap_policy_store_init(&store, &policy);
    assert_true(dp_pcap_worker_init(&worker, "t_sess_c", &params, &store, ring));
    ctx.user_data = &worker;
    m = pcap_test_packet(pool, NULL, 64U, 1U, 1U);
    assert_int_equal(dp_pcap_stage.process(&ctx, &m, 1U, next), 1);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    rte_pktmbuf_free(m);
    flows[3].cl3.pcap_policy_flags = DP_PCAP_FLOW_SUPPRESS;
    m = pcap_test_packet(pool, &flows[3], 64U, 2U, 2U);
    dp_pcap_worker_process(&worker, &m, 1U);
    rte_pktmbuf_free(m);
    m = pcap_test_packet(pool, &flows[4], 64U, 3U, 3U);
    ((struct pkt_meta *)rte_mbuf_to_priv(m))->key.address.ipv4.dst = rte_cpu_to_be_32(0x0A0A0A0AU);
    dp_pcap_worker_process(&worker, &m, 1U);
    rte_pktmbuf_free(m);
    m = pcap_test_packet(pool, &flows[5], 64U, 4U, 4U);
    {
        struct pkt_meta *meta = rte_mbuf_to_priv(m);
        struct dp_filter_pkt_decision decision = {.action = DP_FILTER_ACT_DETECT_STORE,
                                                  .flags = DP_FILTER_META_F_STORE};

        meta->key.address.ipv4.dst = rte_cpu_to_be_32(0x0A0A0A0BU);
        meta->flags |= PKT_META_F_PCAP_CANDIDATE; /* T24 detect_store 同样置位 */
        dp_filter_meta_set(meta, &decision);
    }
    dp_pcap_worker_process(&worker, &m, 1U);
    rte_pktmbuf_free(m);
    n = drain(ring, reqs, RTE_DIM(reqs));
    assert_int_equal(n, 2);
    assert_int_equal(reqs[0].reason, DP_PCAP_REASON_SESSION);
    assert_int_equal(reqs[0].session_id, 0);
    assert_int_equal(reqs[1].reason, DP_PCAP_REASON_RULE);
    assert_int_equal(reqs[1].session_id, 1005U);
    free_reqs(reqs, n);
    assert_int_equal(worker.stats.suppressed, 1);
    assert_int_equal(worker.stats.cached, 1);
    dp_pcap_worker_destroy(&worker);
    rte_ring_free(ring);
}

static void test_worker_session_caps(void **state)
{
    struct dp_pcap_policy policy;
    struct dp_pcap_policy post_policy;
    struct dp_pcap_policy_store store;
    struct dp_pcap_worker worker;
    struct dp_pcap_worker_params params = worker_params();
    struct rte_ring *ring = test_ring("t_ring_d", 64U);
    struct dp_pcap_req reqs[16];
    struct rte_mbuf *m;
    unsigned int avail = rte_mempool_avail_count(pool);
    unsigned int n;

    (void)state;
    reset_flows();
    dp_pcap_policy_default(&policy);
    policy.first_n = 2U;
    policy.pre_packets = 4U;
    policy.session_max_bytes = 3U * 64U;
    dp_pcap_policy_store_init(&store, &policy);
    assert_true(dp_pcap_worker_init(&worker, "t_sess_d", &params, &store, ring));
    for (uint32_t i = 1U; i <= 6U; i++) {
        m = pcap_test_packet(pool, &flows[6], 64U, 10U + i, i);
        if (i == 6U) {
            ((struct pkt_meta *)rte_mbuf_to_priv(m))->flags |= PKT_META_F_PCAP_CANDIDATE;
        }
        dp_pcap_worker_process(&worker, &m, 1U);
        rte_pktmbuf_free(m);
    }
    n = drain(ring, reqs, RTE_DIM(reqs));
    /* 前 2 包 + 回放 1 包达到 192 B；其余 2 个回放与触发包超限。 */
    assert_int_equal(n, 3);
    assert_int_equal(reqs[2].reason, DP_PCAP_REASON_PRE_TRIGGER);
    assert_int_equal(worker.stats.session_cap_drop, 3);
    free_reqs(reqs, n);
    dp_pcap_policy_default(&post_policy);
    post_policy.version = 2U;
    post_policy.first_n = 0U;
    post_policy.post_packets = 1U;
    (void)dp_pcap_policy_publish(&store, &post_policy);
    for (uint32_t i = 1U; i <= 3U; i++) {
        m = pcap_test_packet(pool, &flows[7], 64U, 20U + i, i);
        if (i == 1U) {
            ((struct pkt_meta *)rte_mbuf_to_priv(m))->flags |= PKT_META_F_PCAP_CANDIDATE;
        }
        dp_pcap_worker_process(&worker, &m, 1U);
        rte_pktmbuf_free(m);
    }
    n = drain(ring, reqs, RTE_DIM(reqs));
    /* 触发包 + 其后 1 包；第 3 包超出 post_packets。 */
    assert_int_equal(n, 2);
    assert_int_equal(worker.stats.session_cap_drop, 4);
    free_reqs(reqs, n);
    for (uint32_t i = 4U; i <= 6U; i++) {
        m = pcap_test_packet(pool, &flows[7], 64U, 20U + i, i);
        if (i == 4U) {
            ((struct pkt_meta *)rte_mbuf_to_priv(m))->flags |= DP_PCAP_PKT_ALERT;
        }
        dp_pcap_worker_process(&worker, &m, 1U);
        rte_pktmbuf_free(m);
    }
    n = drain(ring, reqs, RTE_DIM(reqs));
    assert_int_equal(n, 2);
    for (unsigned int i = 0U; i < n; i++) {
        assert_int_equal(tag_of(reqs[i].mbuf), i + 4U);
        assert_int_equal(reqs[i].reason, DP_PCAP_REASON_ALERT);
    }
    assert_int_equal(worker.stats.session_cap_drop, 5);
    free_reqs(reqs, n);
    dp_pcap_worker_destroy(&worker);
    rte_ring_free(ring);
    assert_int_equal(rte_mempool_avail_count(pool), avail);
}

static unsigned int list_shards(const char *dir, char names[][300], unsigned int capacity)
{
    DIR *d = opendir(dir);
    struct dirent *entry;
    unsigned int count = 0U;

    if (d == NULL) {
        return 0U;
    }
    while ((entry = readdir(d)) != NULL && count < capacity) {
        size_t len = strlen(entry->d_name);

        if (len > 7U && strcmp(entry->d_name + len - 7U, ".pcapng") == 0) {
            (void)snprintf(names[count++], 300U, "%s/%s", dir, entry->d_name);
        }
    }
    (void)closedir(d);
    return count;
}

static void check_shard(const char *path, uint64_t *packets)
{
    FILE *f = fopen(path, "rb");
    static uint8_t data[4U << 20];
    size_t length;
    struct dp_pcapng_summary summary;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct pcap_pkthdr *header;
    const u_char *bytes;
    uint64_t read_back = 0U;
    char index_path[320];
    uint8_t index_header[DP_PCAP_INDEX_HEADER_SIZE];
    uint64_t records;

    assert_non_null(f);
    length = fread(data, 1U, sizeof(data), f);
    (void)fclose(f);
    assert_true(dp_pcapng_validate(data, length, &summary));
    handle = pcap_open_offline(path, errbuf);
    assert_non_null(handle);
    while (pcap_next_ex(handle, &header, &bytes) == 1 && read_back < 1000000U) {
        uint32_t tag;

        memcpy(&tag, bytes, sizeof(tag));
        assert_int_equal(header->caplen, 600U);
        assert_int_equal(bytes[599], (uint8_t)tag);
        read_back++;
    }
    pcap_close(handle);
    assert_int_equal(read_back, summary.packets);
    (void)snprintf(index_path, sizeof(index_path), "%.*s.idx", (int)(strlen(path) - 7U), path);
    f = fopen(index_path, "rb");
    assert_non_null(f);
    assert_int_equal(fread(index_header, 1U, sizeof(index_header), f), sizeof(index_header));
    (void)fclose(f);
    assert_memory_equal(index_header, DP_PCAP_INDEX_MAGIC, 8U);
    memcpy(&records, index_header + 32, sizeof(records));
    assert_int_equal(records, summary.packets);
    *packets += summary.packets;
}

static void run_writer(const char *dir, bool direct, unsigned int packets_total)
{
    struct dp_pcap_writer writer;
    struct dp_pcap_writer_params params;
    struct dp_pcap_writer_stats stats;
    struct rte_ring *ring;
    static char names[64][300];
    unsigned int shards;
    uint64_t total = 0U;

    dp_pcap_writer_params_default(&params);
    params.directory = dir;
    params.shard_bytes = UINT64_C(1) << 20;
    params.buffer_bytes = 128U << 10;
    params.ring_size = 1024U;
    params.direct_io = direct;
    params.tsc_hz = 1000U;
    params.base_ns = UINT64_C(1700000000) * 1000000000U;
    assert_true(dp_pcap_writer_init(&writer, &params, 1U, SOCKET_ID_ANY));
    ring = dp_pcap_writer_ring(&writer, 0U);
    assert_non_null(ring);
    assert_null(dp_pcap_writer_ring(&writer, 1U));
    for (uint32_t i = 0U; i < packets_total; i++) {
        struct dp_pcap_req req = {.session_id = i, .reason = DP_PCAP_REASON_ALERT, .snaplen = 600U};

        req.mbuf = pcap_test_packet(pool, NULL, 900U, i, i);
        assert_non_null(req.mbuf);
        while (rte_ring_sp_enqueue_elem(ring, &req, sizeof(req)) != 0) {
            (void)dp_pcap_writer_poll(&writer);
        }
    }
    dp_pcap_writer_stop(&writer);
    dp_pcap_writer_stats_read(&writer, &stats);
    assert_int_equal(stats.packets, packets_total);
    assert_int_equal(stats.write_errors, 0);
    assert_int_equal(stats.index_records, packets_total);
    shards = list_shards(dir, names, RTE_DIM(names));
    assert_int_equal(shards, stats.shards);
    assert_true(shards >= 2U);
    for (unsigned int i = 0U; i < shards; i++) {
        check_shard(names[i], &total);
    }
    assert_int_equal(total, packets_total);
    dp_pcap_writer_destroy(&writer);
}

static void test_writer_shards(void **state)
{
    char direct_dir[] = "/var/tmp/pcap-store-XXXXXX";
    char buffered_dir[] = "/var/tmp/pcap-store-XXXXXX";
    unsigned int avail = rte_mempool_avail_count(pool);

    (void)state;
    assert_non_null(mkdtemp(direct_dir));
    assert_non_null(mkdtemp(buffered_dir));
    run_writer(direct_dir, true, 4000U);
    run_writer(buffered_dir, false, 2000U);
    assert_int_equal(rte_mempool_avail_count(pool), avail);
    (void)!system("rm -rf /var/tmp/pcap-store-??????");
}

static void test_writer_errors(void **state)
{
    struct dp_pcap_writer writer;
    struct dp_pcap_writer_params params;
    struct dp_pcap_writer_stats stats;
    unsigned int avail = rte_mempool_avail_count(pool);

    (void)state;
    dp_pcap_writer_params_default(&params);
    params.directory = "/nonexistent/pcap-store";
    params.ring_size = 64U;
    assert_false(dp_pcap_writer_init(&writer, &params, 0U, SOCKET_ID_ANY));
    params.shard_bytes = 10U;
    assert_false(dp_pcap_writer_init(&writer, &params, 1U, SOCKET_ID_ANY));
    params.shard_bytes = UINT64_C(1) << 20;
    assert_true(dp_pcap_writer_init(&writer, &params, 1U, SOCKET_ID_ANY));
    assert_true(dp_pcap_writer_start(&writer));
    for (uint32_t i = 0U; i < 16U; i++) {
        struct dp_pcap_req req = {.reason = DP_PCAP_REASON_IOC, .snaplen = 128U};

        req.mbuf = pcap_test_packet(pool, NULL, 200U, i, i);
        if (rte_ring_sp_enqueue_elem(dp_pcap_writer_ring(&writer, 0U), &req, sizeof(req)) != 0) {
            rte_pktmbuf_free(req.mbuf);
        }
    }
    dp_pcap_writer_stop(&writer);
    dp_pcap_writer_stats_read(&writer, &stats);
    assert_int_equal(stats.packets, 0);
    assert_true(stats.error_drops == 16U);
    assert_true(stats.write_errors >= 1U);
    dp_pcap_writer_destroy(&writer);
    assert_int_equal(rte_mempool_avail_count(pool), avail);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_policy_defaults),
        cmocka_unit_test(test_policy_parse),
        cmocka_unit_test(test_policy_match),
        cmocka_unit_test(test_pcapng_encode),
        cmocka_unit_test(test_worker_first_n_and_alert_replay),
        cmocka_unit_test(test_worker_ring_full_and_budget),
        cmocka_unit_test(test_worker_session_rules),
        cmocka_unit_test(test_worker_session_caps),
        cmocka_unit_test(test_writer_shards),
        cmocka_unit_test(test_writer_errors),
    };

    if (pcap_test_eal("test-pcap-store", "256") < 0) {
        return 1;
    }
    pool = pcap_test_pool("pcap_test_pool", 8191U);
    if (pool == NULL) {
        return 1;
    }
    return cmocka_run_group_tests(tests, NULL, NULL);
}
