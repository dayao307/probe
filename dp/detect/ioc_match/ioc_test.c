/* author : devin_ai */
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>

#include "ioc_key.h"
#include "ioc_test_eal.h"

#define KEY(type, text) ((struct ioc_key){(const uint8_t *)(text), sizeof(text) - 1U, (type)})

static void test_prefixes(void **state)
{
    (void)state;
    const struct ioc_limits cfg = {
        .ipv4_rules = 4U, .ipv4_tbl8 = 1U, .ipv6_rules = 4U, .ipv6_tbl8 = 16U};
    struct ioc_table *table = ioc_create(&cfg, SOCKET_ID_ANY);
    assert_non_null(table);
    const struct ioc_key net4 = KEY(IOC_IPV4, "\xC0\x00\x02\xFF");
    const struct ioc_key host4 = KEY(IOC_IPV4, "\xC0\x00\x02\x01");
    const struct ioc_key colliding4 = KEY(IOC_IPV4, "\xC0\x00\x03\x01");
    const struct ioc_key net6 = KEY(IOC_IPV6, "\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\xff");
    const struct ioc_key host6 = KEY(IOC_IPV6, "\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01");
    const struct ioc_key other6 = KEY(IOC_IPV6, "\x20\x00\0\0\0\0\0\0\0\0\0\0\0\0\0\x01");
    assert_int_equal(ioc_add(table, &net4, 24U, 1U), 0);
    assert_int_equal(ioc_add(table, &host4, 32U, 2U), 0);
    assert_int_equal(ioc_add(table, &host4, 32U, IOC_ID_MAX), 0);
    assert_int_equal(ioc_add(table, &colliding4, 32U, 3U), -ENOSPC);
    assert_int_equal(ioc_add(table, &net4, 0U, 4U), 0);
    assert_int_equal(ioc_add(table, &net6, 48U, 5U), 0);
    assert_int_equal(ioc_add(table, &host6, 128U, 6U), 0);
    assert_int_equal(ioc_add(table, &host6, 128U, IOC_ID_MAX), 0);
    assert_int_equal(ioc_add(table, &other6, 0U, 7U), 0);
    assert_int_equal(ioc_add(table, &host6, 129U, 8U), -EINVAL);
    assert_int_equal(ioc_match(table, &host4, NULL), 0);
    assert_int_equal(ioc_rejected_capacity(table), 1U);
    ioc_seal(table);
    assert_int_equal(ioc_add(table, &host4, 32U, 1U), -EPERM);
    assert_int_equal(ioc_match(table, &host4, NULL), IOC_ID_MAX);
    assert_int_equal(ioc_match(table, &net4, NULL), 1U);
    assert_int_equal(ioc_match(table, &colliding4, NULL), 4U);
    assert_int_equal(ioc_match(table, &net6, NULL), 5U);
    assert_int_equal(ioc_match(table, &host6, NULL), IOC_ID_MAX);
    assert_int_equal(ioc_match(table, &other6, NULL), 7U);
    bool invalid = false;
    const struct ioc_key short_ip = {host6.data, 15U, IOC_IPV6};
    assert_int_equal(ioc_match(table, &short_ip, &invalid), 0U);
    assert_true(invalid);
    ioc_destroy(table);
}

static void test_domains(void **state)
{
    (void)state;
    const struct ioc_limits cfg = {.text_rules = 4U, .text_bytes = 96U};
    struct ioc_table *table = ioc_create(&cfg, SOCKET_ID_ANY);
    assert_non_null(table);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN_SUFFIX, "Example.TEST."), 0U, 1U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN_SUFFIX, "sub.example.test"), 0U, 2U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN, "sub.example.test"), 0U, 3U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN, "only.test"), 0U, 4U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN, "ONLY.TEST."), 0U, 5U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN, "capacity.test"), 0U, 6U), -ENOSPC);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN, ".bad.test"), 0U, 7U), -EINVAL);
    assert_int_equal(ioc_rejected_capacity(table), 1U);
    ioc_seal(table);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "example.test"), NULL), 1U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "A.SUB.EXAMPLE.TEST."), NULL), 2U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "sub.example.test"), NULL), 3U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "only.test"), NULL), 5U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "x.only.test"), NULL), 0U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "notexample.test"), NULL), 0U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "example.test.evil"), NULL), 0U);
    bool bad = false;
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "a..example.test"), &bad), 0U);
    assert_true(bad);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "example.test.."), &bad), 0U);
    assert_true(bad);
    ioc_destroy(table);
}

static void test_url_digest_and_arena(void **state)
{
    (void)state;
    const struct ioc_limits cfg = {.text_rules = 16U, .text_bytes = 240U};
    struct ioc_table *table = ioc_create(&cfg, SOCKET_ID_ANY);
    assert_non_null(table);
    const struct ioc_key url = KEY(IOC_URL, "HTTP://ExAmPlE.test.:00080/a/../path?x=%32#ignored");
    const struct ioc_key url_port = KEY(IOC_URL, "https://example.test:08443");
    assert_int_equal(ioc_add(table, &url, 0U, 1U), 0);
    assert_int_equal(ioc_add(table, &url_port, 0U, 2U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_URL, "http://user@example.test"), 0U, 3U), -EINVAL);
    assert_int_equal(ioc_add(table, &KEY(IOC_URL, "http://example.test:00000"), 0U, 3U), -EINVAL);
    assert_int_equal(ioc_add(table, &KEY(IOC_URL, "http://example.test:65536"), 0U, 3U), -EINVAL);
    assert_int_equal(ioc_add(table, &KEY(IOC_URL, "ftp://example.test"), 0U, 3U), -EINVAL);
    const struct ioc_key keys[] = {
        KEY(IOC_FILE_MD5, "0123456789abcdef0123456789abcdef"),
        KEY(IOC_TLS_JA3, "0123456789ABCDEF0123456789ABCDEF"),
        KEY(IOC_FILE_SHA1, "0123456789abcdef0123456789abcdef01234567"),
        KEY(IOC_CERT_SHA1, "0123456789abcdef0123456789abcdef01234567"),
        KEY(IOC_FILE_SHA256, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        KEY(IOC_CERT_SHA256, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
    };
    for (uint32_t i = 0U; i < RTE_DIM(keys); i++) {
        assert_int_equal(ioc_add(table, &keys[i], 0U, i + 3U), 0);
    }
    assert_int_equal(
        ioc_add(table, &KEY(IOC_URL, "http://different.test/arena-limited-path"), 0U, 10U),
        -ENOSPC);
    assert_int_equal(ioc_add(table, &KEY(IOC_TLS_JA3, "0123456789abcdef0123456789abcdeg"), 0U, 11U),
                     -EINVAL);
    ioc_seal(table);
    assert_int_equal(ioc_match(table, &KEY(IOC_URL, "http://example.test/path?x=2"), NULL), 1U);
    assert_int_equal(ioc_match(table, &KEY(IOC_URL, "https://example.test:8443/"), NULL), 2U);
    assert_int_equal(ioc_match(table, &KEY(IOC_URL, "https://example.test/path?x=2"), NULL), 0U);
    assert_int_equal(ioc_match(table, &KEY(IOC_URL, "http://example.test/PATH?x=2"), NULL), 0U);
    for (uint32_t i = 0U; i < RTE_DIM(keys); i++) {
        assert_int_equal(ioc_match(table, &keys[i], NULL), i + 3U);
    }
    assert_int_equal(ioc_match(table, &KEY(IOC_TLS_JA3, "0123456789abcdef0123456789abcdef"), NULL),
                     4U);
    ioc_destroy(table);
}

static void test_xxhash(void **state)
{
    (void)state;
    const uint8_t bytes[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    assert_int_equal(ioc_xxh64(bytes, 0U), UINT64_C(0xef46db3751d8e999));
    assert_int_equal(ioc_xxh64((const uint8_t *)"abc", 3U), UINT64_C(0x44bc2cf5ad770999));
    assert_int_equal(ioc_xxh64(bytes, sizeof(bytes) - 1U), UINT64_C(0xaaa46907d3047814));
}

static void stage_inputs(void *user, const struct pkt_meta *meta, struct ioc_inputs *out)
{
    (void)user;
    out->new_flow = meta->timestamp_tsc == 1U;
    out->keys[0] = KEY(IOC_DOMAIN, "sub.example.test");
    out->keys[1] = KEY(IOC_URL, "https://example.test");
    out->keys[2] = KEY(IOC_TLS_JA3, "invalid");
    out->count = IOC_BURST_KEYS_MAX + 1U;
}

static void test_dispatch(void **state)
{
    (void)state;
    const struct ioc_limits cfg = {.text_rules = 2U, .text_bytes = 64U};
    struct ioc_table *table = ioc_create(&cfg, SOCKET_ID_ANY);
    assert_non_null(table);
    assert_int_equal(ioc_add(table, &KEY(IOC_DOMAIN_SUFFIX, "example.test"), 0U, 1U), 0);
    assert_int_equal(ioc_add(table, &KEY(IOC_URL, "https://example.test"), 0U, 2U), 0);
    ioc_seal(table);
    struct ioc_worker worker = {.table = table, .inputs = stage_inputs};
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct rte_mempool *pool = rte_pktmbuf_pool_create("test_ioc_mbuf", 15U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert_non_null(pool);
    struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
    assert_non_null(packet);
    struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
    memset(meta, 0, sizeof(*meta));
    meta->timestamp_tsc = 1U;
    uint8_t next = UINT8_MAX;
    assert_int_equal(ioc_stage.process(&ctx, &packet, 1U, &next), 1U);
    assert_int_equal(next, DP_NEXT_CONTINUE);
    assert_int_equal(worker.hits, 2U);
    assert_int_equal(worker.invalid_keys, 6U);
    assert_int_equal(worker.dropped_keys, 1U);
    rte_pktmbuf_free(packet);
    rte_mempool_free(pool);
    ioc_destroy(table);
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8U) & 0xffU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8U) & 0xffU);
    p[2] = (uint8_t)((v >> 16U) & 0xffU);
    p[3] = (uint8_t)((v >> 24U) & 0xffU);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    put_le32(p, (uint32_t)(v & UINT32_C(0xffffffff)));
    put_le32(p + 4U, (uint32_t)(v >> 32U));
}

static uint32_t test_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = UINT32_C(0xffffffff);
    for (size_t i = 0U; i < len; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++) {
            crc = (crc & 1U) != 0U ? (UINT32_C(0xedb88320) ^ (crc >> 1U)) : (crc >> 1U);
        }
    }
    return crc ^ UINT32_C(0xffffffff);
}

static size_t build_test_snapshot(uint8_t *buf, size_t cap, uint32_t base_id)
{
    memset(buf, 0, cap);
    uint8_t *p = buf + IOC_SNAPSHOT_HEADER_SIZE;
    const uint8_t ip4[4] = {192U, 0U, 2U, 10U};
    const uint8_t dom[] = "c2.example.test";
    const uint8_t url[] = "http://c2.example.test/beacon";

    /* Record 1: IPv4 /32 */
    p[0] = (uint8_t)IOC_IPV4;
    p[1] = 32U;
    put_le16(p + 2U, 4U);
    put_le32(p + 4U, base_id);
    memcpy(p + 8U, ip4, 4U);
    p += 12U;

    /* Record 2: Domain suffix */
    p[0] = (uint8_t)IOC_DOMAIN_SUFFIX;
    p[1] = 0U;
    put_le16(p + 2U, (uint16_t)(sizeof(dom) - 1U));
    put_le32(p + 4U, base_id + 1U);
    memcpy(p + 8U, dom, sizeof(dom) - 1U);
    p += 8U + (sizeof(dom) - 1U);

    /* Record 3: URL */
    p[0] = (uint8_t)IOC_URL;
    p[1] = 0U;
    put_le16(p + 2U, (uint16_t)(sizeof(url) - 1U));
    put_le32(p + 4U, base_id + 2U);
    memcpy(p + 8U, url, sizeof(url) - 1U);
    p += 8U + (sizeof(url) - 1U);

    const size_t payload_len = (size_t)(p - (buf + IOC_SNAPSHOT_HEADER_SIZE));
    put_le32(buf + 0U, IOC_SNAPSHOT_MAGIC);
    put_le16(buf + 4U, IOC_SNAPSHOT_VERSION);
    put_le16(buf + 6U, 0U);
    put_le32(buf + 8U, 3U);
    put_le32(buf + 12U, 1U);   /* ipv4_rules */
    put_le32(buf + 16U, 1U);   /* ipv4_tbl8 */
    put_le32(buf + 20U, 0U);   /* ipv6_rules */
    put_le32(buf + 24U, 0U);   /* ipv6_tbl8 */
    put_le32(buf + 28U, 2U);   /* text_rules */
    put_le32(buf + 32U, 128U); /* text_bytes */
    put_le64(buf + 36U, (uint64_t)payload_len);
    put_le32(buf + 44U, test_crc32(buf + IOC_SNAPSHOT_HEADER_SIZE, payload_len));
    return IOC_SNAPSHOT_HEADER_SIZE + payload_len;
}

static void test_snapshot_load_and_corrupt(void **state)
{
    (void)state;
    uint8_t snap[256];
    const size_t len = build_test_snapshot(snap, sizeof(snap), 100U);

    struct ioc_limits lim;
    uint32_t count = 0U;
    assert_int_equal(ioc_load_validate(snap, len, &lim, &count), 0);
    assert_int_equal(count, 3U);
    assert_int_equal(lim.ipv4_rules, 1U);
    assert_int_equal(lim.text_rules, 2U);

    struct ioc_table *table = NULL;
    struct ioc_load_stats lstats;
    assert_int_equal(ioc_load_buffer(snap, len, SOCKET_ID_ANY, &table, &lstats), 0);
    assert_non_null(table);
    assert_true(ioc_is_sealed(table));
    assert_int_equal(lstats.loaded, 3U);
    assert_int_equal(lstats.rejected, 0U);
    assert_true(lstats.memory_bytes > 0U);

    const uint8_t ip4[4] = {192U, 0U, 2U, 10U};
    const struct ioc_key k_ip4 = {ip4, 4U, IOC_IPV4};
    assert_int_equal(ioc_match(table, &k_ip4, NULL), 100U);
    assert_int_equal(ioc_match(table, &KEY(IOC_DOMAIN, "a.c2.example.test"), NULL), 101U);
    assert_int_equal(ioc_match(table, &KEY(IOC_URL, "http://c2.example.test/beacon"), NULL), 102U);

    struct ioc_table_stats tstats;
    ioc_table_get_stats(table, &tstats);
    assert_int_equal(tstats.ipv4_rules, 1U);
    assert_int_equal(tstats.text_rules, 2U);
    assert_true(tstats.memory_bytes > 0U);
    ioc_destroy(table);

    /* 破坏 CRC、魔数、版本与截断均应拒绝且无泄漏。 */
    uint8_t bad[256];
    memcpy(bad, snap, len);
    bad[len - 1U] ^= 0xffU;
    assert_int_equal(ioc_load_validate(bad, len, NULL, NULL), -EBADMSG);
    assert_int_equal(ioc_load_buffer(bad, len, SOCKET_ID_ANY, &table, NULL), -EBADMSG);
    assert_null(table);

    memcpy(bad, snap, len);
    bad[0] = 'X';
    assert_int_equal(ioc_load_validate(bad, len, NULL, NULL), -EBADMSG);

    memcpy(bad, snap, len);
    put_le16(bad + 4U, 99U);
    assert_int_equal(ioc_load_validate(bad, len, NULL, NULL), -EPROTONOSUPPORT);

    assert_int_equal(ioc_load_validate(snap, len - 2U, NULL, NULL), -EBADMSG);
}

static void test_rcu_swap_and_reclaim(void **state)
{
    (void)state;
    struct ioc_manager mgr;
    assert_true(ioc_manager_init(&mgr, 2U));

    uint8_t snap1[256];
    uint8_t snap2[256];
    const size_t len1 = build_test_snapshot(snap1, sizeof(snap1), 10U);
    const size_t len2 = build_test_snapshot(snap2, sizeof(snap2), 200U);

    /* 未封存表拒绝发布。 */
    const struct ioc_limits lim = {.text_rules = 2U, .text_bytes = 64U};
    struct ioc_table *unsealed = ioc_create(&lim, SOCKET_ID_ANY);
    assert_non_null(unsealed);
    assert_int_equal(ioc_manager_publish(&mgr, unsealed, NULL), -EINVAL);
    ioc_destroy(unsealed);

    /* 发布第 1 代快照。 */
    struct ioc_load_stats st;
    assert_int_equal(ioc_manager_reload_buffer(&mgr, snap1, len1, SOCKET_ID_ANY, &st), 0);

    /* 读者 0 持有第 1 代快照期间，写者热替换为第 2 代；第 1 代不得提前释放。 */
    struct dp_rcu_reader r0;
    struct dp_rcu_reader r1;
    dp_rcu_reader_init(&r0);
    dp_rcu_reader_init(&r1);
    const struct ioc_table *t0 = ioc_manager_acquire(&mgr, &r0, 0U);
    assert_non_null(t0);
    assert_int_equal(ioc_match(t0, &KEY(IOC_DOMAIN, "x.c2.example.test"), NULL), 11U);

    assert_int_equal(ioc_manager_reload_buffer(&mgr, snap2, len2, SOCKET_ID_ANY, &st), 0);
    struct ioc_manager_stats mstats;
    ioc_manager_get_stats(&mgr, &mstats);
    assert_int_equal(mstats.generation, 2U);
    assert_int_equal(mstats.retired_pending, 1U);

    /* 读者 1 获取到第 2 代；读者 0 仍可安全读取第 1 代。 */
    const struct ioc_table *t1 = ioc_manager_acquire(&mgr, &r1, 1U);
    assert_int_equal(ioc_match(t1, &KEY(IOC_DOMAIN, "x.c2.example.test"), NULL), 201U);
    assert_int_equal(ioc_match(t0, &KEY(IOC_DOMAIN, "x.c2.example.test"), NULL), 11U);

    /* 读者 0 退出后，回收释放第 1 代。 */
    ioc_manager_release(&mgr, &r0);
    assert_int_equal(ioc_manager_reclaim(&mgr), 1U);
    ioc_manager_release(&mgr, &r1);

    /* 损坏快照加载失败时，当前第 2 代保持不受影响。 */
    snap2[len2 - 1U] ^= 0x55U;
    assert_int_equal(ioc_manager_reload_buffer(&mgr, snap2, len2, SOCKET_ID_ANY, &st), -EBADMSG);
    t1 = ioc_manager_acquire(&mgr, &r1, 1U);
    assert_int_equal(ioc_match(t1, &KEY(IOC_DOMAIN, "x.c2.example.test"), NULL), 201U);
    ioc_manager_release(&mgr, &r1);

    ioc_manager_get_stats(&mgr, &mstats);
    assert_int_equal(mstats.swaps_ok, 2U);
    assert_int_equal(mstats.swaps_failed, 2U);
    assert_int_equal(mstats.reclaimed, 1U);
    assert_int_equal(mstats.retired_pending, 0U);

    ioc_manager_destroy(&mgr);
}

struct rcu_reader_arg {
    struct ioc_manager *mgr;
    uint16_t slot;
    _Atomic bool *stop;
    uint64_t lookups;
    uint64_t bad_hits;
};

static void *rcu_reader_thread(void *arg)
{
    struct rcu_reader_arg *ra = arg;
    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    const struct ioc_key dom = KEY(IOC_DOMAIN, "sub.c2.example.test");

    while (!atomic_load_explicit(ra->stop, memory_order_acquire)) {
        const struct ioc_table *t = ioc_manager_acquire(ra->mgr, &reader, ra->slot);
        if (t != NULL) {
            const uint32_t id = ioc_match(t, &dom, NULL);
            if (id != 101U && id != 201U) {
                ra->bad_hits++;
            }
            ra->lookups++;
        }
        ioc_manager_release(ra->mgr, &reader);
    }
    return NULL;
}

static size_t build_text_only_snapshot(uint8_t *buf, size_t cap, uint32_t base_id)
{
    memset(buf, 0, cap);
    uint8_t *p = buf + IOC_SNAPSHOT_HEADER_SIZE;
    const uint8_t dom[] = "c2.example.test";
    const uint8_t url[] = "http://c2.example.test/beacon";

    p[0] = (uint8_t)IOC_DOMAIN_SUFFIX;
    p[1] = 0U;
    put_le16(p + 2U, (uint16_t)(sizeof(dom) - 1U));
    put_le32(p + 4U, base_id + 1U);
    memcpy(p + 8U, dom, sizeof(dom) - 1U);
    p += 8U + (sizeof(dom) - 1U);

    p[0] = (uint8_t)IOC_URL;
    p[1] = 0U;
    put_le16(p + 2U, (uint16_t)(sizeof(url) - 1U));
    put_le32(p + 4U, base_id + 2U);
    memcpy(p + 8U, url, sizeof(url) - 1U);
    p += 8U + (sizeof(url) - 1U);

    const size_t payload_len = (size_t)(p - (buf + IOC_SNAPSHOT_HEADER_SIZE));
    put_le32(buf + 0U, IOC_SNAPSHOT_MAGIC);
    put_le16(buf + 4U, IOC_SNAPSHOT_VERSION);
    put_le16(buf + 6U, 0U);
    put_le32(buf + 8U, 2U);
    put_le32(buf + 28U, 2U);
    put_le32(buf + 32U, 128U);
    put_le64(buf + 36U, (uint64_t)payload_len);
    put_le32(buf + 44U, test_crc32(buf + IOC_SNAPSHOT_HEADER_SIZE, payload_len));
    return IOC_SNAPSHOT_HEADER_SIZE + payload_len;
}

static void test_rcu_concurrent(void **state)
{
    (void)state;
    struct ioc_manager mgr;
    assert_true(ioc_manager_init(&mgr, 2U));

    uint8_t snap_a[256];
    uint8_t snap_b[256];
    const size_t len_a = build_text_only_snapshot(snap_a, sizeof(snap_a), 100U);
    const size_t len_b = build_text_only_snapshot(snap_b, sizeof(snap_b), 200U);
    assert_int_equal(ioc_manager_reload_buffer(&mgr, snap_a, len_a, SOCKET_ID_ANY, NULL), 0);

    _Atomic bool stop = false;
    struct rcu_reader_arg args[2] = {
        {.mgr = &mgr, .slot = 0U, .stop = &stop},
        {.mgr = &mgr, .slot = 1U, .stop = &stop},
    };
    pthread_t tids[2];
    assert_int_equal(pthread_create(&tids[0], NULL, rcu_reader_thread, &args[0]), 0);
    assert_int_equal(pthread_create(&tids[1], NULL, rcu_reader_thread, &args[1]), 0);

    int swap_rc = 0;
    for (int i = 0; i < 16 && swap_rc == 0; i++) {
        const uint8_t *buf = (i & 1) == 0 ? snap_b : snap_a;
        const size_t len = (i & 1) == 0 ? len_b : len_a;
        int rc = ioc_manager_reload_buffer(&mgr, buf, len, SOCKET_ID_ANY, NULL);
        while (rc == -EAGAIN) {
            sched_yield();
            (void)ioc_manager_reclaim(&mgr);
            rc = ioc_manager_reload_buffer(&mgr, buf, len, SOCKET_ID_ANY, NULL);
        }
        swap_rc = rc;
        usleep(500U);
    }

    atomic_store_explicit(&stop, true, memory_order_release);
    assert_int_equal(pthread_join(tids[0], NULL), 0);
    assert_int_equal(pthread_join(tids[1], NULL), 0);

    assert_int_equal(swap_rc, 0);
    assert_true(args[0].lookups > 0U && args[1].lookups > 0U);
    assert_int_equal(args[0].bad_hits, 0U);
    assert_int_equal(args[1].bad_hits, 0U);
    ioc_manager_destroy(&mgr);
}

static void stage_rcu_inputs(void *user, const struct pkt_meta *meta, struct ioc_inputs *out)
{
    (void)user;
    (void)meta;
    out->new_flow = false;
    out->keys[0] = KEY(IOC_DOMAIN, "x.c2.example.test");
    out->count = 1U;
}

static void stage_rcu_hit(void *user, const struct pkt_meta *meta, enum ioc_hit_site site,
                          enum ioc_kind kind, uint32_t id)
{
    (void)meta;
    (void)site;
    (void)kind;
    uint32_t *last_id = user;
    *last_id = id;
}

static void test_stage_rcu_hot_swap(void **state)
{
    (void)state;
    struct ioc_manager mgr;
    assert_true(ioc_manager_init(&mgr, 1U));

    uint8_t snap1[256];
    uint8_t snap2[256];
    const size_t len1 = build_text_only_snapshot(snap1, sizeof(snap1), 300U);
    const size_t len2 = build_text_only_snapshot(snap2, sizeof(snap2), 400U);
    assert_int_equal(ioc_manager_reload_buffer(&mgr, snap1, len1, SOCKET_ID_ANY, NULL), 0);

    uint32_t last_id = 0U;
    struct ioc_worker worker = {
        .manager = &mgr,
        .inputs = stage_rcu_inputs,
        .hit = stage_rcu_hit,
        .user = &last_id,
        .rcu_slot = 0U,
    };
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "test_ioc_rcu_mbuf", 15U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert_non_null(pool);
    struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
    assert_non_null(packet);
    memset(pkt_meta_from_mbuf(packet), 0, sizeof(struct pkt_meta));

    uint8_t next = UINT8_MAX;
    assert_int_equal(ioc_stage.process(&ctx, &packet, 1U, &next), 1U);
    assert_int_equal(next, DP_NEXT_CONTINUE);
    assert_int_equal(last_id, 301U);

    assert_int_equal(ioc_manager_reload_buffer(&mgr, snap2, len2, SOCKET_ID_ANY, NULL), 0);
    assert_int_equal(ioc_stage.process(&ctx, &packet, 1U, &next), 1U);
    assert_int_equal(last_id, 401U);
    assert_int_equal(worker.hits, 2U);

    struct ioc_manager_stats mstats;
    ioc_manager_get_stats(&mgr, &mstats);
    assert_int_equal(mstats.reclaimed, 1U);
    assert_int_equal(mstats.retired_pending, 0U);

    rte_pktmbuf_free(packet);
    rte_mempool_free(pool);
    ioc_manager_destroy(&mgr);
}

int main(void)
{
    if (ioc_test_eal_init("test-ioc") < 0) {
        return 1;
    }
    const struct CMUnitTest cases[] = {
        cmocka_unit_test(test_prefixes),
        cmocka_unit_test(test_domains),
        cmocka_unit_test(test_url_digest_and_arena),
        cmocka_unit_test(test_xxhash),
        cmocka_unit_test(test_dispatch),
        cmocka_unit_test(test_snapshot_load_and_corrupt),
        cmocka_unit_test(test_rcu_swap_and_reclaim),
        cmocka_unit_test(test_rcu_concurrent),
        cmocka_unit_test(test_stage_rcu_hot_swap),
    };
    const int rc = cmocka_run_group_tests(cases, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
