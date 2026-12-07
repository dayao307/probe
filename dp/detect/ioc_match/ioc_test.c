/* author : devin_ai */
#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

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
    };
    const int rc = cmocka_run_group_tests(cases, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
