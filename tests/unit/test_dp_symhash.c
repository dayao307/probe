#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>
#include <rte_mbuf.h>

#include "dp_symhash.h"
#include "pkt_meta.h"

static struct rte_mempool *g_pool;

static int setup(void **state)
{
    char *argv[] = {
        "test_dp_symhash", "--no-huge", "--no-pci", "--no-shconf", "-m", "64", "-l", "0",
        "--log-level=3",   NULL};

    (void)state;
    if (rte_eal_init((int)(sizeof(argv) / sizeof(argv[0])) - 1, argv) < 0) {
        return -1;
    }
    g_pool = rte_pktmbuf_pool_create("t_symhash", 63U, 0U, PKT_META_PRIV_SIZE,
                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    return g_pool == NULL ? -1 : 0;
}

static int teardown(void **state)
{
    (void)state;
    rte_mempool_free(g_pool);
    (void)rte_eal_cleanup();
    return 0;
}

static struct rte_mbuf *make(const uint8_t *frame, uint16_t length)
{
    struct rte_mbuf *mbuf = rte_pktmbuf_alloc(g_pool);
    char *data;

    assert_non_null(mbuf);
    data = rte_pktmbuf_append(mbuf, length);
    assert_non_null(data);
    memcpy(data, frame, length);
    return mbuf;
}

static uint32_t hash_of(const uint8_t *frame, uint16_t length)
{
    struct rte_mbuf *mbuf = make(frame, length);
    uint32_t hash = dp_symhash_compute(mbuf);

    rte_pktmbuf_free(mbuf);
    return hash;
}

/* 以太网头 + 可选 VLAN；返回 L3 偏移。 */
static uint16_t eth(uint8_t *frame, bool swap_mac, uint16_t vlans, uint16_t ether_type)
{
    static const uint8_t a[6] = {2, 0, 0, 0, 0, 1};
    static const uint8_t b[6] = {2, 0, 0, 0, 0, 2};
    uint16_t offset = 12U;
    uint16_t i;

    memcpy(frame, swap_mac ? b : a, 6U);
    memcpy(frame + 6, swap_mac ? a : b, 6U);
    for (i = 0U; i < vlans; i++) {
        frame[offset] = i == 0U && vlans == 2U ? 0x88 : 0x81;
        frame[offset + 1U] = i == 0U && vlans == 2U ? 0xa8 : 0x00;
        frame[offset + 2U] = 0U;
        frame[offset + 3U] = (uint8_t)(10U + i);
        offset = (uint16_t)(offset + 4U);
    }
    frame[offset] = (uint8_t)(ether_type >> 8);
    frame[offset + 1U] = (uint8_t)ether_type;
    return (uint16_t)(offset + 2U);
}

static uint16_t ipv4(uint8_t *frame, bool reverse, uint16_t vlans, uint8_t proto, uint16_t sport,
                     uint16_t dport, uint16_t frag)
{
    uint16_t l3 = eth(frame, reverse, vlans, 0x0800U);
    uint8_t *ip = frame + l3;
    const uint8_t src[4] = {10, 0, 0, 1};
    const uint8_t dst[4] = {192, 168, 1, 9};

    memset(ip, 0, 28U);
    ip[0] = 0x45;
    ip[6] = (uint8_t)(frag >> 8);
    ip[7] = (uint8_t)frag;
    ip[9] = proto;
    memcpy(ip + 12, reverse ? dst : src, 4U);
    memcpy(ip + 16, reverse ? src : dst, 4U);
    ip[20] = (uint8_t)((reverse ? dport : sport) >> 8);
    ip[21] = (uint8_t)(reverse ? dport : sport);
    ip[22] = (uint8_t)((reverse ? sport : dport) >> 8);
    ip[23] = (uint8_t)(reverse ? sport : dport);
    return (uint16_t)(l3 + 28U);
}

static void test_ipv4_symmetric(void **state)
{
    uint8_t f1[128];
    uint8_t f2[128];
    uint16_t n1;
    uint16_t n2;

    (void)state;
    n1 = ipv4(f1, false, 0U, 6U, 40000U, 80U, 0U);
    n2 = ipv4(f2, true, 0U, 6U, 40000U, 80U, 0U);
    assert_int_equal(hash_of(f1, n1), hash_of(f2, n2));
    /* 不同端口 / 协议应得到不同哈希（CRC32C 对这些输入不碰撞）。 */
    n2 = ipv4(f2, false, 0U, 6U, 40001U, 80U, 0U);
    assert_int_not_equal(hash_of(f1, n1), hash_of(f2, n2));
    n2 = ipv4(f2, false, 0U, 17U, 40000U, 80U, 0U);
    assert_int_not_equal(hash_of(f1, n1), hash_of(f2, n2));
    /* 同地址、端口互换的对称性。 */
    n1 = ipv4(f1, false, 0U, 17U, 53U, 53U, 0U);
    n2 = ipv4(f2, true, 0U, 17U, 53U, 53U, 0U);
    assert_int_equal(hash_of(f1, n1), hash_of(f2, n2));
}

static void test_vlan_and_fragment(void **state)
{
    uint8_t f1[128];
    uint8_t f2[128];
    uint16_t n1;
    uint16_t n2;

    (void)state;
    n1 = ipv4(f1, false, 0U, 6U, 1234U, 443U, 0U);
    n2 = ipv4(f2, true, 2U, 6U, 1234U, 443U, 0U);
    assert_int_equal(hash_of(f1, n1), hash_of(f2, n2));
    n2 = ipv4(f2, true, 1U, 6U, 1234U, 443U, 0U);
    assert_int_equal(hash_of(f1, n1), hash_of(f2, n2));
    /* 首片（MF）与后续分片（偏移）同哈希，且与端口无关。 */
    n1 = ipv4(f1, false, 0U, 17U, 1U, 2U, 0x2000U);
    n2 = ipv4(f2, true, 0U, 17U, 7U, 9U, 0x0010U);
    assert_int_equal(hash_of(f1, n1), hash_of(f2, n2));
}

static void test_ipv6_symmetric(void **state)
{
    uint8_t f1[128];
    uint8_t f2[128];
    uint16_t l3;
    int dir;

    (void)state;
    for (dir = 0; dir < 2; dir++) {
        uint8_t *frame = dir == 0 ? f1 : f2;
        uint8_t *ip;
        uint8_t a[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 1};
        uint8_t b[16] = {0x20, 0x01, 0x0d, 0xb8, [15] = 2};

        l3 = eth(frame, dir != 0, 0U, 0x86ddU);
        ip = frame + l3;
        memset(ip, 0, 44U);
        ip[0] = 0x60;
        ip[6] = 17U;
        memcpy(ip + 8, dir == 0 ? a : b, 16U);
        memcpy(ip + 24, dir == 0 ? b : a, 16U);
        ip[40] = dir == 0 ? 0x13 : 0x00;
        ip[41] = dir == 0 ? 0x88 : 0x35;
        ip[42] = dir == 0 ? 0x00 : 0x13;
        ip[43] = dir == 0 ? 0x35 : 0x88;
    }
    assert_int_equal(hash_of(f1, (uint16_t)(l3 + 44U)), hash_of(f2, (uint16_t)(l3 + 44U)));
}

static void test_non_ip_and_truncated(void **state)
{
    uint8_t f1[64];
    uint8_t f2[64];
    uint8_t buf[DP_MAX_BURST];
    struct rte_mbuf *packets[2];
    uint16_t n;

    (void)state;
    n = eth(f1, false, 0U, 0x0806U);
    memset(f1 + n, 0, 28U);
    n = eth(f2, true, 0U, 0x0806U);
    memset(f2 + n, 0, 28U);
    assert_int_equal(hash_of(f1, 42U), hash_of(f2, 42U));
    /* IPv4 头截断：退化为 MAC 哈希且不越界读。 */
    n = ipv4(f1, false, 0U, 6U, 1U, 2U, 0U);
    (void)n;
    (void)hash_of(f1, 20U);
    (void)hash_of(f1, 6U);
    packets[0] = make(f1, 20U);
    packets[1] = make(f2, 42U);
    assert_int_equal(dp_symhash_stage_process(NULL, packets, 2U, buf), 2U);
    assert_int_equal(buf[0], DP_NEXT_CONTINUE);
    assert_int_equal(pkt_meta_from_mbuf(packets[1])->symmetric_hash,
                     dp_symhash_compute(packets[1]));
    assert_int_equal(dp_symhash_stage_process(NULL, NULL, 1U, buf), 0U);
    rte_pktmbuf_free_bulk(packets, 2U);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ipv4_symmetric),
        cmocka_unit_test(test_vlan_and_fragment),
        cmocka_unit_test(test_ipv6_symmetric),
        cmocka_unit_test(test_non_ip_and_truncated),
    };

    return cmocka_run_group_tests(tests, setup, teardown);
}
