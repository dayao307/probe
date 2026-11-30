#define _GNU_SOURCE

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>
#include <ndpi_api.h>
#include <rte_byteorder.h>

#include "../decode/test_mbuf.h"
#include "../flow/reasm_test_eal.h"
#include "app_ndpi.h"
#include "app_sig.h"
#include "flow.h"

/* 构造带单个 SNI 扩展的最小合法 TLS 1.2 ClientHello。
 * Build a minimal valid TLS 1.2 ClientHello containing one SNI extension. */
static size_t build_tls_client_hello(uint8_t *buf, size_t cap, const char *sni)
{
    size_t sni_len = strlen(sni);
    size_t sni_ext_len = 2U + 3U + sni_len;
    size_t exts_len = 4U + sni_ext_len;
    size_t body_len = 2U + 32U + 1U + 2U + 2U + 1U + 1U + 2U + exts_len;
    size_t total = 5U + 4U + body_len;
    assert_true(total <= cap);

    size_t p = 0U;
    buf[p++] = 0x16U; /* Handshake */
    buf[p++] = 0x03U;
    buf[p++] = 0x01U;
    buf[p++] = (uint8_t)((4U + body_len) >> 8U);
    buf[p++] = (uint8_t)(4U + body_len);

    buf[p++] = 0x01U; /* ClientHello */
    buf[p++] = (uint8_t)(body_len >> 16U);
    buf[p++] = (uint8_t)(body_len >> 8U);
    buf[p++] = (uint8_t)body_len;

    buf[p++] = 0x03U;
    buf[p++] = 0x03U;
    memset(buf + p, 0x5AU, 32U);
    p += 32U;
    buf[p++] = 0U;    /* session_id len */
    buf[p++] = 0U;    /* cipher_suites len hi */
    buf[p++] = 2U;    /* cipher_suites len lo */
    buf[p++] = 0x13U; /* TLS_AES_128_GCM_SHA256 */
    buf[p++] = 0x01U;
    buf[p++] = 1U; /* compression methods len */
    buf[p++] = 0U; /* null */

    buf[p++] = (uint8_t)(exts_len >> 8U);
    buf[p++] = (uint8_t)exts_len;
    buf[p++] = 0x00U; /* extension server_name */
    buf[p++] = 0x00U;
    buf[p++] = (uint8_t)(sni_ext_len >> 8U);
    buf[p++] = (uint8_t)sni_ext_len;
    buf[p++] = (uint8_t)((3U + sni_len) >> 8U);
    buf[p++] = (uint8_t)(3U + sni_len);
    buf[p++] = 0x00U; /* host_name */
    buf[p++] = (uint8_t)(sni_len >> 8U);
    buf[p++] = (uint8_t)sni_len;
    memcpy(buf + p, sni, sni_len);
    p += sni_len;
    return p;
}

/* 构造带单个标准查询的 DNS 请求载荷。 / Build a minimal standard DNS query payload. */
static size_t build_dns_query(uint8_t *buf, size_t cap, const char *domain)
{
    size_t p = 0U;
    assert_true(cap >= 64U);
    memset(buf, 0, 12U);
    buf[0] = 0x12U;
    buf[1] = 0x34U;
    buf[2] = 0x01U; /* RD=1, QR=0 */
    buf[5] = 0x01U; /* QDCOUNT=1 */
    p = 12U;

    const char *cur = domain;
    while (*cur != '\0') {
        const char *dot = strchr(cur, '.');
        size_t llen = dot != NULL ? (size_t)(dot - cur) : strlen(cur);
        assert_true(llen > 0U && llen <= 63U && p + 1U + llen + 5U <= cap);
        buf[p++] = (uint8_t)llen;
        memcpy(buf + p, cur, llen);
        p += llen;
        if (dot == NULL) {
            break;
        }
        cur = dot + 1;
    }
    buf[p++] = 0x00U;
    buf[p++] = 0x00U;
    buf[p++] = 0x01U; /* QTYPE A */
    buf[p++] = 0x00U;
    buf[p++] = 0x01U; /* QCLASS IN */
    return p;
}

static struct pkt_flow_key make_v4_key(const char *src, const char *dst, uint16_t sport,
                                       uint16_t dport, uint8_t proto)
{
    struct pkt_flow_key k = {0};
    k.ip_version = 4U;
    k.l4_proto = proto;
    assert_int_equal(inet_pton(AF_INET, src, &k.address.ipv4.src), 1);
    assert_int_equal(inet_pton(AF_INET, dst, &k.address.ipv4.dst), 1);
    k.src_port = rte_cpu_to_be_16(sport);
    k.dst_port = rte_cpu_to_be_16(dport);
    return k;
}

static struct pkt_flow_key make_v6_key(const char *src, const char *dst, uint16_t sport,
                                       uint16_t dport, uint8_t proto)
{
    struct pkt_flow_key k = {0};
    k.ip_version = 6U;
    k.l4_proto = proto;
    assert_int_equal(inet_pton(AF_INET6, src, k.address.ipv6.src), 1);
    assert_int_equal(inet_pton(AF_INET6, dst, k.address.ipv6.dst), 1);
    k.src_port = rte_cpu_to_be_16(sport);
    k.dst_port = rte_cpu_to_be_16(dport);
    return k;
}

static void domain_matching_exact_suffix_and_norm(void **state)
{
    (void)state;
    const struct app_sig_domain_def domains[] = {
        {.app_id = 32768U, .domain = "*.qq.com"},
        {.app_id = 32769U, .domain = "*.weixin.qq.com"},
        {.app_id = 32770U, .domain = "pay.weixin.qq.com."},
    };
    const struct app_sig_bundle bundle = {
        .version = 1U,
        .domains = domains,
        .domain_count = sizeof(domains) / sizeof(domains[0]),
    };
    struct app_sig_snapshot *snap = NULL;
    char err[APP_SIG_ERR_MAX] = {0};
    assert_int_equal(app_sig_snapshot_build(&bundle, &snap, err, sizeof(err)), APP_SIG_OK);
    assert_non_null(snap);

    struct app_sig_match hit = {0};
    /* 精确匹配优先于后缀。 / Exact match takes precedence over suffix. */
    assert_true(app_sig_match_domain(snap, "pay.weixin.qq.com", 17U, APP_DOMAIN_TLS_SNI, &hit));
    assert_int_equal(hit.app_id, 32770U);
    assert_int_equal(hit.basis, APP_BASIS_SIG_SNI);

    /* 最长后缀优先于更短后缀。 / Longest suffix wins over shorter suffix. */
    assert_true(
        app_sig_match_domain(snap, "szshort.weixin.qq.com", 21U, APP_DOMAIN_HTTP_HOST, &hit));
    assert_int_equal(hit.app_id, 32769U);
    assert_int_equal(hit.basis, APP_BASIS_SIG_DOMAIN);

    /* 后缀规则同时匹配根域名本身。 / Wildcard suffix also matches apex domain. */
    assert_true(app_sig_match_domain(snap, "weixin.qq.com", 13U, APP_DOMAIN_DNS_QNAME, &hit));
    assert_int_equal(hit.app_id, 32769U);

    assert_true(app_sig_match_domain(snap, "news.qq.com", 11U, APP_DOMAIN_HTTP_HOST, &hit));
    assert_int_equal(hit.app_id, 32768U);

    /* 非标签边界不应误匹配（notqq.com 不匹配 *.qq.com）。 / Respect label boundary. */
    assert_false(app_sig_match_domain(snap, "notqq.com", 9U, APP_DOMAIN_HTTP_HOST, &hit));
    assert_false(app_sig_match_domain(snap, "example.org", 11U, APP_DOMAIN_TLS_SNI, &hit));
    app_sig_snapshot_destroy(snap);
}

static void ip_lpm_ipv4_ipv6_and_proto(void **state)
{
    (void)state;
    const char json[] = "{"
                        "\"version\": 2,"
                        "\"ip_prefixes\": ["
                        "  {\"cidr\": \"0.0.0.0/0\", \"app_id\": 32800, \"side\": \"dst\"},"
                        "  {\"cidr\": \"101.226.0.0/16\", \"app_id\": 32801, \"side\": \"dst\"},"
                        "  {\"cidr\": \"101.226.129.0/24\", \"app_id\": 32802, \"side\": \"dst\", "
                        "\"proto\": \"tcp\"},"
                        "  {\"cidr\": \"101.226.129.5/32\", \"app_id\": 32803, \"side\": \"dst\"},"
                        "  {\"cidr\": \"10.50.0.0/16\", \"app_id\": 32804, \"side\": \"src\"},"
                        "  {\"cidr\": \"2001:db8::/32\", \"app_id\": 32810, \"side\": \"dst\"},"
                        "  {\"cidr\": \"2001:db8:abcd::/48\", \"app_id\": 32811, \"side\": "
                        "\"dst\", \"proto\": \"udp\"}"
                        "]"
                        "}";
    struct app_sig_snapshot *snap = NULL;
    char err[APP_SIG_ERR_MAX] = {0};
    assert_int_equal(app_sig_snapshot_from_json(json, sizeof(json) - 1U, &snap, err, sizeof(err)),
                     APP_SIG_OK);

    struct app_sig_match hit = {0};
    struct pkt_flow_key k = make_v4_key("192.0.2.1", "101.226.129.5", 50000U, 443U, IPPROTO_TCP);
    assert_true(app_sig_match_ip(snap, &k, &hit));
    assert_int_equal(hit.app_id, 32803U);
    assert_int_equal(hit.basis, APP_BASIS_SIG_IP);

    k = make_v4_key("192.0.2.1", "101.226.129.9", 50000U, 443U, IPPROTO_TCP);
    assert_true(app_sig_match_ip(snap, &k, &hit));
    assert_int_equal(hit.app_id, 32802U);

    /* 同 /24 但协议为 UDP，应回退到 /16。 / Same /24 but UDP falls back to /16. */
    k = make_v4_key("192.0.2.1", "101.226.129.9", 50000U, 443U, IPPROTO_UDP);
    assert_true(app_sig_match_ip(snap, &k, &hit));
    assert_int_equal(hit.app_id, 32801U);

    /* 兜底 /0。 / Fallback /0. */
    k = make_v4_key("192.0.2.1", "198.51.100.7", 50000U, 443U, IPPROTO_UDP);
    assert_true(app_sig_match_ip(snap, &k, &hit));
    assert_int_equal(hit.app_id, 32800U);

    /* IPv6 LPM + 协议区分。 / IPv6 LPM with protocol differentiation. */
    struct pkt_flow_key k6 =
        make_v6_key("2001:db8:1::1", "2001:db8:abcd::42", 50000U, 443U, IPPROTO_UDP);
    assert_true(app_sig_match_ip(snap, &k6, &hit));
    assert_int_equal(hit.app_id, 32811U);

    k6 = make_v6_key("2001:db8:1::1", "2001:db8:abcd::42", 50000U, 443U, IPPROTO_TCP);
    assert_true(app_sig_match_ip(snap, &k6, &hit));
    assert_int_equal(hit.app_id, 32810U);

    app_sig_snapshot_destroy(snap);
}

static void extract_tls_sni_http_host_dns_qname(void **state)
{
    (void)state;
    uint8_t buf[512];
    char out[APP_SIG_MAX_DOMAIN_LEN + 1U];
    size_t out_len = 0U;

    size_t tls_len = build_tls_client_hello(buf, sizeof(buf), "SzShort.WeiXin.QQ.COM.");
    assert_int_equal(
        app_sig_extract_domain(IPPROTO_TCP, buf, (uint32_t)tls_len, out, sizeof(out), &out_len),
        APP_DOMAIN_TLS_SNI);
    assert_string_equal(out, "szshort.weixin.qq.com");
    assert_int_equal(out_len, strlen("szshort.weixin.qq.com"));

    /* 截断的 TLS 包必须安全拒绝。 / Truncated TLS must fail safely. */
    assert_int_equal(app_sig_extract_domain(IPPROTO_TCP, buf, (uint32_t)(tls_len - 5U), out,
                                            sizeof(out), &out_len),
                     APP_DOMAIN_NONE);

    const char http[] = "GET /index HTTP/1.1\r\nhOsT: Api.FeiShu.CN:8443 \r\nUser-Agent: x\r\n\r\n";
    assert_int_equal(app_sig_extract_domain(IPPROTO_TCP, (const uint8_t *)http,
                                            (uint32_t)(sizeof(http) - 1U), out, sizeof(out),
                                            &out_len),
                     APP_DOMAIN_HTTP_HOST);
    assert_string_equal(out, "api.feishu.cn");

    size_t dns_len = build_dns_query(buf, sizeof(buf), "Meet.DingTalk.COM");
    assert_int_equal(
        app_sig_extract_domain(IPPROTO_UDP, buf, (uint32_t)dns_len, out, sizeof(out), &out_len),
        APP_DOMAIN_DNS_QNAME);
    assert_string_equal(out, "meet.dingtalk.com");

    /* DNS 响应包（QR=1）应跳过。 / DNS responses must be skipped. */
    buf[2] |= 0x80U;
    assert_int_equal(
        app_sig_extract_domain(IPPROTO_UDP, buf, (uint32_t)dns_len, out, sizeof(out), &out_len),
        APP_DOMAIN_NONE);
}

static void custom_app_predicates_and_priority(void **state)
{
    (void)state;
    const char json[] = "{"
                        "\"version\": 3,"
                        "\"custom_apps\": ["
                        "  {"
                        "    \"rule_id\": 20,"
                        "    \"app_id\": 49153,"
                        "    \"name\": \"BroadERP\","
                        "    \"category\": \"Enterprise\","
                        "    \"priority\": 50,"
                        "    \"proto\": \"tcp\","
                        "    \"cidr\": \"10.20.0.0/16\","
                        "    \"port_min\": 9400,"
                        "    \"port_max\": 9500"
                        "  },"
                        "  {"
                        "    \"rule_id\": 10,"
                        "    \"app_id\": 49152,"
                        "    \"name\": \"FinanceERP\","
                        "    \"category\": \"Finance\","
                        "    \"priority\": 10,"
                        "    \"proto\": \"tcp\","
                        "    \"cidr\": \"10.20.1.0/24\","
                        "    \"port\": 9443,"
                        "    \"domain\": \"*.erp.corp.local\","
                        "    \"payload\": \"erp-magic\","
                        "    \"payload_caseless\": true,"
                        "    \"payload_offset\": 4,"
                        "    \"payload_depth\": 32"
                        "  },"
                        "  {"
                        "    \"rule_id\": 30,"
                        "    \"app_id\": 49154,"
                        "    \"name\": \"BinProto\","
                        "    \"priority\": 20,"
                        "    \"proto\": \"udp\","
                        "    \"payload_hex\": \"deadbeef\""
                        "  }"
                        "]"
                        "}";
    struct app_sig_snapshot *snap = NULL;
    char err[APP_SIG_ERR_MAX] = {0};
    assert_int_equal(app_sig_snapshot_from_json(json, sizeof(json) - 1U, &snap, err, sizeof(err)),
                     APP_SIG_OK);

    struct pkt_flow_key k = make_v4_key("192.168.1.10", "10.20.1.50", 51000U, 9443U, IPPROTO_TCP);
    const uint8_t pay[] = "HDR:ERP-MAGIC-V2";
    struct app_sig_match hit = {0};

    /* 全部条件满足时，高优先级规则 10 胜出。 / Higher priority rule 10 wins. */
    assert_true(app_sig_match_custom(snap, &k, "fin.erp.corp.local", 18U, pay,
                                     (uint32_t)(sizeof(pay) - 1U), &hit));
    assert_int_equal(hit.app_id, 49152U);
    assert_int_equal(hit.rule_id, 10U);
    assert_int_equal(hit.basis, APP_BASIS_CUSTOM);

    const char *name = NULL;
    const char *cat = NULL;
    assert_true(app_sig_lookup_app(snap, 49152U, &name, &cat));
    assert_string_equal(name, "FinanceERP");
    assert_string_equal(cat, "Finance");

    /* 载荷不匹配时退到规则 20。 / Payload mismatch falls through to rule 20. */
    const uint8_t other_pay[] = "OTHER";
    assert_true(app_sig_match_custom(snap, &k, "fin.erp.corp.local", 18U, other_pay,
                                     (uint32_t)(sizeof(other_pay) - 1U), &hit));
    assert_int_equal(hit.app_id, 49153U);
    assert_int_equal(hit.rule_id, 20U);

    /* 二进制 hex 载荷匹配。 / Binary hex payload rule match. */
    struct pkt_flow_key ku = make_v4_key("192.168.1.10", "1.2.3.4", 12345U, 5555U, IPPROTO_UDP);
    const uint8_t bin[] = {0x00U, 0x01U, 0xdeU, 0xadU, 0xbeU, 0xefU, 0x02U};
    assert_true(app_sig_match_custom(snap, &ku, NULL, 0U, bin, sizeof(bin), &hit));
    assert_int_equal(hit.app_id, 49154U);
    assert_int_equal(hit.rule_id, 30U);

    app_sig_snapshot_destroy(snap);
}

static void json_validation_and_atomic_reject(void **state)
{
    (void)state;
    struct app_sig_manager mgr;
    assert_true(app_sig_manager_init(&mgr, 4U));

    struct app_sig_snapshot *builtin = NULL;
    char err[APP_SIG_ERR_MAX] = {0};
    assert_int_equal(app_sig_snapshot_builtin(&builtin, err, sizeof(err)), APP_SIG_OK);
    assert_int_equal(app_sig_manager_swap(&mgr, builtin, NULL, err, sizeof(err)), APP_SIG_OK);

    /* 多种非法 JSON 均须原子拒绝且不破坏当前快照。 / Invalid reloads must preserve active snap. */
    const char *bad_cases[] = {
        "{bad json",
        "{\"domains\": [{\"domain\": \"a..b.com\", \"app_id\": 32768}]}",
        "{\"domains\": [{\"domain\": \"a.com\", \"app_id\": 32768}, "
        "{\"domain\": \"A.COM\", \"app_id\": 32769}]}",
        "{\"ip_prefixes\": [{\"cidr\": \"10.0.0.1/33\", \"app_id\": 32768}]}",
        "{\"custom_apps\": [{\"rule_id\": 1, \"app_id\": 49152}]}",
        "{\"custom_apps\": [{\"rule_id\": 1, \"app_id\": 49152, \"port_min\": 90, \"port_max\": "
        "80}]}",
        "{\"custom_apps\": [{\"rule_id\": 1, \"app_id\": 49152, \"payload_hex\": \"abc\"}]}",
    };
    for (size_t i = 0U; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        assert_int_not_equal(app_sig_manager_reload_json(&mgr, bad_cases[i], strlen(bad_cases[i]),
                                                         NULL, err, sizeof(err)),
                             APP_SIG_OK);
    }

    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    const struct app_sig_snapshot *snap = app_sig_manager_acquire(&mgr, &reader, 0U);
    assert_non_null(snap);
    assert_int_equal(app_sig_snapshot_version(snap), 1U);
    struct app_sig_match hit = {0};
    assert_true(app_sig_match_domain(snap, "sz.weixin.qq.com", 16U, APP_DOMAIN_TLS_SNI, &hit));
    assert_int_equal(hit.app_id, 32768U);
    app_sig_manager_release(&mgr, &reader);

    struct app_sig_manager_stats st = {0};
    app_sig_manager_get_stats(&mgr, &st);
    assert_int_equal(st.swaps_ok, 1U);
    assert_int_equal(st.swaps_failed, sizeof(bad_cases) / sizeof(bad_cases[0]));
    app_sig_manager_destroy(&mgr);
}

struct rcu_reader_arg {
    struct app_sig_manager *mgr;
    uint16_t slot;
    _Atomic bool *stop;
    _Atomic uint64_t reads;
    bool error;
};

static void *rcu_reader_thread(void *arg)
{
    struct rcu_reader_arg *ctx = arg;
    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    while (!atomic_load_explicit(ctx->stop, memory_order_acquire)) {
        const struct app_sig_snapshot *snap = app_sig_manager_acquire(ctx->mgr, &reader, ctx->slot);
        if (snap != NULL) {
            uint64_t ver = app_sig_snapshot_version(snap);
            struct app_sig_match hit = {0};
            if (!app_sig_match_domain(snap, "hot.reload.test", 15U, APP_DOMAIN_TLS_SNI, &hit) ||
                hit.app_id != (uint16_t)(APP_ID_SIG_BASE + (ver % 1000U))) {
                ctx->error = true;
            }
            atomic_fetch_add_explicit(&ctx->reads, 1U, memory_order_relaxed);
        }
        app_sig_manager_release(ctx->mgr, &reader);
    }
    return NULL;
}

static void rcu_hot_reload_multithread_stress(void **state)
{
    (void)state;
    struct app_sig_manager mgr;
    assert_true(app_sig_manager_init(&mgr, 2U));

    char json[256];
    char err[APP_SIG_ERR_MAX] = {0};
    (void)snprintf(json, sizeof(json),
                   "{\"version\":1,\"domains\":[{\"domain\":\"hot.reload.test\",\"app_id\":%u}]}",
                   APP_ID_SIG_BASE + 1U);
    assert_int_equal(app_sig_manager_reload_json(&mgr, json, strlen(json), NULL, err, sizeof(err)),
                     APP_SIG_OK);

    _Atomic bool stop = false;
    struct rcu_reader_arg args[2] = {
        {.mgr = &mgr, .slot = 0U, .stop = &stop, .reads = 0U},
        {.mgr = &mgr, .slot = 1U, .stop = &stop, .reads = 0U},
    };
    pthread_t threads[2];
    assert_int_equal(pthread_create(&threads[0], NULL, rcu_reader_thread, &args[0]), 0);
    assert_int_equal(pthread_create(&threads[1], NULL, rcu_reader_thread, &args[1]), 0);

    /* 等待两个读线程均进入稳态读取再启动高频热更新。 / Wait until both readers are active. */
    for (unsigned wait = 0U; wait < 2000U; wait++) {
        if (atomic_load_explicit(&args[0].reads, memory_order_relaxed) > 0U &&
            atomic_load_explicit(&args[1].reads, memory_order_relaxed) > 0U) {
            break;
        }
        (void)usleep(500U);
    }

    for (uint32_t ver = 2U; ver <= 60U; ver++) {
        (void)snprintf(
            json, sizeof(json),
            "{\"version\":%u,\"domains\":[{\"domain\":\"hot.reload.test\",\"app_id\":%u}]}", ver,
            APP_ID_SIG_BASE + ver);
        enum app_sig_load_status st = APP_SIG_ERR_BUSY;
        for (unsigned retry = 0U; retry < 200U && st == APP_SIG_ERR_BUSY; retry++) {
            uint64_t elapsed = 0U;
            st = app_sig_manager_reload_json(&mgr, json, strlen(json), &elapsed, err, sizeof(err));
            if (st == APP_SIG_ERR_BUSY) {
                (void)usleep(1000U);
            }
        }
        assert_int_equal(st, APP_SIG_OK);
    }

    atomic_store_explicit(&stop, true, memory_order_release);
    assert_int_equal(pthread_join(threads[0], NULL), 0);
    assert_int_equal(pthread_join(threads[1], NULL), 0);
    assert_false(args[0].error);
    assert_false(args[1].error);
    assert_true(atomic_load_explicit(&args[0].reads, memory_order_relaxed) > 0U &&
                atomic_load_explicit(&args[1].reads, memory_order_relaxed) > 0U);

    (void)app_sig_manager_reclaim(&mgr);
    struct app_sig_manager_stats st = {0};
    app_sig_manager_get_stats(&mgr, &st);
    assert_int_equal(st.version, 60U);
    assert_int_equal(st.swaps_ok, 60U);
    assert_int_equal(st.retired_pending, 0U);
    assert_int_equal(st.reclaimed, 59U);
    app_sig_manager_destroy(&mgr);
}

static void send_v4_packet(struct app_ndpi_worker *worker, struct dp_flow *flow, uint8_t proto,
                           const char *src_ip, const char *dst_ip, uint16_t sport, uint16_t dport,
                           const uint8_t *payload, uint16_t payload_len)
{
    uint8_t ip[1500] = {0};
    uint16_t l4_len = proto == IPPROTO_TCP ? 20U : 8U;
    uint16_t total = (uint16_t)(20U + l4_len + payload_len);
    assert_true(total <= sizeof(ip));
    ip[0] = 0x45U;
    ip[2] = (uint8_t)(total >> 8U);
    ip[3] = (uint8_t)total;
    ip[8] = 64U;
    ip[9] = proto;
    assert_int_equal(inet_pton(AF_INET, src_ip, ip + 12U), 1);
    assert_int_equal(inet_pton(AF_INET, dst_ip, ip + 16U), 1);
    ip[20] = (uint8_t)(sport >> 8U);
    ip[21] = (uint8_t)sport;
    ip[22] = (uint8_t)(dport >> 8U);
    ip[23] = (uint8_t)dport;
    if (proto == IPPROTO_TCP) {
        ip[32] = 0x50U;
        ip[33] = 0x18U;
    } else {
        uint16_t ulen = (uint16_t)(8U + payload_len);
        ip[24] = (uint8_t)(ulen >> 8U);
        ip[25] = (uint8_t)ulen;
    }
    if (payload_len > 0U) {
        memcpy(ip + 20U + l4_len, payload, payload_len);
    }

    struct decode_test_packet pkt = {0};
    decode_test_mbuf(&pkt.mbuf, ip, total);
    pkt.meta = (struct pkt_meta){
        .flow = flow,
        .key = make_v4_key(src_ip, dst_ip, sport, dport, proto),
        .offsets = {.outer_l4 = 20U},
        .direction = PKT_DIR_C2S,
        .payload_offset = (uint32_t)(20U + l4_len),
        .payload_length = payload_len,
    };
    struct dp_stage_ctx ctx = {.user_data = worker};
    struct rte_mbuf *mbuf = &pkt.mbuf;
    uint8_t next = 0U;
    assert_int_equal(app_ndpi_stage.process(&ctx, &mbuf, 1U, &next), 1U);
    assert_int_equal(next, DP_NEXT_CONTINUE);
}

static void stage_integration_and_hot_swap(void **state)
{
    (void)state;
    struct app_sig_manager mgr;
    assert_true(app_sig_manager_init(&mgr, 2U));

    const char v1_json[] =
        "{"
        "\"version\": 1,"
        "\"apps\": ["
        "  {\"id\": 32768, \"name\": \"WeChat\", \"category\": \"IM\"},"
        "  {\"id\": 32770, \"name\": \"DingTalk\", \"category\": \"Collaboration\"}"
        "],"
        "\"domains\": ["
        "  {\"domain\": \"*.weixin.qq.com\", \"app_id\": 32768}"
        "],"
        "\"ip_prefixes\": ["
        "  {\"cidr\": \"101.226.129.0/24\", \"app_id\": 32768, \"side\": \"dst\"}"
        "],"
        "\"custom_apps\": ["
        "  {"
        "    \"rule_id\": 1,"
        "    \"app_id\": 49152,"
        "    \"name\": \"CorpERP\","
        "    \"category\": \"Custom\","
        "    \"proto\": \"tcp\","
        "    \"port\": 9443,"
        "    \"payload\": \"CORP-ERP-V1\""
        "  }"
        "]"
        "}";
    char err[APP_SIG_ERR_MAX] = {0};
    assert_int_equal(
        app_sig_manager_reload_json(&mgr, v1_json, sizeof(v1_json) - 1U, NULL, err, sizeof(err)),
        APP_SIG_OK);

    struct app_ndpi_worker *worker = app_ndpi_worker_create(4U, 1000000U, SOCKET_ID_ANY);
    assert_non_null(worker);
    assert_true(app_ndpi_worker_attach_sig(worker, &mgr, 0U));
    const struct app_ndpi_stats *stats = app_ndpi_worker_stats(worker);

    /* 1. TLS ClientHello SNI 命中自研微信，不占用 nDPI 槽。 / TLS SNI hits WeChat directly. */
    uint8_t tls[256];
    size_t tls_len = build_tls_client_hello(tls, sizeof(tls), "szshort.weixin.qq.com");
    struct dp_flow f_sni = {0};
    send_v4_packet(worker, &f_sni, IPPROTO_TCP, "192.0.2.10", "198.51.100.10", 52000U, 443U, tls,
                   (uint16_t)tls_len);
    assert_int_equal(f_sni.cl2.app_id, 32768U);
    assert_int_equal(app_ndpi_flow_status(&f_sni), APP_NDPI_CLASSIFIED);
    assert_int_equal(stats->sni_matched, 1U);
    assert_int_equal(stats->active, 0U);

    char name[APP_SIG_MAX_NAME] = {0};
    char cat[APP_SIG_MAX_CATEGORY] = {0};
    assert_true(app_ndpi_resolve_app(worker, 32768U, name, sizeof(name), cat, sizeof(cat)));
    assert_string_equal(name, "WeChat");
    assert_string_equal(cat, "IM");

    /* 2. 自定义应用（端口 + 载荷）直接命中。 / Custom app hits on port + payload. */
    const uint8_t erp[] = "CORP-ERP-V1 hello";
    struct dp_flow f_custom = {0};
    send_v4_packet(worker, &f_custom, IPPROTO_TCP, "192.0.2.11", "10.1.2.3", 52001U, 9443U, erp,
                   (uint16_t)(sizeof(erp) - 1U));
    assert_int_equal(f_custom.cl2.app_id, 49152U);
    assert_int_equal(stats->custom_matched, 1U);
    assert_true(app_ndpi_resolve_app(worker, 49152U, name, sizeof(name), cat, sizeof(cat)));
    assert_string_equal(name, "CorpERP");

    /* 3. 未知 UDP 流量在关闭时由自研 IP 前缀 LPM 兜底识别。 / Unknown UDP falls back to IP LPM. */
    const uint8_t opaque[] = {0xffU, 0x01U, 0x41U, 0x27U, 0xabU, 0xfdU, 0x02U, 0xf9U};
    struct dp_flow f_ip = {0};
    send_v4_packet(worker, &f_ip, IPPROTO_UDP, "192.0.2.12", "101.226.129.88", 53000U, 55000U,
                   opaque, sizeof(opaque));
    assert_int_equal(app_ndpi_flow_status(&f_ip), APP_NDPI_INSPECTING);
    assert_true(app_ndpi_flow_close(worker, &f_ip));
    assert_int_equal(f_ip.cl2.app_id, 32768U);
    assert_int_equal(app_ndpi_flow_status(&f_ip), APP_NDPI_CLASSIFIED);
    assert_int_equal(stats->ip_matched, 1U);

    /* 4. 热更新特征库将 *.weixin.qq.com 重映射至新 ID 32770，新流立即可见。 / Hot swap check. */
    const char v2_json[] =
        "{"
        "\"version\": 2,"
        "\"apps\": [{\"id\": 32770, \"name\": \"WeChatV2\", \"category\": \"IM\"}],"
        "\"domains\": [{\"domain\": \"*.weixin.qq.com\", \"app_id\": 32770}]"
        "}";
    assert_int_equal(
        app_sig_manager_reload_json(&mgr, v2_json, sizeof(v2_json) - 1U, NULL, err, sizeof(err)),
        APP_SIG_OK);
    struct dp_flow f_sni_v2 = {0};
    send_v4_packet(worker, &f_sni_v2, IPPROTO_TCP, "192.0.2.13", "198.51.100.10", 52002U, 443U, tls,
                   (uint16_t)tls_len);
    assert_int_equal(f_sni_v2.cl2.app_id, 32770U);
    assert_int_equal(f_sni.cl2.app_id, 32768U);

    /* 5. nDPI 回退名称解析。 / Fallback to nDPI protocol name resolution. */
    assert_true(
        app_ndpi_resolve_app(worker, NDPI_PROTOCOL_HTTP, name, sizeof(name), cat, sizeof(cat)));
    assert_string_equal(name, "HTTP");

    app_ndpi_worker_detach_sig(worker);
    assert_true(app_ndpi_worker_destroy(worker));
    app_sig_manager_destroy(&mgr);
}

static void review_edge_cases_regression(void **state)
{
    (void)state;
    char err[APP_SIG_ERR_MAX] = {0};

    /* 1. 截断的 HTTP Host（无换行结束符）不得提取。 */
    const uint8_t trunc_http[] = "GET / HTTP/1.1\r\nHost: weixin.qq";
    char dom[APP_SIG_MAX_DOMAIN_LEN + 1U] = {0};
    size_t dom_len = 0U;
    assert_int_equal(app_sig_extract_domain(IPPROTO_TCP, trunc_http, sizeof(trunc_http) - 1U, dom,
                                            sizeof(dom), &dom_len),
                     APP_DOMAIN_NONE);

    /* 2. 与 nDPI 冲突的低位 app_id 必须拒绝。 */
    struct app_sig_snapshot *bad = NULL;
    const char collide_json[] =
        "{\"apps\":[{\"id\":7,\"name\":\"FakeHTTP\",\"category\":\"Web\"}]}";
    assert_int_equal(
        app_sig_snapshot_from_json(collide_json, sizeof(collide_json) - 1U, &bad, err, sizeof(err)),
        APP_SIG_ERR_FORMAT);
    assert_null(bad);

    /* 3. 非字符串 proto / side 字段必须拒绝，不得静默回退。 */
    const char bad_proto_json[] =
        "{\"custom_apps\":[{\"rule_id\":1,\"app_id\":49152,\"proto\":6,\"port\":8080}]}";
    assert_int_equal(app_sig_snapshot_from_json(bad_proto_json, sizeof(bad_proto_json) - 1U, &bad,
                                                err, sizeof(err)),
                     APP_SIG_ERR_FORMAT);
    assert_null(bad);

    const char bad_side_json[] =
        "{\"custom_apps\":[{\"rule_id\":1,\"app_id\":49152,\"ip_side\":true,\"port\":8080}]}";
    assert_int_equal(app_sig_snapshot_from_json(bad_side_json, sizeof(bad_side_json) - 1U, &bad,
                                                err, sizeof(err)),
                     APP_SIG_ERR_FORMAT);
    assert_null(bad);

    /* 4. payload_offset + payload_len 超过扫描窗口上限必须拒绝。 */
    const char oob_pay_json[] = "{\"custom_apps\":[{\"rule_id\":1,\"app_id\":49152,\"port\":8080,"
                                "\"payload\":\"ABCD\",\"payload_offset\":2046}]}";
    assert_int_equal(
        app_sig_snapshot_from_json(oob_pay_json, sizeof(oob_pay_json) - 1U, &bad, err, sizeof(err)),
        APP_SIG_ERR_FORMAT);
    assert_null(bad);

    /* 5. JSON payload 含 \u0000 保留完整长度，不被 NUL 截断。 */
    struct app_sig_snapshot *nul_snap = NULL;
    const char nul_json[] =
        "{\"custom_apps\":[{\"rule_id\":10,\"app_id\":49160,\"proto\":\"tcp\",\"port\":9000,"
        "\"payload\":\"A\\u0000B\"}]}";
    assert_int_equal(
        app_sig_snapshot_from_json(nul_json, sizeof(nul_json) - 1U, &nul_snap, err, sizeof(err)),
        APP_SIG_OK);
    struct pkt_flow_key k_nul = make_v4_key("192.0.2.1", "10.0.0.1", 50000U, 9000U, IPPROTO_TCP);
    struct app_sig_match hit = {0};
    const uint8_t only_a[] = {'A', 'X', 'B'};
    const uint8_t with_nul[] = {'A', '\0', 'B'};
    assert_false(app_sig_match_custom(nul_snap, &k_nul, NULL, 0U, only_a, sizeof(only_a), &hit));
    assert_true(app_sig_match_custom(nul_snap, &k_nul, NULL, 0U, with_nul, sizeof(with_nul), &hit));
    assert_int_equal(hit.app_id, 49160U);
    app_sig_snapshot_destroy(nul_snap);

    /* 6. 高优先级载荷规则存在时，无载荷包不被低优先级宽泛规则提前定型。 */
    struct app_sig_snapshot *prio_snap = NULL;
    const char prio_json[] =
        "{\"custom_apps\":["
        "{\"rule_id\":1,\"app_id\":49200,\"priority\":10,\"proto\":\"tcp\",\"port\":8443,"
        "\"payload\":\"VIP\"},"
        "{\"rule_id\":2,\"app_id\":49201,\"priority\":100,\"proto\":\"tcp\",\"port\":8443}"
        "]}";
    assert_int_equal(
        app_sig_snapshot_from_json(prio_json, sizeof(prio_json) - 1U, &prio_snap, err, sizeof(err)),
        APP_SIG_OK);
    struct pkt_flow_key k_prio = make_v4_key("192.0.2.2", "10.0.0.2", 50001U, 8443U, IPPROTO_TCP);
    assert_false(app_sig_match_custom(prio_snap, &k_prio, NULL, 0U, NULL, 0U, &hit));
    const uint8_t vip_pay[] = "VIP-HELLO";
    assert_true(
        app_sig_match_custom(prio_snap, &k_prio, NULL, 0U, vip_pay, sizeof(vip_pay) - 1U, &hit));
    assert_int_equal(hit.app_id, 49200U);
    const uint8_t other_pay[] = "NORMAL";
    assert_true(app_sig_match_custom(prio_snap, &k_prio, NULL, 0U, other_pay,
                                     sizeof(other_pay) - 1U, &hit));
    assert_int_equal(hit.app_id, 49201U);
    app_sig_snapshot_destroy(prio_snap);
}

int main(void)
{
    if (reasm_test_eal_init("test-app-sig") < 0 || !app_ndpi_init()) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(domain_matching_exact_suffix_and_norm),
        cmocka_unit_test(ip_lpm_ipv4_ipv6_and_proto),
        cmocka_unit_test(extract_tls_sni_http_host_dns_qname),
        cmocka_unit_test(custom_app_predicates_and_priority),
        cmocka_unit_test(json_validation_and_atomic_reject),
        cmocka_unit_test(rcu_hot_reload_multithread_stress),
        cmocka_unit_test(stage_integration_and_hot_swap),
        cmocka_unit_test(review_edge_cases_regression),
    };
    int result = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return result;
}
