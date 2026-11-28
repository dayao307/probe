#define _GNU_SOURCE

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app_sig.h"

static struct app_sig_snapshot *base_snap;

static void cleanup(void)
{
    app_sig_snapshot_destroy(base_snap);
    base_snap = NULL;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    static const char seed_json[] =
        "{"
        "\"version\": 1,"
        "\"apps\": [{\"id\": 32768, \"name\": \"WeChat\", \"category\": \"IM\"}],"
        "\"domains\": [{\"domain\": \"*.weixin.qq.com\", \"app_id\": 32768}],"
        "\"ip_prefixes\": ["
        "  {\"cidr\": \"101.226.129.0/24\", \"app_id\": 32768, \"side\": \"dst\"},"
        "  {\"cidr\": \"2001:db8::/32\", \"app_id\": 32768, \"side\": \"dst\"}"
        "],"
        "\"custom_apps\": ["
        "  {\"rule_id\": 1, \"app_id\": 49152, \"proto\": \"tcp\", \"port\": 9443,"
        "   \"payload\": \"ERP\", \"payload_caseless\": true}"
        "]"
        "}";
    if (app_sig_snapshot_from_json(seed_json, sizeof(seed_json) - 1U, &base_snap, NULL, 0U) !=
            APP_SIG_OK ||
        atexit(cleanup) != 0) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2U || size > 65536U) {
        return 0;
    }
    uint8_t mode = data[0] & 3U;
    const uint8_t *body = data + 1U;
    size_t body_len = size - 1U;

    if (mode == 0U) {
        struct app_sig_snapshot *snap = NULL;
        char err[APP_SIG_ERR_MAX];
        if (app_sig_snapshot_from_json((const char *)body, body_len, &snap, err, sizeof(err)) ==
            APP_SIG_OK) {
            app_sig_snapshot_destroy(snap);
        }
        return 0;
    }

    char domain[APP_SIG_MAX_DOMAIN_LEN + 1U];
    size_t domain_len = 0U;
    struct app_sig_match hit = {0};
    if (mode == 1U || mode == 2U) {
        uint8_t proto = mode == 1U ? IPPROTO_TCP : IPPROTO_UDP;
        enum app_domain_source src = app_sig_extract_domain(proto, body, (uint32_t)body_len, domain,
                                                            sizeof(domain), &domain_len);
        if (src != APP_DOMAIN_NONE) {
            (void)app_sig_match_domain(base_snap, domain, domain_len, src, &hit);
        }
        struct pkt_flow_key key = {.ip_version = 4U, .l4_proto = proto};
        (void)app_sig_match_custom(base_snap, &key, domain_len != 0U ? domain : NULL, domain_len,
                                   body, (uint32_t)body_len, &hit);
        return 0;
    }

    if (body_len >= 36U) {
        struct pkt_flow_key key = {0};
        key.ip_version = (body[0] & 1U) == 0U ? 4U : 6U;
        key.l4_proto = (body[1] & 1U) == 0U ? IPPROTO_TCP : IPPROTO_UDP;
        memcpy(&key.address, body + 2U, 32U);
        memcpy(&key.src_port, body + 34U, 2U);
        (void)app_sig_match_ip(base_snap, &key, &hit);
        (void)app_sig_match_custom(base_snap, &key, NULL, 0U, body + 36U,
                                   (uint32_t)(body_len - 36U), &hit);
    }
    return 0;
}
