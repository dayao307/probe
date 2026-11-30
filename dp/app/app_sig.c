#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "app_sig.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_byteorder.h>
#include <yyjson.h>

#define APP_SIG_MAX_DOMAIN_LABELS 64U
#define APP_SIG_MAX_TLS_EXTS 128U
#define APP_SIG_MAX_TLS_SNI_ITEMS 16U
#define APP_SIG_MAX_HTTP_HEADERS 32U

struct sig_app_entry {
    uint16_t app_id;
    const char *name;
    const char *category;
};

struct sig_domain_entry {
    const char *domain;
    uint16_t len;
    uint16_t app_id;
    uint16_t priority;
};

struct sig_ipv4_entry {
    uint32_t net; /* 主机序掩码后网络地址 / Masked network address in host byte order */
    uint8_t prefix_len;
    uint8_t l4_proto;
    uint8_t match_side;
    uint16_t app_id;
    uint16_t priority;
};

struct sig_ipv6_entry {
    uint8_t net[16]; /* 网络序掩码后地址 / Masked network address in network byte order */
    uint8_t prefix_len;
    uint8_t l4_proto;
    uint8_t match_side;
    uint16_t app_id;
    uint16_t priority;
};

struct sig_custom_entry {
    uint32_t rule_id;
    uint16_t app_id;
    uint16_t priority;
    uint8_t l4_proto;
    uint8_t ip_version;
    uint8_t prefix_len;
    uint8_t ip_match_side;
    uint32_t ipv4_net;
    uint8_t ipv6_net[16];
    uint16_t port_min;
    uint16_t port_max;
    uint8_t port_match_side;
    bool has_domain;
    bool domain_wildcard;
    const char *domain;
    uint16_t domain_len;
    bool has_payload;
    bool payload_caseless;
    uint16_t payload_offset;
    uint16_t payload_depth;
    uint16_t payload_len;
    const uint8_t *payload;
};

struct app_sig_snapshot {
    uint64_t version;
    struct sig_app_entry *apps;
    size_t app_count;
    struct sig_domain_entry *exact_domains;
    size_t exact_count;
    struct sig_domain_entry *suffix_domains;
    size_t suffix_count;
    struct sig_ipv4_entry *ipv4_entries;
    size_t ipv4_count;
    uint8_t ipv4_prefixes[33];
    uint8_t ipv4_prefix_count;
    struct sig_ipv6_entry *ipv6_entries;
    size_t ipv6_count;
    uint8_t ipv6_prefixes[129];
    uint8_t ipv6_prefix_count;
    struct sig_custom_entry *custom_rules;
    size_t custom_count;
    char *text_pool;
    uint8_t *payload_pool;
};

static void set_err(char *err, size_t cap, const char *fmt, ...)
{
    if (err == NULL || cap == 0U) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(err, cap, fmt, args);
    va_end(args);
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static inline uint8_t ascii_lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static inline bool is_domain_char(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_';
}

static inline uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | p[1]);
}

static inline uint32_t read_be24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16U) | ((uint32_t)p[1] << 8U) | p[2];
}

static inline uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) | p[3];
}

static inline uint32_t mask_ipv4_host(uint32_t addr, uint8_t prefix_len)
{
    if (prefix_len == 0U) {
        return 0U;
    }
    if (prefix_len >= 32U) {
        return addr;
    }
    return addr & (~UINT32_C(0) << (32U - prefix_len));
}

static void mask_ipv6_bytes(uint8_t dst[16], const uint8_t src[16], uint8_t prefix_len)
{
    memset(dst, 0, 16U);
    if (prefix_len == 0U) {
        return;
    }
    if (prefix_len > 128U) {
        prefix_len = 128U;
    }
    uint8_t full_bytes = prefix_len / 8U;
    uint8_t rem_bits = prefix_len % 8U;
    if (full_bytes > 0U) {
        memcpy(dst, src, full_bytes);
    }
    if (rem_bits > 0U && full_bytes < 16U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem_bits));
        dst[full_bytes] = (uint8_t)(src[full_bytes] & mask);
    }
}

/* 规范化域名：剥离前导通配符（*. 或 .）与尾点，转小写并校验字符与标签。
 * Normalize domain: strip leading wildcard and trailing dot, lowercase, validate labels. */
static bool normalize_domain(const char *raw, size_t raw_len, bool allow_wildcard_prefix,
                             bool *is_wildcard, char *out, size_t out_cap, size_t *out_len)
{
    if (raw == NULL || out == NULL || out_cap == 0U || raw_len == 0U) {
        return false;
    }
    size_t start = 0U;
    size_t end = raw_len;
    bool wildcard = is_wildcard != NULL ? *is_wildcard : false;
    if (allow_wildcard_prefix) {
        if (end >= 2U && raw[0] == '*' && raw[1] == '.') {
            wildcard = true;
            start = 2U;
        } else if (end >= 1U && raw[0] == '.') {
            wildcard = true;
            start = 1U;
        }
    }
    while (end > start && raw[end - 1U] == '.') {
        end--;
    }
    if (end <= start) {
        return false;
    }
    size_t len = end - start;
    if (len > APP_SIG_MAX_DOMAIN_LEN || len + 1U > out_cap) {
        return false;
    }
    size_t label_len = 0U;
    uint32_t labels = 1U;
    for (size_t i = 0U; i < len; i++) {
        uint8_t c = (uint8_t)raw[start + i];
        if (!is_domain_char(c)) {
            return false;
        }
        if (c == '.') {
            if (label_len == 0U || label_len > 63U || labels >= APP_SIG_MAX_DOMAIN_LABELS) {
                return false;
            }
            label_len = 0U;
            labels++;
            out[i] = '.';
        } else {
            label_len++;
            if (label_len > 63U) {
                return false;
            }
            out[i] = (char)ascii_lower(c);
        }
    }
    if (label_len == 0U) {
        return false;
    }
    out[len] = '\0';
    if (is_wildcard != NULL) {
        *is_wildcard = wildcard;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

static bool extract_tls_sni(const uint8_t *payload, uint32_t payload_len, char *out, size_t out_cap,
                            size_t *out_len)
{
    /* TLS Record(5) + Handshake(4) + Version(2) + Random(32) = 43 bytes minimum */
    if (payload_len < 43U || payload[0] != 0x16U || payload[1] != 0x03U || payload[2] > 0x04U) {
        return false;
    }
    uint32_t scan_limit =
        payload_len < APP_SIG_MAX_PAYLOAD_SCAN ? payload_len : APP_SIG_MAX_PAYLOAD_SCAN;
    uint32_t rec_len = read_be16(payload + 3U);
    uint32_t rec_end = 5U + rec_len;
    if (rec_end > scan_limit) {
        rec_end = scan_limit;
    }
    if (rec_end < 43U || payload[5] != 0x01U) {
        return false;
    }
    uint32_t hs_len = read_be24(payload + 6U);
    uint32_t pos = 9U;
    uint32_t hs_end = hs_len <= rec_end - pos ? pos + hs_len : rec_end;
    if (hs_end - pos < 34U) {
        return false;
    }
    pos += 34U; /* client_version(2) + random(32) */
    if (pos >= hs_end) {
        return false;
    }
    uint32_t sid_len = payload[pos++];
    if (sid_len > hs_end - pos) {
        return false;
    }
    pos += sid_len;
    if (hs_end - pos < 2U) {
        return false;
    }
    uint32_t cs_len = read_be16(payload + pos);
    pos += 2U;
    if (cs_len > hs_end - pos) {
        return false;
    }
    pos += cs_len;
    if (pos >= hs_end) {
        return false;
    }
    uint32_t cm_len = payload[pos++];
    if (cm_len > hs_end - pos) {
        return false;
    }
    pos += cm_len;
    if (hs_end - pos < 2U) {
        return false;
    }
    uint32_t ext_total = read_be16(payload + pos);
    pos += 2U;
    uint32_t ext_end = ext_total <= hs_end - pos ? pos + ext_total : hs_end;

    for (uint32_t i = 0U; i < APP_SIG_MAX_TLS_EXTS && ext_end - pos >= 4U; i++) {
        uint16_t ext_type = read_be16(payload + pos);
        uint16_t ext_len = read_be16(payload + pos + 2U);
        pos += 4U;
        if (ext_len > ext_end - pos) {
            return false;
        }
        if (ext_type == 0x0000U) {
            if (ext_len < 2U) {
                return false;
            }
            uint16_t list_len = read_be16(payload + pos);
            uint32_t sni_pos = pos + 2U;
            uint32_t sni_end = list_len <= ext_len - 2U ? sni_pos + list_len : pos + ext_len;
            for (uint32_t j = 0U; j < APP_SIG_MAX_TLS_SNI_ITEMS && sni_end - sni_pos >= 3U; j++) {
                uint8_t name_type = payload[sni_pos];
                uint16_t name_len = read_be16(payload + sni_pos + 1U);
                sni_pos += 3U;
                if (name_len > sni_end - sni_pos) {
                    return false;
                }
                if (name_type == 0x00U && name_len > 0U) {
                    return normalize_domain((const char *)(payload + sni_pos), name_len, false,
                                            NULL, out, out_cap, out_len);
                }
                sni_pos += name_len;
            }
            return false;
        }
        pos += ext_len;
    }
    return false;
}

static bool has_http_method_prefix(const uint8_t *payload, uint32_t len)
{
    static const char *const methods[] = {"GET ",    "POST ",    "PUT ",   "HEAD ",
                                          "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "};
    for (size_t i = 0U; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t mlen = strlen(methods[i]);
        if (len >= mlen && memcmp(payload, methods[i], mlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool extract_http_host(const uint8_t *payload, uint32_t payload_len, char *out,
                              size_t out_cap, size_t *out_len)
{
    if (payload_len < 16U || !has_http_method_prefix(payload, payload_len)) {
        return false;
    }
    uint32_t limit =
        payload_len < APP_SIG_MAX_PAYLOAD_SCAN ? payload_len : APP_SIG_MAX_PAYLOAD_SCAN;
    uint32_t pos = 0U;
    /* 跳过请求行。 / Skip request line. */
    while (pos < limit && payload[pos] != '\n') {
        pos++;
    }
    if (pos >= limit) {
        return false;
    }
    pos++;
    for (uint32_t hdr = 0U; hdr < APP_SIG_MAX_HTTP_HEADERS && pos < limit; hdr++) {
        uint32_t line_start = pos;
        while (pos < limit && payload[pos] != '\n') {
            pos++;
        }
        if (pos >= limit) {
            break; /* 当前段未见换行符，避免截断 Host 误匹配 / Incomplete line across TCP split */
        }
        uint32_t line_end = pos;
        if (line_end > line_start && payload[line_end - 1U] == '\r') {
            line_end--;
        }
        pos++;
        if (line_end == line_start) {
            break; /* 头部结束 / End of headers */
        }
        if (line_end - line_start >= 5U && ascii_lower(payload[line_start]) == 'h' &&
            ascii_lower(payload[line_start + 1U]) == 'o' &&
            ascii_lower(payload[line_start + 2U]) == 's' &&
            ascii_lower(payload[line_start + 3U]) == 't' && payload[line_start + 4U] == ':') {
            uint32_t vstart = line_start + 5U;
            while (vstart < line_end && (payload[vstart] == ' ' || payload[vstart] == '\t')) {
                vstart++;
            }
            uint32_t vend = line_end;
            while (vend > vstart && (payload[vend - 1U] == ' ' || payload[vend - 1U] == '\t')) {
                vend--;
            }
            if (vstart >= vend || payload[vstart] == '[') {
                return false; /* 忽略空值或 IPv6 字面量 / Ignore empty or IPv6 literal */
            }
            /* 剥离可选端口后缀 :port / Strip optional :port suffix */
            for (uint32_t k = vstart; k < vend; k++) {
                if (payload[k] == ':') {
                    vend = k;
                    break;
                }
            }
            return normalize_domain((const char *)(payload + vstart), vend - vstart, false, NULL,
                                    out, out_cap, out_len);
        }
    }
    return false;
}

static bool extract_dns_qname(const uint8_t *payload, uint32_t payload_len, char *out,
                              size_t out_cap, size_t *out_len)
{
    if (payload_len < 17U) {
        return false;
    }
    uint16_t flags = read_be16(payload + 2U);
    uint16_t qdcount = read_be16(payload + 4U);
    /* 仅解析标准查询（QR=0, OPCODE=0, QDCOUNT 1..16）。 / Standard queries only. */
    if ((flags & 0x8000U) != 0U || ((flags >> 11U) & 0x0fU) != 0U || qdcount == 0U ||
        qdcount > 16U) {
        return false;
    }
    uint32_t pos = 12U;
    char raw[APP_SIG_MAX_DOMAIN_LEN + 2U];
    size_t raw_len = 0U;
    for (uint32_t label_idx = 0U; label_idx < APP_SIG_MAX_DOMAIN_LABELS; label_idx++) {
        if (pos >= payload_len) {
            return false;
        }
        uint8_t llen = payload[pos++];
        if (llen == 0U) {
            /* 确认尾部至少有 QTYPE(2) + QCLASS(2)。 / Ensure QTYPE + QCLASS follow. */
            if (payload_len - pos < 4U || raw_len == 0U) {
                return false;
            }
            return normalize_domain(raw, raw_len, false, NULL, out, out_cap, out_len);
        }
        if ((llen & 0xC0U) != 0U || llen > 63U || llen > payload_len - pos) {
            return false;
        }
        if (raw_len > 0U) {
            if (raw_len + 1U > APP_SIG_MAX_DOMAIN_LEN) {
                return false;
            }
            raw[raw_len++] = '.';
        }
        if (raw_len + llen > APP_SIG_MAX_DOMAIN_LEN) {
            return false;
        }
        memcpy(raw + raw_len, payload + pos, llen);
        raw_len += llen;
        pos += llen;
    }
    return false;
}

enum app_domain_source app_sig_extract_domain(uint8_t l4_proto, const uint8_t *payload,
                                              uint32_t payload_len, char *out, size_t out_cap,
                                              size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (payload == NULL || payload_len == 0U || out == NULL || out_cap < 2U) {
        return APP_DOMAIN_NONE;
    }
    if (l4_proto == IPPROTO_TCP) {
        if (extract_tls_sni(payload, payload_len, out, out_cap, out_len)) {
            return APP_DOMAIN_TLS_SNI;
        }
        if (extract_http_host(payload, payload_len, out, out_cap, out_len)) {
            return APP_DOMAIN_HTTP_HOST;
        }
    } else if (l4_proto == IPPROTO_UDP) {
        if (extract_dns_qname(payload, payload_len, out, out_cap, out_len)) {
            return APP_DOMAIN_DNS_QNAME;
        }
    }
    return APP_DOMAIN_NONE;
}

/* 排序与二分比较函数。 / Sorting and binary-search comparators. */
static int cmp_app_entry(const void *a, const void *b)
{
    const struct sig_app_entry *ea = a;
    const struct sig_app_entry *eb = b;
    return (ea->app_id > eb->app_id) - (ea->app_id < eb->app_id);
}

static int cmp_domain_entry(const void *a, const void *b)
{
    const struct sig_domain_entry *da = a;
    const struct sig_domain_entry *db = b;
    return strcmp(da->domain, db->domain);
}

static int cmp_ipv4_entry(const void *a, const void *b)
{
    const struct sig_ipv4_entry *ia = a;
    const struct sig_ipv4_entry *ib = b;
    if (ia->prefix_len != ib->prefix_len) {
        return (ib->prefix_len > ia->prefix_len) - (ib->prefix_len < ia->prefix_len);
    }
    if (ia->net != ib->net) {
        return (ia->net > ib->net) - (ia->net < ib->net);
    }
    if (ia->l4_proto != ib->l4_proto) {
        return (ib->l4_proto > ia->l4_proto) - (ib->l4_proto < ia->l4_proto);
    }
    return (ia->match_side > ib->match_side) - (ia->match_side < ib->match_side);
}

static int cmp_ipv6_entry(const void *a, const void *b)
{
    const struct sig_ipv6_entry *ia = a;
    const struct sig_ipv6_entry *ib = b;
    if (ia->prefix_len != ib->prefix_len) {
        return (ib->prefix_len > ia->prefix_len) - (ib->prefix_len < ia->prefix_len);
    }
    int c = memcmp(ia->net, ib->net, 16U);
    if (c != 0) {
        return c;
    }
    if (ia->l4_proto != ib->l4_proto) {
        return (ib->l4_proto > ia->l4_proto) - (ib->l4_proto < ia->l4_proto);
    }
    return (ia->match_side > ib->match_side) - (ia->match_side < ib->match_side);
}

static int cmp_custom_entry(const void *a, const void *b)
{
    const struct sig_custom_entry *ca = a;
    const struct sig_custom_entry *cb = b;
    if (ca->priority != cb->priority) {
        return (ca->priority > cb->priority) - (ca->priority < cb->priority);
    }
    return (ca->rule_id > cb->rule_id) - (ca->rule_id < cb->rule_id);
}

static char *pack_str(char **cursor, const char *s, size_t len)
{
    char *dst = *cursor;
    memcpy(dst, s, len);
    dst[len] = '\0';
    *cursor += len + 1U;
    return dst;
}

void app_sig_snapshot_destroy(struct app_sig_snapshot *snap)
{
    if (snap == NULL) {
        return;
    }
    free(snap->apps);
    free(snap->exact_domains);
    free(snap->suffix_domains);
    free(snap->ipv4_entries);
    free(snap->ipv6_entries);
    free(snap->custom_rules);
    free(snap->text_pool);
    free(snap->payload_pool);
    free(snap);
}

uint64_t app_sig_snapshot_version(const struct app_sig_snapshot *snap)
{
    return snap != NULL ? snap->version : 0U;
}

bool app_sig_snapshot_has_custom(const struct app_sig_snapshot *snap)
{
    return snap != NULL && snap->custom_count != 0U;
}

bool app_sig_snapshot_has_domains(const struct app_sig_snapshot *snap)
{
    return snap != NULL && (snap->exact_count != 0U || snap->suffix_count != 0U);
}

bool app_sig_snapshot_has_ips(const struct app_sig_snapshot *snap)
{
    return snap != NULL && (snap->ipv4_count != 0U || snap->ipv6_count != 0U);
}

static bool valid_side(uint8_t side)
{
    return side == APP_MATCH_DST || side == APP_MATCH_SRC || side == APP_MATCH_ANY;
}

static bool valid_sig_app_id(uint16_t app_id)
{
    return app_id >= APP_ID_SIG_BASE && app_id <= APP_ID_CUSTOM_MAX;
}

enum app_sig_load_status app_sig_snapshot_build(const struct app_sig_bundle *bundle,
                                                struct app_sig_snapshot **out, char *err,
                                                size_t err_cap)
{
    if (bundle == NULL || out == NULL || (bundle->app_count != 0U && bundle->apps == NULL) ||
        (bundle->domain_count != 0U && bundle->domains == NULL) ||
        (bundle->ip_prefix_count != 0U && bundle->ip_prefixes == NULL) ||
        (bundle->custom_rule_count != 0U && bundle->custom_rules == NULL)) {
        set_err(err, err_cap, "invalid signature bundle arguments");
        return APP_SIG_ERR_ARG;
    }
    *out = NULL;
    if (bundle->app_count > APP_SIG_MAX_APPS || bundle->domain_count > APP_SIG_MAX_DOMAINS ||
        bundle->ip_prefix_count > APP_SIG_MAX_IP_PREFIXES ||
        bundle->custom_rule_count > APP_SIG_MAX_CUSTOM_RULES) {
        set_err(err, err_cap, "signature bundle exceeds configured limits");
        return APP_SIG_ERR_LIMIT;
    }

    size_t text_bytes = 0U;
    size_t payload_bytes = 0U;
    size_t exact_count = 0U;
    size_t suffix_count = 0U;
    size_t ipv4_count = 0U;
    size_t ipv6_count = 0U;

    for (size_t i = 0U; i < bundle->app_count; i++) {
        const struct app_sig_app_def *a = &bundle->apps[i];
        size_t nlen = strnlen(a->name, APP_SIG_MAX_NAME);
        size_t clen = strnlen(a->category, APP_SIG_MAX_CATEGORY);
        if (!valid_sig_app_id(a->app_id) || nlen == 0U || nlen == APP_SIG_MAX_NAME ||
            clen == APP_SIG_MAX_CATEGORY) {
            set_err(err, err_cap, "invalid app metadata entry at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
        text_bytes += nlen + 1U + clen + 1U;
    }

    for (size_t i = 0U; i < bundle->domain_count; i++) {
        const struct app_sig_domain_def *d = &bundle->domains[i];
        size_t raw_len = strnlen(d->domain, sizeof(d->domain));
        if (!valid_sig_app_id(d->app_id) || raw_len == 0U || raw_len == sizeof(d->domain)) {
            set_err(err, err_cap, "invalid domain entry at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
        char norm[APP_SIG_MAX_DOMAIN_LEN + 1U];
        size_t norm_len = 0U;
        bool wc = d->wildcard;
        if (!normalize_domain(d->domain, raw_len, true, &wc, norm, sizeof(norm), &norm_len)) {
            set_err(err, err_cap, "malformed domain syntax at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
        text_bytes += norm_len + 1U;
        if (wc) {
            suffix_count++;
        } else {
            exact_count++;
        }
    }

    for (size_t i = 0U; i < bundle->ip_prefix_count; i++) {
        const struct app_sig_ip_def *ip = &bundle->ip_prefixes[i];
        if (!valid_sig_app_id(ip->app_id) || !valid_side(ip->match_side)) {
            set_err(err, err_cap, "invalid IP prefix entry at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
        if (ip->ip_version == 4U) {
            if (ip->prefix_len > 32U) {
                set_err(err, err_cap, "invalid IPv4 prefix length at index %zu", i);
                return APP_SIG_ERR_FORMAT;
            }
            ipv4_count++;
        } else if (ip->ip_version == 6U) {
            if (ip->prefix_len > 128U) {
                set_err(err, err_cap, "invalid IPv6 prefix length at index %zu", i);
                return APP_SIG_ERR_FORMAT;
            }
            ipv6_count++;
        } else {
            set_err(err, err_cap, "unsupported IP version at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
    }

    for (size_t i = 0U; i < bundle->custom_rule_count; i++) {
        const struct app_sig_custom_def *c = &bundle->custom_rules[i];
        if (!valid_sig_app_id(c->app_id) || c->rule_id == 0U || !valid_side(c->ip_match_side) ||
            !valid_side(c->port_match_side)) {
            set_err(err, err_cap, "invalid custom rule header at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
        bool has_ip = c->ip_version != 0U;
        bool has_port = c->port_min != 0U || c->port_max != 0U;
        if (has_ip) {
            if ((c->ip_version == 4U && c->prefix_len > 32U) ||
                (c->ip_version == 6U && c->prefix_len > 128U) ||
                (c->ip_version != 4U && c->ip_version != 6U)) {
                set_err(err, err_cap, "invalid custom rule IP CIDR at index %zu", i);
                return APP_SIG_ERR_FORMAT;
            }
        }
        if (has_port && (c->port_min == 0U || c->port_max < c->port_min)) {
            set_err(err, err_cap, "invalid custom rule port range at index %zu", i);
            return APP_SIG_ERR_FORMAT;
        }
        if (!has_ip && !has_port && !c->has_domain && !c->has_payload) {
            set_err(err, err_cap, "custom rule at index %zu must have at least one predicate", i);
            return APP_SIG_ERR_FORMAT;
        }
        if (c->has_domain) {
            size_t raw_len = strnlen(c->domain, sizeof(c->domain));
            char norm[APP_SIG_MAX_DOMAIN_LEN + 1U];
            size_t norm_len = 0U;
            bool wc = c->domain_wildcard;
            if (raw_len == 0U || raw_len == sizeof(c->domain) ||
                !normalize_domain(c->domain, raw_len, true, &wc, norm, sizeof(norm), &norm_len)) {
                set_err(err, err_cap, "invalid custom rule domain at index %zu", i);
                return APP_SIG_ERR_FORMAT;
            }
            text_bytes += norm_len + 1U;
        }
        if (c->has_payload) {
            if (c->payload_len == 0U || c->payload_len > APP_SIG_MAX_PAYLOAD_LEN ||
                c->payload_offset > APP_SIG_MAX_PAYLOAD_SCAN - c->payload_len) {
                set_err(err, err_cap, "invalid custom rule payload at index %zu", i);
                return APP_SIG_ERR_FORMAT;
            }
            if (c->payload_depth != 0U && c->payload_depth < c->payload_len) {
                set_err(err, err_cap, "custom rule payload depth smaller than pattern at index %zu",
                        i);
                return APP_SIG_ERR_FORMAT;
            }
            payload_bytes += c->payload_len;
        }
    }

    struct app_sig_snapshot *snap = calloc(1U, sizeof(*snap));
    if (snap == NULL) {
        set_err(err, err_cap, "out of memory allocating snapshot");
        return APP_SIG_ERR_NOMEM;
    }
    snap->version = bundle->version;

    if (bundle->app_count > 0U) {
        snap->apps = calloc(bundle->app_count, sizeof(*snap->apps));
    }
    if (exact_count > 0U) {
        snap->exact_domains = calloc(exact_count, sizeof(*snap->exact_domains));
    }
    if (suffix_count > 0U) {
        snap->suffix_domains = calloc(suffix_count, sizeof(*snap->suffix_domains));
    }
    if (ipv4_count > 0U) {
        snap->ipv4_entries = calloc(ipv4_count, sizeof(*snap->ipv4_entries));
    }
    if (ipv6_count > 0U) {
        snap->ipv6_entries = calloc(ipv6_count, sizeof(*snap->ipv6_entries));
    }
    if (bundle->custom_rule_count > 0U) {
        snap->custom_rules = calloc(bundle->custom_rule_count, sizeof(*snap->custom_rules));
    }
    if (text_bytes > 0U) {
        snap->text_pool = malloc(text_bytes);
    }
    if (payload_bytes > 0U) {
        snap->payload_pool = malloc(payload_bytes);
    }

    if ((bundle->app_count > 0U && snap->apps == NULL) ||
        (exact_count > 0U && snap->exact_domains == NULL) ||
        (suffix_count > 0U && snap->suffix_domains == NULL) ||
        (ipv4_count > 0U && snap->ipv4_entries == NULL) ||
        (ipv6_count > 0U && snap->ipv6_entries == NULL) ||
        (bundle->custom_rule_count > 0U && snap->custom_rules == NULL) ||
        (text_bytes > 0U && snap->text_pool == NULL) ||
        (payload_bytes > 0U && snap->payload_pool == NULL)) {
        app_sig_snapshot_destroy(snap);
        set_err(err, err_cap, "out of memory allocating snapshot tables");
        return APP_SIG_ERR_NOMEM;
    }

    char *text_cur = snap->text_pool;
    uint8_t *pay_cur = snap->payload_pool;

    /* 1. 填充并排序应用元数据表。 / Populate and sort app metadata table. */
    snap->app_count = bundle->app_count;
    for (size_t i = 0U; i < bundle->app_count; i++) {
        const struct app_sig_app_def *a = &bundle->apps[i];
        snap->apps[i].app_id = a->app_id;
        snap->apps[i].name = pack_str(&text_cur, a->name, strlen(a->name));
        snap->apps[i].category = pack_str(&text_cur, a->category, strlen(a->category));
    }
    if (snap->app_count > 1U) {
        qsort(snap->apps, snap->app_count, sizeof(*snap->apps), cmp_app_entry);
        for (size_t i = 1U; i < snap->app_count; i++) {
            if (snap->apps[i - 1U].app_id == snap->apps[i].app_id) {
                app_sig_snapshot_destroy(snap);
                set_err(err, err_cap, "duplicate app_id %u", (unsigned)bundle->apps[0].app_id);
                return APP_SIG_ERR_DUPLICATE;
            }
        }
    }

    /* 2. 填充并排序精确/后缀域名表。 / Populate and sort exact and suffix domain tables. */
    size_t ei = 0U;
    size_t si = 0U;
    for (size_t i = 0U; i < bundle->domain_count; i++) {
        const struct app_sig_domain_def *d = &bundle->domains[i];
        char norm[APP_SIG_MAX_DOMAIN_LEN + 1U];
        size_t norm_len = 0U;
        bool wc = d->wildcard;
        (void)normalize_domain(d->domain, strlen(d->domain), true, &wc, norm, sizeof(norm),
                               &norm_len);
        struct sig_domain_entry entry = {
            .domain = pack_str(&text_cur, norm, norm_len),
            .len = (uint16_t)norm_len,
            .app_id = d->app_id,
            .priority = d->priority,
        };
        if (wc) {
            snap->suffix_domains[si++] = entry;
        } else {
            snap->exact_domains[ei++] = entry;
        }
    }
    snap->exact_count = ei;
    snap->suffix_count = si;
    if (snap->exact_count > 1U) {
        qsort(snap->exact_domains, snap->exact_count, sizeof(*snap->exact_domains),
              cmp_domain_entry);
        for (size_t i = 1U; i < snap->exact_count; i++) {
            if (strcmp(snap->exact_domains[i - 1U].domain, snap->exact_domains[i].domain) == 0) {
                app_sig_snapshot_destroy(snap);
                set_err(err, err_cap, "duplicate exact domain entry");
                return APP_SIG_ERR_DUPLICATE;
            }
        }
    }
    if (snap->suffix_count > 1U) {
        qsort(snap->suffix_domains, snap->suffix_count, sizeof(*snap->suffix_domains),
              cmp_domain_entry);
        for (size_t i = 1U; i < snap->suffix_count; i++) {
            if (strcmp(snap->suffix_domains[i - 1U].domain, snap->suffix_domains[i].domain) == 0) {
                app_sig_snapshot_destroy(snap);
                set_err(err, err_cap, "duplicate suffix domain entry");
                return APP_SIG_ERR_DUPLICATE;
            }
        }
    }

    /* 3. 填充并排序 IPv4/IPv6 前缀表及唯一前缀长度表。 / Populate LPM tables. */
    size_t v4i = 0U;
    size_t v6i = 0U;
    for (size_t i = 0U; i < bundle->ip_prefix_count; i++) {
        const struct app_sig_ip_def *ip = &bundle->ip_prefixes[i];
        if (ip->ip_version == 4U) {
            uint32_t host_ip = read_be32(ip->addr);
            snap->ipv4_entries[v4i++] = (struct sig_ipv4_entry){
                .net = mask_ipv4_host(host_ip, ip->prefix_len),
                .prefix_len = ip->prefix_len,
                .l4_proto = ip->l4_proto,
                .match_side = ip->match_side,
                .app_id = ip->app_id,
                .priority = ip->priority,
            };
        } else {
            struct sig_ipv6_entry e = {
                .prefix_len = ip->prefix_len,
                .l4_proto = ip->l4_proto,
                .match_side = ip->match_side,
                .app_id = ip->app_id,
                .priority = ip->priority,
            };
            mask_ipv6_bytes(e.net, ip->addr, ip->prefix_len);
            snap->ipv6_entries[v6i++] = e;
        }
    }
    snap->ipv4_count = v4i;
    snap->ipv6_count = v6i;
    if (snap->ipv4_count > 0U) {
        if (snap->ipv4_count > 1U) {
            qsort(snap->ipv4_entries, snap->ipv4_count, sizeof(*snap->ipv4_entries),
                  cmp_ipv4_entry);
        }
        for (size_t i = 0U; i < snap->ipv4_count; i++) {
            if (i > 0U &&
                cmp_ipv4_entry(&snap->ipv4_entries[i - 1U], &snap->ipv4_entries[i]) == 0) {
                app_sig_snapshot_destroy(snap);
                set_err(err, err_cap, "duplicate IPv4 prefix entry");
                return APP_SIG_ERR_DUPLICATE;
            }
            uint8_t plen = snap->ipv4_entries[i].prefix_len;
            if (snap->ipv4_prefix_count == 0U ||
                snap->ipv4_prefixes[snap->ipv4_prefix_count - 1U] != plen) {
                snap->ipv4_prefixes[snap->ipv4_prefix_count++] = plen;
            }
        }
    }
    if (snap->ipv6_count > 0U) {
        if (snap->ipv6_count > 1U) {
            qsort(snap->ipv6_entries, snap->ipv6_count, sizeof(*snap->ipv6_entries),
                  cmp_ipv6_entry);
        }
        for (size_t i = 0U; i < snap->ipv6_count; i++) {
            if (i > 0U &&
                cmp_ipv6_entry(&snap->ipv6_entries[i - 1U], &snap->ipv6_entries[i]) == 0) {
                app_sig_snapshot_destroy(snap);
                set_err(err, err_cap, "duplicate IPv6 prefix entry");
                return APP_SIG_ERR_DUPLICATE;
            }
            uint8_t plen = snap->ipv6_entries[i].prefix_len;
            if (snap->ipv6_prefix_count == 0U ||
                snap->ipv6_prefixes[snap->ipv6_prefix_count - 1U] != plen) {
                snap->ipv6_prefixes[snap->ipv6_prefix_count++] = plen;
            }
        }
    }

    /* 4. 填充并按优先级排序自定义应用规则。 / Populate and sort custom application rules. */
    snap->custom_count = bundle->custom_rule_count;
    for (size_t i = 0U; i < bundle->custom_rule_count; i++) {
        const struct app_sig_custom_def *c = &bundle->custom_rules[i];
        struct sig_custom_entry *e = &snap->custom_rules[i];
        e->rule_id = c->rule_id;
        e->app_id = c->app_id;
        e->priority = c->priority;
        e->l4_proto = c->l4_proto;
        e->ip_version = c->ip_version;
        e->prefix_len = c->prefix_len;
        e->ip_match_side = c->ip_match_side;
        if (c->ip_version == 4U) {
            e->ipv4_net = mask_ipv4_host(read_be32(c->addr), c->prefix_len);
        } else if (c->ip_version == 6U) {
            mask_ipv6_bytes(e->ipv6_net, c->addr, c->prefix_len);
        }
        e->port_min = c->port_min;
        e->port_max = c->port_max;
        e->port_match_side = c->port_match_side;
        e->has_domain = c->has_domain;
        if (c->has_domain) {
            char norm[APP_SIG_MAX_DOMAIN_LEN + 1U];
            size_t norm_len = 0U;
            bool wc = c->domain_wildcard;
            (void)normalize_domain(c->domain, strlen(c->domain), true, &wc, norm, sizeof(norm),
                                   &norm_len);
            e->domain_wildcard = wc;
            e->domain = pack_str(&text_cur, norm, norm_len);
            e->domain_len = (uint16_t)norm_len;
        }
        e->has_payload = c->has_payload;
        if (c->has_payload) {
            e->payload_caseless = c->payload_caseless;
            e->payload_offset = c->payload_offset;
            e->payload_depth = c->payload_depth;
            e->payload_len = c->payload_len;
            uint8_t *dst = pay_cur;
            for (uint16_t k = 0U; k < c->payload_len; k++) {
                dst[k] = c->payload_caseless ? ascii_lower(c->payload[k]) : c->payload[k];
            }
            e->payload = dst;
            pay_cur += c->payload_len;
        }
    }
    if (snap->custom_count > 1U) {
        qsort(snap->custom_rules, snap->custom_count, sizeof(*snap->custom_rules),
              cmp_custom_entry);
        /* 检查 rule_id 唯一性（通过拷贝或简单 O(N^2) 仅在冷路径构建，N<=2048）。 */
        for (size_t i = 0U; i < snap->custom_count; i++) {
            for (size_t j = i + 1U; j < snap->custom_count; j++) {
                if (snap->custom_rules[i].rule_id == snap->custom_rules[j].rule_id) {
                    app_sig_snapshot_destroy(snap);
                    set_err(err, err_cap, "duplicate custom rule_id");
                    return APP_SIG_ERR_DUPLICATE;
                }
            }
        }
    }

    *out = snap;
    return APP_SIG_OK;
}

/* 热路径：域名/SNI 查找（精确匹配优先，其次最长后缀匹配）。
 * Hot-path domain/SNI lookup: exact match first, then longest suffix match. */
bool app_sig_match_domain(const struct app_sig_snapshot *snap, const char *domain,
                          size_t domain_len, enum app_domain_source source,
                          struct app_sig_match *out)
{
    if (snap == NULL || domain == NULL || domain_len == 0U || domain_len > APP_SIG_MAX_DOMAIN_LEN) {
        return false;
    }
    enum app_match_basis basis =
        source == APP_DOMAIN_TLS_SNI ? APP_BASIS_SIG_SNI : APP_BASIS_SIG_DOMAIN;

    if (snap->exact_count > 0U) {
        struct sig_domain_entry key = {.domain = domain};
        const struct sig_domain_entry *hit =
            bsearch(&key, snap->exact_domains, snap->exact_count, sizeof(key), cmp_domain_entry);
        if (hit != NULL) {
            if (out != NULL) {
                out->app_id = hit->app_id;
                out->basis = basis;
                out->rule_id = 0U;
            }
            return true;
        }
    }
    if (snap->suffix_count > 0U) {
        const char *cur = domain;
        for (uint32_t step = 0U; step < APP_SIG_MAX_DOMAIN_LABELS && cur != NULL && *cur != '\0';
             step++) {
            struct sig_domain_entry key = {.domain = cur};
            const struct sig_domain_entry *hit = bsearch(
                &key, snap->suffix_domains, snap->suffix_count, sizeof(key), cmp_domain_entry);
            if (hit != NULL) {
                if (out != NULL) {
                    out->app_id = hit->app_id;
                    out->basis = basis;
                    out->rule_id = 0U;
                }
                return true;
            }
            const char *dot = strchr(cur, '.');
            cur = dot != NULL ? dot + 1 : NULL;
        }
    }
    return false;
}

static bool lookup_ipv4_one(const struct app_sig_snapshot *snap, uint32_t host_ip, uint8_t l4_proto,
                            uint8_t side_needed, uint16_t *app_id)
{
    for (uint8_t i = 0U; i < snap->ipv4_prefix_count; i++) {
        uint8_t plen = snap->ipv4_prefixes[i];
        uint32_t net = mask_ipv4_host(host_ip, plen);
        const uint8_t protos[2] = {l4_proto, 0U};
        const uint8_t proto_cnt = l4_proto != 0U ? 2U : 1U;
        const uint8_t sides[2] = {side_needed, APP_MATCH_ANY};
        for (uint8_t p = 0U; p < proto_cnt; p++) {
            for (uint8_t s = 0U; s < 2U; s++) {
                struct sig_ipv4_entry key = {
                    .net = net,
                    .prefix_len = plen,
                    .l4_proto = protos[p],
                    .match_side = sides[s],
                };
                const struct sig_ipv4_entry *hit = bsearch(
                    &key, snap->ipv4_entries, snap->ipv4_count, sizeof(key), cmp_ipv4_entry);
                if (hit != NULL) {
                    *app_id = hit->app_id;
                    return true;
                }
            }
        }
    }
    return false;
}

static bool lookup_ipv6_one(const struct app_sig_snapshot *snap, const uint8_t ip[16],
                            uint8_t l4_proto, uint8_t side_needed, uint16_t *app_id)
{
    for (uint8_t i = 0U; i < snap->ipv6_prefix_count; i++) {
        uint8_t plen = snap->ipv6_prefixes[i];
        uint8_t net[16];
        mask_ipv6_bytes(net, ip, plen);
        const uint8_t protos[2] = {l4_proto, 0U};
        const uint8_t proto_cnt = l4_proto != 0U ? 2U : 1U;
        const uint8_t sides[2] = {side_needed, APP_MATCH_ANY};
        for (uint8_t p = 0U; p < proto_cnt; p++) {
            for (uint8_t s = 0U; s < 2U; s++) {
                struct sig_ipv6_entry key = {
                    .prefix_len = plen,
                    .l4_proto = protos[p],
                    .match_side = sides[s],
                };
                memcpy(key.net, net, 16U);
                const struct sig_ipv6_entry *hit = bsearch(
                    &key, snap->ipv6_entries, snap->ipv6_count, sizeof(key), cmp_ipv6_entry);
                if (hit != NULL) {
                    *app_id = hit->app_id;
                    return true;
                }
            }
        }
    }
    return false;
}

/* 热路径：IPv4/IPv6 CIDR 最长前缀匹配（优先目的 IP，其次源 IP）。
 * Hot-path IPv4/IPv6 CIDR LPM lookup (destination first, then source). */
bool app_sig_match_ip(const struct app_sig_snapshot *snap, const struct pkt_flow_key *key,
                      struct app_sig_match *out)
{
    if (snap == NULL || key == NULL) {
        return false;
    }
    uint16_t app_id = APP_ID_UNKNOWN;
    bool matched = false;
    if (key->ip_version == 4U && snap->ipv4_count > 0U) {
        uint32_t dst_host = rte_be_to_cpu_32(key->address.ipv4.dst);
        uint32_t src_host = rte_be_to_cpu_32(key->address.ipv4.src);
        matched = lookup_ipv4_one(snap, dst_host, key->l4_proto, APP_MATCH_DST, &app_id) ||
                  lookup_ipv4_one(snap, src_host, key->l4_proto, APP_MATCH_SRC, &app_id);
    } else if (key->ip_version == 6U && snap->ipv6_count > 0U) {
        matched =
            lookup_ipv6_one(snap, key->address.ipv6.dst, key->l4_proto, APP_MATCH_DST, &app_id) ||
            lookup_ipv6_one(snap, key->address.ipv6.src, key->l4_proto, APP_MATCH_SRC, &app_id);
    }
    if (matched && out != NULL) {
        out->app_id = app_id;
        out->basis = APP_BASIS_SIG_IP;
        out->rule_id = 0U;
    }
    return matched;
}

static bool match_custom_domain(const struct sig_custom_entry *rule, const char *domain,
                                size_t domain_len)
{
    if (domain == NULL || domain_len == 0U || domain_len < rule->domain_len) {
        return false;
    }
    if (!rule->domain_wildcard) {
        return domain_len == rule->domain_len && memcmp(domain, rule->domain, domain_len) == 0;
    }
    if (domain_len == rule->domain_len) {
        return memcmp(domain, rule->domain, domain_len) == 0;
    }
    size_t diff = domain_len - rule->domain_len;
    return domain[diff - 1U] == '.' && memcmp(domain + diff, rule->domain, rule->domain_len) == 0;
}

static bool match_custom_payload(const struct sig_custom_entry *rule, const uint8_t *payload,
                                 uint32_t payload_len)
{
    if (payload == NULL || payload_len < (uint32_t)rule->payload_offset + rule->payload_len) {
        return false;
    }
    uint32_t limit =
        payload_len < APP_SIG_MAX_PAYLOAD_SCAN ? payload_len : APP_SIG_MAX_PAYLOAD_SCAN;
    if (rule->payload_depth != 0U) {
        uint32_t depth_end = (uint32_t)rule->payload_offset + rule->payload_depth;
        if (depth_end < limit) {
            limit = depth_end;
        }
    }
    if (limit < (uint32_t)rule->payload_offset + rule->payload_len) {
        return false;
    }
    uint32_t last_start = limit - rule->payload_len;
    uint8_t first = rule->payload[0];
    for (uint32_t pos = rule->payload_offset; pos <= last_start; pos++) {
        uint8_t c0 = rule->payload_caseless ? ascii_lower(payload[pos]) : payload[pos];
        if (c0 != first) {
            continue;
        }
        bool eq = true;
        for (uint16_t j = 1U; j < rule->payload_len; j++) {
            uint8_t cj = rule->payload_caseless ? ascii_lower(payload[pos + j]) : payload[pos + j];
            if (cj != rule->payload[j]) {
                eq = false;
                break;
            }
        }
        if (eq) {
            return true;
        }
    }
    return false;
}

static bool match_custom_ip(const struct sig_custom_entry *rule, const struct pkt_flow_key *key)
{
    if (rule->ip_version == 0U) {
        return true;
    }
    if (key == NULL || key->ip_version != rule->ip_version) {
        return false;
    }
    if (rule->ip_version == 4U) {
        uint32_t dst_m = mask_ipv4_host(rte_be_to_cpu_32(key->address.ipv4.dst), rule->prefix_len);
        uint32_t src_m = mask_ipv4_host(rte_be_to_cpu_32(key->address.ipv4.src), rule->prefix_len);
        if (rule->ip_match_side == APP_MATCH_DST) {
            return dst_m == rule->ipv4_net;
        }
        if (rule->ip_match_side == APP_MATCH_SRC) {
            return src_m == rule->ipv4_net;
        }
        return dst_m == rule->ipv4_net || src_m == rule->ipv4_net;
    }
    uint8_t masked[16];
    if (rule->ip_match_side == APP_MATCH_DST || rule->ip_match_side == APP_MATCH_ANY) {
        mask_ipv6_bytes(masked, key->address.ipv6.dst, rule->prefix_len);
        if (memcmp(masked, rule->ipv6_net, 16U) == 0) {
            return true;
        }
    }
    if (rule->ip_match_side == APP_MATCH_SRC || rule->ip_match_side == APP_MATCH_ANY) {
        mask_ipv6_bytes(masked, key->address.ipv6.src, rule->prefix_len);
        if (memcmp(masked, rule->ipv6_net, 16U) == 0) {
            return true;
        }
    }
    return false;
}

static bool match_custom_port(const struct sig_custom_entry *rule, const struct pkt_flow_key *key)
{
    if (rule->port_min == 0U && rule->port_max == 0U) {
        return true;
    }
    if (key == NULL) {
        return false;
    }
    uint16_t dst_p = rte_be_to_cpu_16(key->dst_port);
    uint16_t src_p = rte_be_to_cpu_16(key->src_port);
    bool dst_ok = dst_p >= rule->port_min && dst_p <= rule->port_max;
    bool src_ok = src_p >= rule->port_min && src_p <= rule->port_max;
    if (rule->port_match_side == APP_MATCH_DST) {
        return dst_ok;
    }
    if (rule->port_match_side == APP_MATCH_SRC) {
        return src_ok;
    }
    return dst_ok || src_ok;
}

bool app_sig_match_custom(const struct app_sig_snapshot *snap, const struct pkt_flow_key *key,
                          const char *domain, size_t domain_len, const uint8_t *payload,
                          uint32_t payload_len, struct app_sig_match *out)
{
    if (snap == NULL || snap->custom_count == 0U) {
        return false;
    }
    for (size_t i = 0U; i < snap->custom_count; i++) {
        const struct sig_custom_entry *rule = &snap->custom_rules[i];
        if (rule->l4_proto != 0U && (key == NULL || key->l4_proto != rule->l4_proto)) {
            continue;
        }
        if (!match_custom_port(rule, key)) {
            continue;
        }
        if (!match_custom_ip(rule, key)) {
            continue;
        }
        if (rule->has_domain && !match_custom_domain(rule, domain, domain_len)) {
            if ((domain == NULL || domain_len == 0U) && (payload == NULL || payload_len == 0U)) {
                return false;
            }
            continue;
        }
        if (rule->has_payload && !match_custom_payload(rule, payload, payload_len)) {
            if (payload == NULL || payload_len == 0U) {
                return false;
            }
            continue;
        }
        if (out != NULL) {
            out->app_id = rule->app_id;
            out->basis = APP_BASIS_CUSTOM;
            out->rule_id = rule->rule_id;
        }
        return true;
    }
    return false;
}

bool app_sig_lookup_app(const struct app_sig_snapshot *snap, uint16_t app_id, const char **name,
                        const char **category)
{
    if (snap == NULL || snap->app_count == 0U || app_id == APP_ID_UNKNOWN) {
        return false;
    }
    struct sig_app_entry key = {.app_id = app_id};
    const struct sig_app_entry *hit =
        bsearch(&key, snap->apps, snap->app_count, sizeof(key), cmp_app_entry);
    if (hit == NULL) {
        return false;
    }
    if (name != NULL) {
        *name = hit->name;
    }
    if (category != NULL) {
        *category = hit->category;
    }
    return true;
}

const char *app_match_basis_name(enum app_match_basis basis)
{
    switch (basis) {
    case APP_BASIS_NDPI:
        return "ndpi";
    case APP_BASIS_SIG_DOMAIN:
        return "sig_domain";
    case APP_BASIS_SIG_SNI:
        return "sig_sni";
    case APP_BASIS_SIG_IP:
        return "sig_ip";
    case APP_BASIS_CUSTOM:
        return "custom";
    case APP_BASIS_UNKNOWN:
    default:
        return "unknown";
    }
}

/* JSON 辅助解析函数。 / JSON parsing helpers using yyjson. */
static bool parse_cidr_str(const char *str, uint8_t *ip_version, uint8_t addr[16],
                           uint8_t *prefix_len)
{
    if (str == NULL) {
        return false;
    }
    const char *slash = strchr(str, '/');
    char ip_buf[64];
    size_t ip_len = slash != NULL ? (size_t)(slash - str) : strlen(str);
    if (ip_len == 0U || ip_len >= sizeof(ip_buf)) {
        return false;
    }
    memcpy(ip_buf, str, ip_len);
    ip_buf[ip_len] = '\0';

    memset(addr, 0, 16U);
    uint8_t ver = 0U;
    uint8_t max_bits = 0U;
    if (inet_pton(AF_INET, ip_buf, addr) == 1) {
        ver = 4U;
        max_bits = 32U;
    } else if (inet_pton(AF_INET6, ip_buf, addr) == 1) {
        ver = 6U;
        max_bits = 128U;
    } else {
        return false;
    }
    uint8_t plen = max_bits;
    if (slash != NULL) {
        const char *p = slash + 1;
        if (*p == '\0') {
            return false;
        }
        unsigned long val = 0U;
        for (; *p != '\0'; p++) {
            if (*p < '0' || *p > '9') {
                return false;
            }
            val = val * 10UL + (unsigned long)(*p - '0');
            if (val > max_bits) {
                return false;
            }
        }
        plen = (uint8_t)val;
    }
    *ip_version = ver;
    *prefix_len = plen;
    return true;
}

static bool parse_side_str(const char *str, uint8_t *side)
{
    if (str == NULL || strcmp(str, "dst") == 0) {
        *side = APP_MATCH_DST;
        return true;
    }
    if (strcmp(str, "src") == 0) {
        *side = APP_MATCH_SRC;
        return true;
    }
    if (strcmp(str, "any") == 0) {
        *side = APP_MATCH_ANY;
        return true;
    }
    return false;
}

static bool parse_proto_str(const char *str, uint8_t *proto)
{
    if (str == NULL || strcmp(str, "any") == 0) {
        *proto = 0U;
        return true;
    }
    if (strcmp(str, "tcp") == 0 || strcmp(str, "TCP") == 0) {
        *proto = IPPROTO_TCP;
        return true;
    }
    if (strcmp(str, "udp") == 0 || strcmp(str, "UDP") == 0) {
        *proto = IPPROTO_UDP;
        return true;
    }
    return false;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool parse_hex_bytes(const char *hex, uint8_t *out, size_t out_cap, uint16_t *out_len)
{
    size_t len = strlen(hex);
    if (len == 0U || (len & 1U) != 0U || len / 2U > out_cap) {
        return false;
    }
    for (size_t i = 0U; i < len / 2U; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = (uint16_t)(len / 2U);
    return true;
}

static bool read_u16_field(yyjson_val *obj, const char *key, bool required, uint16_t default_val,
                           uint16_t *out)
{
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (v == NULL) {
        if (required) {
            return false;
        }
        *out = default_val;
        return true;
    }
    if (!yyjson_is_uint(v)) {
        return false;
    }
    uint64_t val = yyjson_get_uint(v);
    if (val > UINT16_MAX) {
        return false;
    }
    *out = (uint16_t)val;
    return true;
}

static bool read_opt_str_field(yyjson_val *obj, const char *key, const char **out)
{
    *out = NULL;
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (v == NULL) {
        return true;
    }
    if (!yyjson_is_str(v)) {
        return false;
    }
    *out = yyjson_get_str(v);
    return *out != NULL;
}

static bool has_app_id(const struct app_sig_app_def *apps, size_t count, uint16_t id)
{
    for (size_t i = 0U; i < count; i++) {
        if (apps[i].app_id == id) {
            return true;
        }
    }
    return false;
}

enum app_sig_load_status app_sig_snapshot_from_json(const char *json, size_t json_len,
                                                    struct app_sig_snapshot **out, char *err,
                                                    size_t err_cap)
{
    if (json == NULL || out == NULL || json_len == 0U) {
        set_err(err, err_cap, "empty or null JSON signature input");
        return APP_SIG_ERR_ARG;
    }
    *out = NULL;
    if (json_len > APP_SIG_MAX_JSON_BYTES) {
        set_err(err, err_cap, "JSON signature input exceeds size limit");
        return APP_SIG_ERR_LIMIT;
    }

    yyjson_read_err jerr = {0};
    yyjson_doc *doc = yyjson_read_opts((char *)(uintptr_t)json, json_len, 0, NULL, &jerr);
    if (doc == NULL) {
        set_err(err, err_cap, "JSON parse error at pos %zu: %s", jerr.pos,
                jerr.msg != NULL ? jerr.msg : "unknown");
        return APP_SIG_ERR_FORMAT;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (root == NULL || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        set_err(err, err_cap, "JSON root must be an object");
        return APP_SIG_ERR_FORMAT;
    }

    uint64_t version = 1U;
    yyjson_val *ver_val = yyjson_obj_get(root, "version");
    if (ver_val != NULL) {
        if (!yyjson_is_uint(ver_val)) {
            yyjson_doc_free(doc);
            set_err(err, err_cap, "version must be an unsigned integer");
            return APP_SIG_ERR_FORMAT;
        }
        version = yyjson_get_uint(ver_val);
    }

    yyjson_val *apps_arr = yyjson_obj_get(root, "apps");
    yyjson_val *dom_arr = yyjson_obj_get(root, "domains");
    yyjson_val *ip_arr = yyjson_obj_get(root, "ip_prefixes");
    yyjson_val *cust_arr = yyjson_obj_get(root, "custom_apps");

    if ((apps_arr != NULL && !yyjson_is_arr(apps_arr)) ||
        (dom_arr != NULL && !yyjson_is_arr(dom_arr)) ||
        (ip_arr != NULL && !yyjson_is_arr(ip_arr)) ||
        (cust_arr != NULL && !yyjson_is_arr(cust_arr))) {
        yyjson_doc_free(doc);
        set_err(err, err_cap, "apps/domains/ip_prefixes/custom_apps must be arrays");
        return APP_SIG_ERR_FORMAT;
    }

    size_t n_apps_in = apps_arr != NULL ? yyjson_arr_size(apps_arr) : 0U;
    size_t n_doms = dom_arr != NULL ? yyjson_arr_size(dom_arr) : 0U;
    size_t n_ips = ip_arr != NULL ? yyjson_arr_size(ip_arr) : 0U;
    size_t n_cust = cust_arr != NULL ? yyjson_arr_size(cust_arr) : 0U;

    if (n_apps_in > APP_SIG_MAX_APPS || n_doms > APP_SIG_MAX_DOMAINS ||
        n_ips > APP_SIG_MAX_IP_PREFIXES || n_cust > APP_SIG_MAX_CUSTOM_RULES) {
        yyjson_doc_free(doc);
        set_err(err, err_cap, "JSON signature array exceeds limits");
        return APP_SIG_ERR_LIMIT;
    }

    size_t max_apps = n_apps_in + n_cust;
    if (max_apps > APP_SIG_MAX_APPS) {
        max_apps = APP_SIG_MAX_APPS;
    }
    struct app_sig_app_def *apps = max_apps > 0U ? calloc(max_apps, sizeof(*apps)) : NULL;
    struct app_sig_domain_def *doms = n_doms > 0U ? calloc(n_doms, sizeof(*doms)) : NULL;
    struct app_sig_ip_def *ips = n_ips > 0U ? calloc(n_ips, sizeof(*ips)) : NULL;
    struct app_sig_custom_def *custs = n_cust > 0U ? calloc(n_cust, sizeof(*custs)) : NULL;
    if ((max_apps > 0U && apps == NULL) || (n_doms > 0U && doms == NULL) ||
        (n_ips > 0U && ips == NULL) || (n_cust > 0U && custs == NULL)) {
        free(apps);
        free(doms);
        free(ips);
        free(custs);
        yyjson_doc_free(doc);
        set_err(err, err_cap, "out of memory parsing JSON signatures");
        return APP_SIG_ERR_NOMEM;
    }

    enum app_sig_load_status st = APP_SIG_OK;
    size_t app_count = 0U;

    if (apps_arr != NULL) {
        size_t idx = 0U;
        size_t max = 0U;
        yyjson_val *item = NULL;
        yyjson_arr_foreach(apps_arr, idx, max, item)
        {
            if (!yyjson_is_obj(item)) {
                set_err(err, err_cap, "apps[%zu] must be an object", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            uint16_t id = 0U;
            if (!read_u16_field(item, "id", true, 0U, &id)) {
                set_err(err, err_cap, "apps[%zu].id invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            const char *name = yyjson_get_str(yyjson_obj_get(item, "name"));
            const char *cat = NULL;
            if (name == NULL || !read_opt_str_field(item, "category", &cat) || strlen(name) == 0U ||
                strlen(name) >= APP_SIG_MAX_NAME ||
                (cat != NULL && strlen(cat) >= APP_SIG_MAX_CATEGORY)) {
                set_err(err, err_cap, "apps[%zu] name/category invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            apps[app_count].app_id = id;
            (void)snprintf(apps[app_count].name, sizeof(apps[app_count].name), "%s", name);
            (void)snprintf(apps[app_count].category, sizeof(apps[app_count].category), "%s",
                           cat != NULL ? cat : "General");
            app_count++;
        }
    }

    if (st == APP_SIG_OK && dom_arr != NULL) {
        size_t idx = 0U;
        size_t max = 0U;
        yyjson_val *item = NULL;
        yyjson_arr_foreach(dom_arr, idx, max, item)
        {
            if (!yyjson_is_obj(item)) {
                set_err(err, err_cap, "domains[%zu] must be an object", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            const char *dom = yyjson_get_str(yyjson_obj_get(item, "domain"));
            uint16_t app_id = 0U;
            uint16_t prio = 100U;
            if (dom == NULL || strlen(dom) >= sizeof(doms[idx].domain) ||
                !read_u16_field(item, "app_id", true, 0U, &app_id) ||
                !read_u16_field(item, "priority", false, 100U, &prio)) {
                set_err(err, err_cap, "domains[%zu] fields invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            yyjson_val *wc_val = yyjson_obj_get(item, "wildcard");
            if (wc_val != NULL && !yyjson_is_bool(wc_val)) {
                set_err(err, err_cap, "domains[%zu].wildcard must be bool", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            doms[idx].app_id = app_id;
            doms[idx].priority = prio;
            doms[idx].wildcard = wc_val != NULL ? yyjson_get_bool(wc_val) : false;
            (void)snprintf(doms[idx].domain, sizeof(doms[idx].domain), "%s", dom);
        }
    }

    if (st == APP_SIG_OK && ip_arr != NULL) {
        size_t idx = 0U;
        size_t max = 0U;
        yyjson_val *item = NULL;
        yyjson_arr_foreach(ip_arr, idx, max, item)
        {
            if (!yyjson_is_obj(item)) {
                set_err(err, err_cap, "ip_prefixes[%zu] must be an object", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            const char *cidr = yyjson_get_str(yyjson_obj_get(item, "cidr"));
            const char *side_s = NULL;
            const char *proto_s = NULL;
            uint16_t app_id = 0U;
            uint16_t prio = 100U;
            if (cidr == NULL || !read_opt_str_field(item, "side", &side_s) ||
                !read_opt_str_field(item, "proto", &proto_s) ||
                !read_u16_field(item, "app_id", true, 0U, &app_id) ||
                !read_u16_field(item, "priority", false, 100U, &prio) ||
                !parse_cidr_str(cidr, &ips[idx].ip_version, ips[idx].addr, &ips[idx].prefix_len) ||
                !parse_side_str(side_s, &ips[idx].match_side) ||
                !parse_proto_str(proto_s, &ips[idx].l4_proto)) {
                set_err(err, err_cap, "ip_prefixes[%zu] fields invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            ips[idx].app_id = app_id;
            ips[idx].priority = prio;
        }
    }

    if (st == APP_SIG_OK && cust_arr != NULL) {
        size_t idx = 0U;
        size_t max = 0U;
        yyjson_val *item = NULL;
        yyjson_arr_foreach(cust_arr, idx, max, item)
        {
            if (!yyjson_is_obj(item)) {
                set_err(err, err_cap, "custom_apps[%zu] must be an object", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            struct app_sig_custom_def *c = &custs[idx];
            yyjson_val *rid_val = yyjson_obj_get(item, "rule_id");
            if (rid_val != NULL) {
                if (!yyjson_is_uint(rid_val) || yyjson_get_uint(rid_val) == 0U ||
                    yyjson_get_uint(rid_val) > UINT32_MAX) {
                    set_err(err, err_cap, "custom_apps[%zu].rule_id invalid", idx);
                    st = APP_SIG_ERR_FORMAT;
                    break;
                }
                c->rule_id = (uint32_t)yyjson_get_uint(rid_val);
            } else {
                c->rule_id = (uint32_t)(idx + 1U);
            }
            if (!read_u16_field(item, "app_id", true, 0U, &c->app_id) ||
                !read_u16_field(item, "priority", false, 100U, &c->priority)) {
                set_err(err, err_cap, "custom_apps[%zu] app_id/priority invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            const char *proto_s = NULL;
            const char *ip_side_s = NULL;
            const char *port_side_s = NULL;
            if (!read_opt_str_field(item, "proto", &proto_s) ||
                !read_opt_str_field(item, "ip_side", &ip_side_s) ||
                !read_opt_str_field(item, "port_side", &port_side_s) ||
                !parse_proto_str(proto_s, &c->l4_proto) ||
                !parse_side_str(ip_side_s, &c->ip_match_side) ||
                !parse_side_str(port_side_s, &c->port_match_side)) {
                set_err(err, err_cap, "custom_apps[%zu] proto/side invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            yyjson_val *cidr_v = yyjson_obj_get(item, "cidr");
            if (cidr_v != NULL) {
                const char *cidr = yyjson_get_str(cidr_v);
                if (cidr == NULL ||
                    !parse_cidr_str(cidr, &c->ip_version, c->addr, &c->prefix_len)) {
                    set_err(err, err_cap, "custom_apps[%zu].cidr invalid", idx);
                    st = APP_SIG_ERR_FORMAT;
                    break;
                }
            }
            uint16_t single_port = 0U;
            if (!read_u16_field(item, "port", false, 0U, &single_port) ||
                !read_u16_field(item, "port_min", false, single_port, &c->port_min) ||
                !read_u16_field(item, "port_max", false, single_port, &c->port_max)) {
                set_err(err, err_cap, "custom_apps[%zu] port fields invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            yyjson_val *dom_v = yyjson_obj_get(item, "domain");
            if (dom_v != NULL) {
                const char *dom = yyjson_get_str(dom_v);
                if (dom == NULL || strlen(dom) >= sizeof(c->domain)) {
                    set_err(err, err_cap, "custom_apps[%zu].domain invalid", idx);
                    st = APP_SIG_ERR_FORMAT;
                    break;
                }
                c->has_domain = true;
                (void)snprintf(c->domain, sizeof(c->domain), "%s", dom);
            }
            yyjson_val *pay_v = yyjson_obj_get(item, "payload");
            yyjson_val *pay_hex_v = yyjson_obj_get(item, "payload_hex");
            if (pay_v != NULL && pay_hex_v != NULL) {
                set_err(err, err_cap,
                        "custom_apps[%zu] cannot specify both payload and payload_hex", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            if (pay_v != NULL) {
                const char *ps = yyjson_get_str(pay_v);
                size_t plen = ps != NULL ? yyjson_get_len(pay_v) : 0U;
                if (ps == NULL || plen == 0U || plen > APP_SIG_MAX_PAYLOAD_LEN) {
                    set_err(err, err_cap, "custom_apps[%zu].payload invalid", idx);
                    st = APP_SIG_ERR_FORMAT;
                    break;
                }
                c->has_payload = true;
                c->payload_len = (uint16_t)plen;
                memcpy(c->payload, ps, plen);
            } else if (pay_hex_v != NULL) {
                const char *hs = yyjson_get_str(pay_hex_v);
                if (hs == NULL ||
                    !parse_hex_bytes(hs, c->payload, sizeof(c->payload), &c->payload_len)) {
                    set_err(err, err_cap, "custom_apps[%zu].payload_hex invalid", idx);
                    st = APP_SIG_ERR_FORMAT;
                    break;
                }
                c->has_payload = true;
            }
            yyjson_val *cl_v = yyjson_obj_get(item, "payload_caseless");
            if (cl_v != NULL) {
                if (!yyjson_is_bool(cl_v)) {
                    set_err(err, err_cap, "custom_apps[%zu].payload_caseless must be bool", idx);
                    st = APP_SIG_ERR_FORMAT;
                    break;
                }
                c->payload_caseless = yyjson_get_bool(cl_v);
            }
            if (!read_u16_field(item, "payload_offset", false, 0U, &c->payload_offset) ||
                !read_u16_field(item, "payload_depth", false, 0U, &c->payload_depth)) {
                set_err(err, err_cap, "custom_apps[%zu] payload offset/depth invalid", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            /* 可选内联应用名称/分类自动注册。 / Optional inline app metadata registration. */
            const char *cname = NULL;
            const char *ccat = NULL;
            if (!read_opt_str_field(item, "name", &cname) ||
                !read_opt_str_field(item, "category", &ccat)) {
                set_err(err, err_cap, "custom_apps[%zu] name/category must be string", idx);
                st = APP_SIG_ERR_FORMAT;
                break;
            }
            if (cname != NULL && strlen(cname) > 0U && strlen(cname) < APP_SIG_MAX_NAME &&
                (ccat == NULL || strlen(ccat) < APP_SIG_MAX_CATEGORY) &&
                !has_app_id(apps, app_count, c->app_id)) {
                if (app_count >= APP_SIG_MAX_APPS) {
                    set_err(err, err_cap, "app metadata count exceeds limit");
                    st = APP_SIG_ERR_LIMIT;
                    break;
                }
                apps[app_count].app_id = c->app_id;
                (void)snprintf(apps[app_count].name, sizeof(apps[app_count].name), "%s", cname);
                (void)snprintf(apps[app_count].category, sizeof(apps[app_count].category), "%s",
                               ccat != NULL ? ccat : "Custom");
                app_count++;
            }
        }
    }

    if (st == APP_SIG_OK) {
        struct app_sig_bundle bundle = {
            .version = version,
            .apps = apps,
            .app_count = app_count,
            .domains = doms,
            .domain_count = n_doms,
            .ip_prefixes = ips,
            .ip_prefix_count = n_ips,
            .custom_rules = custs,
            .custom_rule_count = n_cust,
        };
        st = app_sig_snapshot_build(&bundle, out, err, err_cap);
    }

    free(apps);
    free(doms);
    free(ips);
    free(custs);
    yyjson_doc_free(doc);
    return st;
}

enum app_sig_load_status app_sig_snapshot_from_file(const char *path, struct app_sig_snapshot **out,
                                                    char *err, size_t err_cap)
{
    if (path == NULL || out == NULL) {
        set_err(err, err_cap, "invalid file path argument");
        return APP_SIG_ERR_ARG;
    }
    *out = NULL;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        set_err(err, err_cap, "failed to open signature file: %s", strerror(errno));
        return APP_SIG_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        (void)fclose(fp);
        set_err(err, err_cap, "failed to seek signature file");
        return APP_SIG_ERR_IO;
    }
    long fsize = ftell(fp);
    if (fsize <= 0 || (uint64_t)fsize > APP_SIG_MAX_JSON_BYTES) {
        (void)fclose(fp);
        set_err(err, err_cap, "signature file empty or exceeds limit");
        return fsize <= 0 ? APP_SIG_ERR_FORMAT : APP_SIG_ERR_LIMIT;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        (void)fclose(fp);
        set_err(err, err_cap, "failed to rewind signature file");
        return APP_SIG_ERR_IO;
    }
    size_t len = (size_t)fsize;
    char *buf = malloc(len + 1U);
    if (buf == NULL) {
        (void)fclose(fp);
        set_err(err, err_cap, "out of memory reading signature file");
        return APP_SIG_ERR_NOMEM;
    }
    size_t nread = fread(buf, 1U, len, fp);
    (void)fclose(fp);
    if (nread != len) {
        free(buf);
        set_err(err, err_cap, "short read on signature file");
        return APP_SIG_ERR_IO;
    }
    buf[len] = '\0';
    enum app_sig_load_status st = app_sig_snapshot_from_json(buf, len, out, err, err_cap);
    free(buf);
    return st;
}

/* 内置国内常见应用示例特征库（域名/SNI/IP 前缀）。 / Built-in domestic app signature catalog. */
enum app_sig_load_status app_sig_snapshot_builtin(struct app_sig_snapshot **out, char *err,
                                                  size_t err_cap)
{
    static const char builtin_json[] =
        "{"
        "\"version\": 1,"
        "\"apps\": ["
        "  {\"id\": 32768, \"name\": \"WeChat\", \"category\": \"IM\"},"
        "  {\"id\": 32769, \"name\": \"WeCom\", \"category\": \"Collaboration\"},"
        "  {\"id\": 32770, \"name\": \"DingTalk\", \"category\": \"Collaboration\"},"
        "  {\"id\": 32771, \"name\": \"Feishu\", \"category\": \"Collaboration\"},"
        "  {\"id\": 32772, \"name\": \"TencentMeeting\", \"category\": \"Conference\"},"
        "  {\"id\": 32773, \"name\": \"Douyin\", \"category\": \"Video\"},"
        "  {\"id\": 32774, \"name\": \"Alipay\", \"category\": \"Payment\"},"
        "  {\"id\": 32775, \"name\": \"Taobao\", \"category\": \"Ecommerce\"},"
        "  {\"id\": 32776, \"name\": \"Bilibili\", \"category\": \"Video\"},"
        "  {\"id\": 32777, \"name\": \"Baidu\", \"category\": \"Search\"}"
        "],"
        "\"domains\": ["
        "  {\"domain\": \"*.weixin.qq.com\", \"app_id\": 32768},"
        "  {\"domain\": \"*.wechat.com\", \"app_id\": 32768},"
        "  {\"domain\": \"*.work.weixin.qq.com\", \"app_id\": 32769},"
        "  {\"domain\": \"*.dingtalk.com\", \"app_id\": 32770},"
        "  {\"domain\": \"*.feishu.cn\", \"app_id\": 32771},"
        "  {\"domain\": \"*.larksuite.com\", \"app_id\": 32771},"
        "  {\"domain\": \"*.meeting.qq.com\", \"app_id\": 32772},"
        "  {\"domain\": \"*.douyin.com\", \"app_id\": 32773},"
        "  {\"domain\": \"*.amemv.com\", \"app_id\": 32773},"
        "  {\"domain\": \"*.alipay.com\", \"app_id\": 32774},"
        "  {\"domain\": \"*.taobao.com\", \"app_id\": 32775},"
        "  {\"domain\": \"*.bilibili.com\", \"app_id\": 32776},"
        "  {\"domain\": \"*.baidu.com\", \"app_id\": 32777}"
        "],"
        "\"ip_prefixes\": ["
        "  {\"cidr\": \"101.226.129.0/24\", \"app_id\": 32768, \"side\": \"dst\"},"
        "  {\"cidr\": \"47.96.0.0/16\", \"app_id\": 32770, \"side\": \"dst\"},"
        "  {\"cidr\": \"110.242.68.0/24\", \"app_id\": 32777, \"side\": \"dst\"}"
        "]"
        "}";
    return app_sig_snapshot_from_json(builtin_json, sizeof(builtin_json) - 1U, out, err, err_cap);
}

/* RCU 热更新管理器。 / RCU hot-reload manager. */
bool app_sig_manager_init(struct app_sig_manager *mgr, uint16_t reader_count)
{
    if (mgr == NULL || reader_count == 0U || reader_count > DP_RCU_MAX_READERS) {
        return false;
    }
    memset(mgr, 0, sizeof(*mgr));
    atomic_init(&mgr->active, NULL);
    atomic_init(&mgr->limit_rejected, 0U);
    if (!dp_rcu_init(&mgr->rcu, reader_count)) {
        return false;
    }
    mgr->next_version = 1U;
    return true;
}

uint32_t app_sig_manager_reclaim(struct app_sig_manager *mgr)
{
    if (mgr == NULL) {
        return 0U;
    }
    uint32_t reclaimed = 0U;
    for (uint32_t i = 0U; i < APP_SIG_RETIRE_SLOTS; i++) {
        if (!mgr->retired[i].occupied) {
            continue;
        }
        if (dp_rcu_can_reclaim(&mgr->rcu, mgr->retired[i].retire_epoch)) {
            app_sig_snapshot_destroy(mgr->retired[i].snapshot);
            mgr->retired[i].snapshot = NULL;
            mgr->retired[i].retire_epoch = 0U;
            mgr->retired[i].occupied = false;
            mgr->reclaimed++;
            reclaimed++;
        }
    }
    return reclaimed;
}

enum app_sig_load_status app_sig_manager_swap(struct app_sig_manager *mgr,
                                              struct app_sig_snapshot *next, uint64_t *elapsed_ns,
                                              char *err, size_t err_cap)
{
    if (elapsed_ns != NULL) {
        *elapsed_ns = 0U;
    }
    if (mgr == NULL || next == NULL) {
        set_err(err, err_cap, "invalid swap arguments");
        return APP_SIG_ERR_ARG;
    }
    uint64_t t0 = monotonic_ns();
    (void)app_sig_manager_reclaim(mgr);

    const struct app_sig_snapshot *old = atomic_load_explicit(&mgr->active, memory_order_relaxed);
    int free_slot = -1;
    if (old != NULL) {
        for (uint32_t i = 0U; i < APP_SIG_RETIRE_SLOTS; i++) {
            if (!mgr->retired[i].occupied) {
                free_slot = (int)i;
                break;
            }
        }
        if (free_slot < 0) {
            mgr->swaps_failed++;
            set_err(err, err_cap, "retire slots full; wait for RCU grace period");
            return APP_SIG_ERR_BUSY;
        }
    }

    if (next->version < mgr->next_version) {
        next->version = mgr->next_version;
    }
    mgr->next_version = next->version + 1U;

    /* 原子 release 发布新快照；在途读端继续安全读取旧快照。 /
     * Publish next snapshot with release semantics while in-flight readers finish safely. */
    atomic_store_explicit(&mgr->active, next, memory_order_release);
    uint64_t retire_epoch = dp_rcu_advance_epoch(&mgr->rcu);

    if (old != NULL) {
        mgr->retired[free_slot].snapshot = (struct app_sig_snapshot *)(uintptr_t)old;
        mgr->retired[free_slot].retire_epoch = retire_epoch;
        mgr->retired[free_slot].occupied = true;
        (void)app_sig_manager_reclaim(mgr);
    }

    mgr->swaps_ok++;
    uint64_t t1 = monotonic_ns();
    if (elapsed_ns != NULL) {
        *elapsed_ns = t1 >= t0 ? (t1 - t0) : 0U;
    }
    return APP_SIG_OK;
}

enum app_sig_load_status app_sig_manager_reload_json(struct app_sig_manager *mgr, const char *json,
                                                     size_t json_len, uint64_t *elapsed_ns,
                                                     char *err, size_t err_cap)
{
    if (mgr == NULL) {
        set_err(err, err_cap, "null signature manager");
        return APP_SIG_ERR_ARG;
    }
    struct app_sig_snapshot *next = NULL;
    enum app_sig_load_status st = app_sig_snapshot_from_json(json, json_len, &next, err, err_cap);
    if (st != APP_SIG_OK) {
        mgr->swaps_failed++;
        if (st == APP_SIG_ERR_LIMIT) {
            atomic_fetch_add_explicit(&mgr->limit_rejected, 1U, memory_order_relaxed);
        }
        return st;
    }
    st = app_sig_manager_swap(mgr, next, elapsed_ns, err, err_cap);
    if (st != APP_SIG_OK) {
        app_sig_snapshot_destroy(next);
    }
    return st;
}

enum app_sig_load_status app_sig_manager_reload_file(struct app_sig_manager *mgr, const char *path,
                                                     uint64_t *elapsed_ns, char *err,
                                                     size_t err_cap)
{
    if (mgr == NULL) {
        set_err(err, err_cap, "null signature manager");
        return APP_SIG_ERR_ARG;
    }
    struct app_sig_snapshot *next = NULL;
    enum app_sig_load_status st = app_sig_snapshot_from_file(path, &next, err, err_cap);
    if (st != APP_SIG_OK) {
        mgr->swaps_failed++;
        if (st == APP_SIG_ERR_LIMIT) {
            atomic_fetch_add_explicit(&mgr->limit_rejected, 1U, memory_order_relaxed);
        }
        return st;
    }
    st = app_sig_manager_swap(mgr, next, elapsed_ns, err, err_cap);
    if (st != APP_SIG_OK) {
        app_sig_snapshot_destroy(next);
    }
    return st;
}

void app_sig_manager_destroy(struct app_sig_manager *mgr)
{
    if (mgr == NULL) {
        return;
    }
    const struct app_sig_snapshot *cur =
        atomic_exchange_explicit(&mgr->active, NULL, memory_order_acq_rel);
    if (cur != NULL) {
        app_sig_snapshot_destroy((struct app_sig_snapshot *)(uintptr_t)cur);
    }
    for (uint32_t i = 0U; i < APP_SIG_RETIRE_SLOTS; i++) {
        if (mgr->retired[i].occupied) {
            app_sig_snapshot_destroy(mgr->retired[i].snapshot);
            mgr->retired[i].snapshot = NULL;
            mgr->retired[i].retire_epoch = 0U;
            mgr->retired[i].occupied = false;
        }
    }
}

void app_sig_manager_get_stats(const struct app_sig_manager *mgr, struct app_sig_manager_stats *out)
{
    if (mgr == NULL || out == NULL) {
        return;
    }
    const struct app_sig_snapshot *cur = atomic_load_explicit(&mgr->active, memory_order_acquire);
    uint32_t pending = 0U;
    for (uint32_t i = 0U; i < APP_SIG_RETIRE_SLOTS; i++) {
        if (mgr->retired[i].occupied) {
            pending++;
        }
    }
    out->version = cur != NULL ? cur->version : 0U;
    out->swaps_ok = mgr->swaps_ok;
    out->swaps_failed = mgr->swaps_failed;
    out->reclaimed = mgr->reclaimed;
    out->limit_rejected = atomic_load_explicit(&mgr->limit_rejected, memory_order_relaxed);
    out->retired_pending = pending;
}

const struct app_sig_snapshot *app_sig_manager_acquire(struct app_sig_manager *mgr,
                                                       struct dp_rcu_reader *reader, uint16_t slot)
{
    if (mgr == NULL || reader == NULL) {
        return NULL;
    }
    if (!dp_rcu_read_lock(&mgr->rcu, reader, slot)) {
        return NULL;
    }
    return atomic_load_explicit(&mgr->active, memory_order_acquire);
}

void app_sig_manager_release(struct app_sig_manager *mgr, struct dp_rcu_reader *reader)
{
    if (mgr == NULL || reader == NULL) {
        return;
    }
    dp_rcu_read_unlock(&mgr->rcu, reader);
}
