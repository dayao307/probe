#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RULE_LINE_LEN 1024U
#define MAX_RULE_LINES 262144U
#define MAX_TOKENS_PER_LINE 32U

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

void dp_filter_parsed_rules_init(struct dp_filter_parsed_rules *parsed,
                                 struct dp_filter_rule *acl_buf, uint32_t acl_cap,
                                 struct dp_filter_bpf_rule *bpf_buf, uint32_t bpf_cap)
{
    if (parsed == NULL) {
        return;
    }
    memset(parsed, 0, sizeof(*parsed));
    parsed->acl_rules = acl_buf;
    parsed->acl_cap = acl_cap;
    parsed->bpf_rules = bpf_buf;
    parsed->bpf_cap = bpf_cap;
    parsed->default_action = DP_FILTER_ACT_DETECT;
    parsed->elephant_bytes_threshold = DP_FILTER_ELEPHANT_DEFAULT_BYTES;
}

static bool parse_u64(const char *s, uint64_t *out)
{
    if (s == NULL || *s == '\0' || *s == '-' || *s == '+') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool parse_u32_range(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out)
{
    uint64_t v = 0U;
    if (!parse_u64(s, &v) || v < min_v || v > max_v) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool parse_action(const char *s, enum dp_filter_action *out)
{
    if (strcmp(s, "detect") == 0) {
        *out = DP_FILTER_ACT_DETECT;
        return true;
    }
    if (strcmp(s, "drop") == 0) {
        *out = DP_FILTER_ACT_DROP;
        return true;
    }
    if (strcmp(s, "stats_only") == 0 || strcmp(s, "whitelist") == 0) {
        *out = DP_FILTER_ACT_STATS_ONLY;
        return true;
    }
    if (strcmp(s, "detect_store") == 0 || strcmp(s, "store") == 0) {
        *out = DP_FILTER_ACT_DETECT_STORE;
        return true;
    }
    return false;
}

static bool parse_proto(const char *s, uint8_t *proto, uint8_t *mask)
{
    if (strcmp(s, "any") == 0) {
        *proto = 0U;
        *mask = 0U;
        return true;
    }
    if (strcmp(s, "tcp") == 0) {
        *proto = IPPROTO_TCP;
        *mask = 0xFFU;
        return true;
    }
    if (strcmp(s, "udp") == 0) {
        *proto = IPPROTO_UDP;
        *mask = 0xFFU;
        return true;
    }
    if (strcmp(s, "icmp") == 0) {
        *proto = IPPROTO_ICMP;
        *mask = 0xFFU;
        return true;
    }
    if (strcmp(s, "icmpv6") == 0) {
        *proto = IPPROTO_ICMPV6;
        *mask = 0xFFU;
        return true;
    }
    if (strcmp(s, "sctp") == 0) {
        *proto = IPPROTO_SCTP;
        *mask = 0xFFU;
        return true;
    }
    uint32_t num = 0U;
    if (!parse_u32_range(s, 0U, 255U, &num)) {
        return false;
    }
    *proto = (uint8_t)num;
    *mask = 0xFFU;
    return true;
}

static bool parse_port_range(const char *s, uint16_t *lo, uint16_t *hi)
{
    if (strcmp(s, "any") == 0) {
        *lo = 0U;
        *hi = UINT16_MAX;
        return true;
    }
    const char *sep = strchr(s, ':');
    if (sep == NULL) {
        sep = strchr(s, '-');
    }
    if (sep == NULL) {
        uint32_t port = 0U;
        if (!parse_u32_range(s, 0U, UINT16_MAX, &port)) {
            return false;
        }
        *lo = (uint16_t)port;
        *hi = (uint16_t)port;
        return true;
    }
    size_t left_len = (size_t)(sep - s);
    if (left_len == 0U || left_len >= 16U) {
        return false;
    }
    char left[16];
    memcpy(left, s, left_len);
    left[left_len] = '\0';
    uint32_t p_lo = 0U;
    uint32_t p_hi = 0U;
    if (!parse_u32_range(left, 0U, UINT16_MAX, &p_lo) ||
        !parse_u32_range(sep + 1, 0U, UINT16_MAX, &p_hi) || p_lo > p_hi) {
        return false;
    }
    *lo = (uint16_t)p_lo;
    *hi = (uint16_t)p_hi;
    return true;
}

static bool parse_val_mask_u16(const char *s, uint16_t max_val, uint16_t *val, uint16_t *mask)
{
    const char *slash = strchr(s, '/');
    if (slash == NULL) {
        uint32_t v = 0U;
        if (!parse_u32_range(s, 0U, max_val, &v)) {
            return false;
        }
        *val = (uint16_t)v;
        *mask = max_val;
        return true;
    }
    size_t left_len = (size_t)(slash - s);
    if (left_len == 0U || left_len >= 16U) {
        return false;
    }
    char left[16];
    memcpy(left, s, left_len);
    left[left_len] = '\0';
    uint32_t v = 0U;
    uint32_t m = 0U;
    if (!parse_u32_range(left, 0U, max_val, &v) || !parse_u32_range(slash + 1, 0U, max_val, &m)) {
        return false;
    }
    *val = (uint16_t)v;
    *mask = (uint16_t)m;
    return true;
}

static bool parse_cidr(const char *s, uint8_t *ip_ver, uint32_t *v4_ip, uint8_t v6_ip[16],
                       uint8_t *prefix)
{
    if (strcmp(s, "any") == 0) {
        *v4_ip = 0U;
        memset(v6_ip, 0, 16U);
        *prefix = 0U;
        return true;
    }
    char addr_buf[64];
    const char *slash = strchr(s, '/');
    size_t addr_len = slash == NULL ? strlen(s) : (size_t)(slash - s);
    if (addr_len == 0U || addr_len >= sizeof(addr_buf)) {
        return false;
    }
    memcpy(addr_buf, s, addr_len);
    addr_buf[addr_len] = '\0';

    struct in_addr in4;
    if (inet_pton(AF_INET, addr_buf, &in4) == 1) {
        uint32_t pfx = 32U;
        if (slash != NULL && !parse_u32_range(slash + 1, 0U, 32U, &pfx)) {
            return false;
        }
        *ip_ver = 4U;
        *v4_ip = ntohl(in4.s_addr);
        *prefix = (uint8_t)pfx;
        return true;
    }

    struct in6_addr in6;
    if (inet_pton(AF_INET6, addr_buf, &in6) == 1) {
        uint32_t pfx = 128U;
        if (slash != NULL && !parse_u32_range(slash + 1, 0U, 128U, &pfx)) {
            return false;
        }
        *ip_ver = 6U;
        memcpy(v6_ip, in6.s6_addr, 16U);
        *prefix = (uint8_t)pfx;
        return true;
    }
    return false;
}

static int hex_val(char c)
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

static bool parse_mac_addr(const char *s, uint8_t mac[6])
{
    if (strlen(s) != 17U) {
        return false;
    }
    for (unsigned int i = 0U; i < 6U; ++i) {
        int hi = hex_val(s[i * 3U]);
        int lo = hex_val(s[i * 3U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        if (i < 5U && s[i * 3U + 2U] != ':') {
            return false;
        }
        mac[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool parse_mac_with_mask(const char *s, uint8_t mac[6], uint8_t mask[6])
{
    const char *slash = strchr(s, '/');
    if (slash == NULL) {
        if (!parse_mac_addr(s, mac)) {
            return false;
        }
        memset(mask, 0xFF, 6U);
        return true;
    }
    size_t left_len = (size_t)(slash - s);
    if (left_len != 17U) {
        return false;
    }
    char left[18];
    memcpy(left, s, 17U);
    left[17] = '\0';
    return parse_mac_addr(left, mac) && parse_mac_addr(slash + 1, mask);
}

static bool parse_acl_line(char *line, uint32_t line_no, struct dp_filter_parsed_rules *out,
                           char *err, size_t err_cap)
{
    if (out->acl_count >= out->acl_cap || out->acl_rules == NULL) {
        set_err(err, err_cap, "line %u: ACL rule capacity exceeded (%u)", line_no, out->acl_cap);
        return false;
    }

    struct dp_filter_rule rule;
    dp_filter_rule_init(&rule);
    rule.rule_id = out->acl_count + 1U;
    uint8_t seen_ver = 0U;

    char *p = line;
    uint32_t tokens = 0U;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (tokens >= MAX_TOKENS_PER_LINE) {
            set_err(err, err_cap, "line %u: too many tokens in ACL rule", line_no);
            return false;
        }
        char *tok = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
        tokens++;

        char *eq = strchr(tok, '=');
        if (eq == NULL || eq == tok || eq[1] == '\0') {
            set_err(err, err_cap, "line %u: malformed token '%s'", line_no, tok);
            return false;
        }
        *eq = '\0';
        const char *k = tok;
        const char *v = eq + 1;

        if (strcmp(k, "id") == 0) {
            if (!parse_u32_range(v, 1U, UINT32_MAX, &rule.rule_id)) {
                set_err(err, err_cap, "line %u: invalid id '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "priority") == 0) {
            if (!parse_u32_range(v, RTE_ACL_MIN_PRIORITY, RTE_ACL_MAX_PRIORITY, &rule.priority)) {
                set_err(err, err_cap, "line %u: invalid priority '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "action") == 0) {
            if (!parse_action(v, &rule.action)) {
                set_err(err, err_cap, "line %u: invalid action '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "family") == 0) {
            if (strcmp(v, "ipv4") == 0) {
                if (seen_ver != 0U && seen_ver != 4U) {
                    set_err(err, err_cap, "line %u: conflicting IP family", line_no);
                    return false;
                }
                seen_ver = 4U;
                rule.ip_version = 4U;
            } else if (strcmp(v, "ipv6") == 0) {
                if (seen_ver != 0U && seen_ver != 6U) {
                    set_err(err, err_cap, "line %u: conflicting IP family", line_no);
                    return false;
                }
                seen_ver = 6U;
                rule.ip_version = 6U;
            } else {
                set_err(err, err_cap, "line %u: invalid family '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "proto") == 0) {
            if (!parse_proto(v, &rule.proto, &rule.proto_mask)) {
                set_err(err, err_cap, "line %u: invalid proto '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "src") == 0) {
            uint8_t ver = 0U;
            uint32_t v4 = 0U;
            uint8_t v6[16];
            uint8_t pfx = 0U;
            if (!parse_cidr(v, &ver, &v4, v6, &pfx)) {
                set_err(err, err_cap, "line %u: invalid src CIDR '%s'", line_no, v);
                return false;
            }
            if (ver != 0U) {
                if (seen_ver != 0U && seen_ver != ver) {
                    set_err(err, err_cap, "line %u: src/dst IP family mismatch", line_no);
                    return false;
                }
                seen_ver = ver;
                rule.ip_version = ver;
                if (ver == 4U) {
                    rule.addr.ipv4.src_ip = v4;
                    rule.addr.ipv4.src_prefix = pfx;
                } else {
                    memcpy(rule.addr.ipv6.src_ip, v6, 16U);
                    rule.addr.ipv6.src_prefix = pfx;
                }
            }
        } else if (strcmp(k, "dst") == 0) {
            uint8_t ver = 0U;
            uint32_t v4 = 0U;
            uint8_t v6[16];
            uint8_t pfx = 0U;
            if (!parse_cidr(v, &ver, &v4, v6, &pfx)) {
                set_err(err, err_cap, "line %u: invalid dst CIDR '%s'", line_no, v);
                return false;
            }
            if (ver != 0U) {
                if (seen_ver != 0U && seen_ver != ver) {
                    set_err(err, err_cap, "line %u: src/dst IP family mismatch", line_no);
                    return false;
                }
                seen_ver = ver;
                rule.ip_version = ver;
                if (ver == 4U) {
                    rule.addr.ipv4.dst_ip = v4;
                    rule.addr.ipv4.dst_prefix = pfx;
                } else {
                    memcpy(rule.addr.ipv6.dst_ip, v6, 16U);
                    rule.addr.ipv6.dst_prefix = pfx;
                }
            }
        } else if (strcmp(k, "sport") == 0) {
            if (!parse_port_range(v, &rule.src_port_min, &rule.src_port_max)) {
                set_err(err, err_cap, "line %u: invalid sport '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "dport") == 0) {
            if (!parse_port_range(v, &rule.dst_port_min, &rule.dst_port_max)) {
                set_err(err, err_cap, "line %u: invalid dport '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "vlan") == 0) {
            if (!parse_val_mask_u16(v, 4095U, &rule.vlan_id, &rule.vlan_mask)) {
                set_err(err, err_cap, "line %u: invalid vlan '%s'", line_no, v);
                return false;
            }
        } else if (strcmp(k, "tcp_flags") == 0) {
            uint16_t fv = 0U;
            uint16_t fm = 0U;
            if (!parse_val_mask_u16(v, 255U, &fv, &fm)) {
                set_err(err, err_cap, "line %u: invalid tcp_flags '%s'", line_no, v);
                return false;
            }
            rule.tcp_flags = (uint8_t)fv;
            rule.tcp_flags_mask = (uint8_t)fm;
        } else if (strcmp(k, "port") == 0) {
            uint16_t pv = 0U;
            uint16_t pm = 0U;
            if (!parse_val_mask_u16(v, 255U, &pv, &pm)) {
                set_err(err, err_cap, "line %u: invalid port '%s'", line_no, v);
                return false;
            }
            rule.port_id = (uint8_t)pv;
            rule.port_mask = (uint8_t)pm;
        } else if (strcmp(k, "src_mac") == 0) {
            if (!parse_mac_with_mask(v, rule.src_mac, rule.src_mac_mask)) {
                set_err(err, err_cap, "line %u: invalid src_mac '%s'", line_no, v);
                return false;
            }
            rule.has_src_mac = true;
        } else if (strcmp(k, "dst_mac") == 0) {
            if (!parse_mac_with_mask(v, rule.dst_mac, rule.dst_mac_mask)) {
                set_err(err, err_cap, "line %u: invalid dst_mac '%s'", line_no, v);
                return false;
            }
            rule.has_dst_mac = true;
        } else if (strcmp(k, "hw") == 0) {
            uint32_t hw = 0U;
            if (!parse_u32_range(v, 0U, 1U, &hw)) {
                set_err(err, err_cap, "line %u: invalid hw flag '%s'", line_no, v);
                return false;
            }
            rule.offload_hw = hw != 0U;
        } else {
            set_err(err, err_cap, "line %u: unknown ACL key '%s'", line_no, k);
            return false;
        }
    }

    if (!dp_filter_rule_valid(&rule)) {
        set_err(err, err_cap, "line %u: ACL rule failed validation", line_no);
        return false;
    }
    out->acl_rules[out->acl_count++] = rule;
    return true;
}

static bool parse_bpf_line(const char *line, uint32_t line_no, struct dp_filter_parsed_rules *out,
                           char *err, size_t err_cap)
{
    if (out->bpf_count >= out->bpf_cap || out->bpf_rules == NULL) {
        set_err(err, err_cap, "line %u: BPF rule capacity exceeded (%u)", line_no, out->bpf_cap);
        return false;
    }

    struct dp_filter_bpf_rule rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = 100000U + out->bpf_count + 1U;
    rule.action = DP_FILTER_ACT_DROP;

    const char *expr_pos = strstr(line, "expr=");
    if (expr_pos == NULL) {
        set_err(err, err_cap, "line %u: BPF rule missing expr=", line_no);
        return false;
    }

    /* 解析 expr= 之前的头部键值。 / Parse key=value options preceding expr=. */
    size_t head_len = (size_t)(expr_pos - line);
    if (head_len >= MAX_RULE_LINE_LEN) {
        set_err(err, err_cap, "line %u: BPF header too long", line_no);
        return false;
    }
    char head[MAX_RULE_LINE_LEN];
    memcpy(head, line, head_len);
    head[head_len] = '\0';

    char *p = head;
    uint32_t tokens = 0U;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (tokens >= 8U) {
            set_err(err, err_cap, "line %u: too many BPF header tokens", line_no);
            return false;
        }
        char *tok = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
        tokens++;
        char *eq = strchr(tok, '=');
        if (eq == NULL || eq == tok || eq[1] == '\0') {
            set_err(err, err_cap, "line %u: malformed BPF token '%s'", line_no, tok);
            return false;
        }
        *eq = '\0';
        if (strcmp(tok, "id") == 0) {
            if (!parse_u32_range(eq + 1, 1U, UINT32_MAX, &rule.rule_id)) {
                set_err(err, err_cap, "line %u: invalid BPF id", line_no);
                return false;
            }
        } else if (strcmp(tok, "action") == 0) {
            if (!parse_action(eq + 1, &rule.action)) {
                set_err(err, err_cap, "line %u: invalid BPF action '%s'", line_no, eq + 1);
                return false;
            }
        } else {
            set_err(err, err_cap, "line %u: unknown BPF key '%s'", line_no, tok);
            return false;
        }
    }

    const char *expr = expr_pos + 5;
    size_t expr_len = strlen(expr);
    while (expr_len > 0U && isspace((unsigned char)expr[expr_len - 1U])) {
        expr_len--;
    }
    if (expr_len >= 2U && expr[0] == '"' && expr[expr_len - 1U] == '"') {
        expr++;
        expr_len -= 2U;
    }
    if (expr_len == 0U || expr_len >= sizeof(rule.expr)) {
        set_err(err, err_cap, "line %u: invalid BPF expression length", line_no);
        return false;
    }
    memcpy(rule.expr, expr, expr_len);
    rule.expr[expr_len] = '\0';

    out->bpf_rules[out->bpf_count++] = rule;
    return true;
}

bool dp_filter_parse_text(const char *text, size_t len, struct dp_filter_parsed_rules *out,
                          char *err, size_t err_cap)
{
    if (out == NULL || (text == NULL && len > 0U)) {
        set_err(err, err_cap, "invalid parser arguments");
        return false;
    }

    size_t pos = 0U;
    uint32_t line_no = 0U;
    while (pos < len) {
        if (line_no >= MAX_RULE_LINES) {
            set_err(err, err_cap, "rule text exceeds line limit (%u)", MAX_RULE_LINES);
            return false;
        }
        line_no++;
        size_t start = pos;
        while (pos < len && text[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - start;
        if (pos < len && text[pos] == '\n') {
            pos++;
        }
        if (line_len > 0U && text[start + line_len - 1U] == '\r') {
            line_len--;
        }
        if (line_len >= MAX_RULE_LINE_LEN) {
            set_err(err, err_cap, "line %u: line too long", line_no);
            return false;
        }

        char line[MAX_RULE_LINE_LEN];
        memcpy(line, text + start, line_len);
        line[line_len] = '\0';

        /* 拒绝内嵌 NUL 字节。 / Reject embedded NUL bytes. */
        if (strlen(line) != line_len) {
            set_err(err, err_cap, "line %u: embedded NUL byte", line_no);
            return false;
        }

        char *p = line;
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0' || *p == '#') {
            continue;
        }

        if (strncmp(p, "default_action=", 15U) == 0) {
            char *v = p + 15U;
            size_t vl = strlen(v);
            while (vl > 0U && isspace((unsigned char)v[vl - 1U])) {
                v[--vl] = '\0';
            }
            if (!parse_action(v, &out->default_action)) {
                set_err(err, err_cap, "line %u: invalid default_action '%s'", line_no, v);
                return false;
            }
        } else if (strncmp(p, "elephant_bytes=", 15U) == 0) {
            char *v = p + 15U;
            size_t vl = strlen(v);
            while (vl > 0U && isspace((unsigned char)v[vl - 1U])) {
                v[--vl] = '\0';
            }
            uint64_t bytes = 0U;
            if (!parse_u64(v, &bytes)) {
                set_err(err, err_cap, "line %u: invalid elephant_bytes '%s'", line_no, v);
                return false;
            }
            out->elephant_bytes_threshold = bytes;
        } else if (strncmp(p, "acl", 3U) == 0 && (p[3] == '\0' || isspace((unsigned char)p[3]))) {
            if (!parse_acl_line(p + 3, line_no, out, err, err_cap)) {
                return false;
            }
        } else if (strncmp(p, "bpf", 3U) == 0 && (p[3] == '\0' || isspace((unsigned char)p[3]))) {
            if (!parse_bpf_line(p + 3, line_no, out, err, err_cap)) {
                return false;
            }
        } else {
            set_err(err, err_cap, "line %u: unknown directive", line_no);
            return false;
        }
    }
    return true;
}
