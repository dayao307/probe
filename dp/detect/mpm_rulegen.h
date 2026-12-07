#ifndef PROBE_DETECT_MPM_RULEGEN_H
#define PROBE_DETECT_MPM_RULEGEN_H

/* author : devin_ai */

/*
 * 确定性规则集与流量生成器：只用整数运算，x86/ARM 产出逐字节一致。
 * Deterministic rule/traffic generator using integer math only, identical on x86 and ARM.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rule.h"

#define MPM_RULEGEN_SID_BASE 3000000U
#define MPM_RULEGEN_MAX_TOKEN 40U

struct mpm_rulegen_rng {
    uint64_t s;
};

static inline uint64_t mpm_rulegen_next(struct mpm_rulegen_rng *r)
{
    /* xorshift64* */
    r->s ^= r->s >> 12;
    r->s ^= r->s << 25;
    r->s ^= r->s >> 27;
    return r->s * 0x2545F4914F6CDD1DULL;
}

static inline uint32_t mpm_rulegen_range(struct mpm_rulegen_rng *r, uint32_t n)
{
    return (uint32_t)((mpm_rulegen_next(r) >> 33) % n);
}

/* 规则 i 所在缓冲区 / Buffer assigned to rule i */
static inline uint16_t mpm_rulegen_buffer(uint32_t i)
{
    static const uint16_t bufs[] = {
        RULE_BUFFER_PAYLOAD,         RULE_BUFFER_HTTP_URI,  RULE_BUFFER_HTTP_HOST,
        RULE_BUFFER_HTTP_USER_AGENT, RULE_BUFFER_DNS_QUERY, RULE_BUFFER_TLS_SNI,
        RULE_BUFFER_PAYLOAD,         RULE_BUFFER_FILE_DATA,
    };
    return bufs[i % (sizeof(bufs) / sizeof(bufs[0]))];
}

/*
 * 规则 i 的 fast_pattern 明文（小写字母数字 + 编号后缀，保证唯一）。
 * Literal token of rule i: lowercase alnum plus a unique numeric suffix.
 */
static inline size_t mpm_rulegen_token(uint32_t i, char *out)
{
    static const char alpha[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    struct mpm_rulegen_rng r = {0x9E3779B97F4A7C15ULL ^ ((uint64_t)i * 0xBF58476D1CE4E5B9ULL)};
    uint32_t len = 6U + mpm_rulegen_range(&r, 14U);
    uint32_t k;
    int n;

    for (k = 0U; k < len; k++) {
        out[k] = alpha[mpm_rulegen_range(&r, 36U)];
    }
    n = snprintf(out + len, MPM_RULEGEN_MAX_TOKEN - len, "_%u", i);
    return len + (size_t)(n > 0 ? n : 0);
}

static inline int mpm_rulegen_nocase(uint32_t i) { return (i % 3U) == 0U; }

/* 规则 i 是否在 token 后附加二进制 CRLF / Rule i appends a binary CRLF suffix */
static inline int mpm_rulegen_crlf(uint32_t i) { return (i % 7U) == 3U; }

/*
 * 生成 count 条 Suricata 规则文本（调用者 free）。
 * Generate count Suricata rules; caller frees the returned buffer.
 */
static inline char *mpm_rulegen_text(uint32_t count, size_t *out_len)
{
    size_t cap = (size_t)count * 200U + 64U;
    char *buf = malloc(cap);
    size_t len = 0U;
    uint32_t i;

    if (buf == NULL) {
        return NULL;
    }
    for (i = 0U; i < count; i++) {
        char tok[MPM_RULEGEN_MAX_TOKEN];
        uint16_t b = mpm_rulegen_buffer(i);
        const char *proto = "tcp";
        const char *sticky = "";
        int n;

        tok[mpm_rulegen_token(i, tok)] = '\0';
        switch (b) {
        case RULE_BUFFER_HTTP_URI:
            proto = "http";
            sticky = "http.uri; ";
            break;
        case RULE_BUFFER_HTTP_HOST:
            proto = "http";
            sticky = "http.host; ";
            break;
        case RULE_BUFFER_HTTP_USER_AGENT:
            proto = "http";
            sticky = "http.user_agent; ";
            break;
        case RULE_BUFFER_DNS_QUERY:
            proto = "dns";
            sticky = "dns.query; ";
            break;
        case RULE_BUFFER_TLS_SNI:
            proto = "tls";
            sticky = "tls.sni; ";
            break;
        case RULE_BUFFER_FILE_DATA:
            proto = "http";
            sticky = "file.data; ";
            break;
        default:
            break;
        }
        n = snprintf(buf + len, cap - len,
                     "alert %s any any -> any any (msg:\"gen %u\"; %scontent:\"%s%s\";%s "
                     "sid:%u; rev:1;)\n",
                     proto, i, sticky, tok, mpm_rulegen_crlf(i) ? "|0d 0a|" : "",
                     mpm_rulegen_nocase(i) ? " nocase;" : "", MPM_RULEGEN_SID_BASE + i);
        if (n < 0 || (size_t)n >= cap - len) {
            free(buf);
            return NULL;
        }
        len += (size_t)n;
    }
    *out_len = len;
    return buf;
}

#endif
