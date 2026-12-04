/* author : devin_ai */

/*
 * x86/ARM 匹配结果一致性测试：两侧各自用同一确定性规则集编译、扫描同一确定性流量，
 * 对排序后的 (会话, 缓冲区, 规则, from, to) 求 FNV-1a 摘要，与仓库内期望值比对。
 * 同时校验流模式（任意分段、多会话交错）与整块扫描结果完全一致。
 * Cross-arch consistency: identical generated rules/traffic on each architecture must yield
 * the checked-in digest; stream mode (random splits, interleaved sessions) must equal block mode.
 */

#define _POSIX_C_SOURCE 200809L

#include "mpm_engine.h"
#include "mpm_rulegen.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONS_RULES 1200U
#define CONS_SESSIONS 64U
#define CONS_GROUP 8U
#define CONS_MAX_DATA 4096U
#define CONS_PLANTS 6U
#define CONS_MAX_MATCHES (1U << 20)

static const uint16_t cons_buffers[] = {
    RULE_BUFFER_PAYLOAD,   RULE_BUFFER_HTTP_URI, RULE_BUFFER_HTTP_HOST, RULE_BUFFER_HTTP_USER_AGENT,
    RULE_BUFFER_DNS_QUERY, RULE_BUFFER_TLS_SNI,  RULE_BUFFER_FILE_DATA,
};
#define CONS_NBUF (sizeof(cons_buffers) / sizeof(cons_buffers[0]))

struct cons_rec {
    uint32_t session;
    uint32_t buffer;
    uint32_t id;
    uint32_t pad;
    uint64_t from;
    uint64_t to;
};

struct cons_set {
    struct cons_rec *recs;
    size_t count;
    bool overflow;
};

struct cons_ctx {
    struct cons_set *set;
    uint32_t session;
    uint32_t buffer;
};

static int cons_cb(const struct mpm_match *m, void *user_ctx)
{
    struct cons_ctx *c = (struct cons_ctx *)user_ctx;
    struct cons_rec *r;

    if (c->set->count >= CONS_MAX_MATCHES) {
        c->set->overflow = true;
        return 0;
    }
    r = &c->set->recs[c->set->count++];
    r->session = c->session;
    r->buffer = c->buffer;
    r->id = m->id;
    r->pad = 0U;
    r->from = m->from;
    r->to = m->to;
    return 0;
}

static int cons_cmp(const void *a, const void *b)
{
    const struct cons_rec *x = a;
    const struct cons_rec *y = b;

    if (x->session != y->session) {
        return x->session < y->session ? -1 : 1;
    }
    if (x->buffer != y->buffer) {
        return x->buffer < y->buffer ? -1 : 1;
    }
    if (x->to != y->to) {
        return x->to < y->to ? -1 : 1;
    }
    if (x->id != y->id) {
        return x->id < y->id ? -1 : 1;
    }
    if (x->from != y->from) {
        return x->from < y->from ? -1 : 1;
    }
    return 0;
}

static uint64_t fnv_u64(uint64_t h, uint64_t v)
{
    unsigned k;

    /* 显式按小端字节顺序折叠，与主机字节序无关 / Fold explicitly little-endian bytes */
    for (k = 0U; k < 8U; k++) {
        h ^= (v >> (k * 8U)) & 0xFFU;
        h *= 0x100000001B3ULL;
    }
    return h;
}

static uint64_t cons_digest(const struct cons_set *s)
{
    uint64_t h = 0xCBF29CE484222325ULL;
    size_t i;

    for (i = 0U; i < s->count; i++) {
        h = fnv_u64(h, s->recs[i].session);
        h = fnv_u64(h, s->recs[i].buffer);
        h = fnv_u64(h, s->recs[i].id);
        h = fnv_u64(h, s->recs[i].from);
        h = fnv_u64(h, s->recs[i].to);
    }
    return h;
}

/* 生成会话 s 在缓冲区 b 上的流量 / Generate traffic of session s on buffer b */
static size_t cons_traffic(uint32_t s, uint16_t b, uint8_t *out)
{
    static const char filler[] = "abcdefghijklmnopqrstuvwxyz0123456789 /.-_=&?\r\n";
    struct mpm_rulegen_rng r = {0xD1B54A32D192ED03ULL ^ ((uint64_t)s << 32) ^ b};
    size_t len = 256U + mpm_rulegen_range(&r, CONS_MAX_DATA - 256U);
    uint32_t p;
    size_t k;

    for (k = 0U; k < len; k++) {
        out[k] = (uint8_t)filler[mpm_rulegen_range(&r, (uint32_t)(sizeof(filler) - 1U))];
    }
    for (p = 0U; p < CONS_PLANTS; p++) {
        char tok[MPM_RULEGEN_MAX_TOKEN + 2U];
        uint32_t j;
        size_t tl;
        size_t pos;

        do {
            j = mpm_rulegen_range(&r, CONS_RULES);
        } while (mpm_rulegen_buffer(j) != b);
        tl = mpm_rulegen_token(j, tok);
        if (mpm_rulegen_crlf(j)) {
            tok[tl++] = '\r';
            tok[tl++] = '\n';
        }
        if (mpm_rulegen_nocase(j)) {
            for (k = 0U; k < tl; k++) {
                if (tok[k] >= 'a' && tok[k] <= 'z' && (mpm_rulegen_next(&r) & 1U) != 0U) {
                    tok[k] = (char)(tok[k] - 'a' + 'A');
                }
            }
        }
        pos = mpm_rulegen_range(&r, (uint32_t)(len - tl));
        memcpy(out + pos, tok, tl);
    }
    return len;
}

static bool cons_is_stream(uint16_t b)
{
    return b == RULE_BUFFER_PAYLOAD || b == RULE_BUFFER_FILE_DATA;
}

static int cons_fail(const char *what, enum mpm_status st)
{
    fprintf(stderr, "mpm-consistency: %s failed (status=%d)\n", what, (int)st);
    return 1;
}

static int run_block_reference(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                               uint8_t *data, struct cons_set *out)
{
    uint32_t s;
    size_t bi;

    for (s = 0U; s < CONS_SESSIONS; s++) {
        for (bi = 0U; bi < CONS_NBUF; bi++) {
            uint16_t b = cons_buffers[bi];
            struct cons_ctx ctx = {out, s, b};
            size_t len = cons_traffic(s, b, data);
            enum mpm_status st = mpm_group_scan_block(db, ws, b, data, len, cons_cb, &ctx, NULL);
            if (st != MPM_OK) {
                return cons_fail("block scan", st);
            }
        }
    }
    return 0;
}

/* 混合模式：流缓冲区按会话交错分段送入，其余整块扫描 / Mixed: interleaved stream chunks */
static int run_mixed(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                     struct mpm_stream_pool *pool, uint8_t *data, struct cons_set *out)
{
    static uint8_t sdata[CONS_GROUP][CONS_MAX_DATA];
    size_t slen[CONS_GROUP];
    size_t soff[CONS_GROUP];
    struct mpm_session_stream *ss[CONS_GROUP];
    uint32_t g;

    for (g = 0U; g < CONS_SESSIONS; g += CONS_GROUP) {
        size_t bi;
        uint32_t k;

        for (k = 0U; k < CONS_GROUP; k++) {
            ss[k] = mpm_stream_acquire(pool);
            if (ss[k] == NULL) {
                return cons_fail("stream acquire", MPM_ERR_LIMIT);
            }
        }
        for (bi = 0U; bi < CONS_NBUF; bi++) {
            uint16_t b = cons_buffers[bi];
            struct mpm_rulegen_rng r = {0xA0761D6478BD642FULL ^ ((uint64_t)g << 16) ^ b};
            bool pending = true;

            for (k = 0U; k < CONS_GROUP; k++) {
                uint32_t s = g + k;
                if (!cons_is_stream(b)) {
                    struct cons_ctx ctx = {out, s, b};
                    size_t len = cons_traffic(s, b, data);
                    enum mpm_status st =
                        mpm_group_scan_block(db, ws, b, data, len, cons_cb, &ctx, NULL);
                    if (st != MPM_OK) {
                        return cons_fail("block scan", st);
                    }
                    continue;
                }
                slen[k] = cons_traffic(s, b, sdata[k]);
                soff[k] = 0U;
            }
            if (!cons_is_stream(b)) {
                continue;
            }
            /* 轮转喂入各会话的随机长度分段，验证会话间状态隔离 */
            while (pending) {
                pending = false;
                for (k = 0U; k < CONS_GROUP; k++) {
                    struct cons_ctx ctx = {out, g + k, b};
                    size_t chunk;
                    enum mpm_status st;

                    if (soff[k] >= slen[k]) {
                        continue;
                    }
                    chunk = 1U + mpm_rulegen_range(&r, 600U);
                    if (chunk > slen[k] - soff[k]) {
                        chunk = slen[k] - soff[k];
                    }
                    st = mpm_stream_scan(ss[k], ws, b, sdata[k] + soff[k], chunk, cons_cb, &ctx,
                                         NULL);
                    if (st != MPM_OK) {
                        return cons_fail("stream scan", st);
                    }
                    soff[k] += chunk;
                    pending = pending || soff[k] < slen[k];
                }
            }
        }
        for (k = 0U; k < CONS_GROUP; k++) {
            /* 流尾命中按 PAYLOAD 归属；字面量模式不会产生 EOD 命中 */
            struct cons_ctx ctx = {out, g + k, RULE_BUFFER_PAYLOAD};
            enum mpm_status st = mpm_stream_release(ss[k], ws, cons_cb, &ctx, NULL);
            if (st != MPM_OK) {
                return cons_fail("stream release", st);
            }
        }
    }
    return 0;
}

static int read_expected(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    size_t n;

    if (f == NULL) {
        fprintf(stderr, "mpm-consistency: cannot open %s\n", path);
        return -1;
    }
    n = fread(buf, 1U, cap - 1U, f);
    buf[n] = '\0';
    (void)fclose(f);
    return 0;
}

int main(int argc, char **argv)
{
    static uint8_t data[CONS_MAX_DATA];
    uint8_t modes_block[MPM_GROUP_MAX_BUFFERS];
    uint8_t modes_mixed[MPM_GROUP_MAX_BUFFERS];
    const char *expected = NULL;
    const char *write_path = NULL;
    struct mpm_backend_info info;
    struct mpm_group_db *db_block = NULL;
    struct mpm_group_db *db_mixed = NULL;
    struct mpm_scratch_pool *sp = NULL;
    struct mpm_stream_pool *stp = NULL;
    struct mpm_stream_pool_config cfg = {CONS_GROUP, 0U, 0U};
    struct mpm_compile_error err;
    struct mpm_rules_stats rs;
    struct cons_set ref = {NULL, 0U, false};
    struct cons_set mix = {NULL, 0U, false};
    char result[256];
    char *text;
    size_t text_len = 0U;
    uint64_t digest;
    enum mpm_status st;
    int rc = 1;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--expected") == 0 && i + 1 < argc) {
            expected = argv[++i];
        } else if (strcmp(argv[i], "--write") == 0 && i + 1 < argc) {
            write_path = argv[++i];
        } else {
            fprintf(stderr, "usage: %s [--expected FILE] [--write FILE]\n", argv[0]);
            return 2;
        }
    }
    mpm_backend_get_info(&info);
    if (!info.available) {
        printf("mpm-consistency: libhs unavailable, skipped\n");
        return 77;
    }

    memset(modes_block, MPM_MODE_BLOCK, sizeof(modes_block));
    memset(modes_mixed, MPM_MODE_BLOCK, sizeof(modes_mixed));
    modes_mixed[RULE_BUFFER_PAYLOAD] = MPM_MODE_STREAM;
    modes_mixed[RULE_BUFFER_FILE_DATA] = MPM_MODE_STREAM;

    text = mpm_rulegen_text(CONS_RULES, &text_len);
    ref.recs = calloc(CONS_MAX_MATCHES, sizeof(*ref.recs));
    mix.recs = calloc(CONS_MAX_MATCHES, sizeof(*mix.recs));
    if (text == NULL || ref.recs == NULL || mix.recs == NULL) {
        fprintf(stderr, "mpm-consistency: out of memory\n");
        goto out;
    }
    st = mpm_rules_compile_text((const uint8_t *)text, text_len, modes_block, sizeof(modes_block),
                                MPM_MODE_BLOCK, &db_block, &rs, &err);
    if (st != MPM_OK) {
        fprintf(stderr, "mpm-consistency: compile failed: %s\n", err.message);
        goto out;
    }
    st = mpm_rules_compile_text((const uint8_t *)text, text_len, modes_mixed, sizeof(modes_mixed),
                                MPM_MODE_BLOCK, &db_mixed, NULL, &err);
    if (st != MPM_OK) {
        fprintf(stderr, "mpm-consistency: stream compile failed: %s\n", err.message);
        goto out;
    }
    if (mpm_scratch_pool_create(db_block, 1U, &sp) != MPM_OK ||
        mpm_scratch_pool_grow(sp, db_mixed) != MPM_OK ||
        mpm_stream_pool_create(db_mixed, &cfg, &stp) != MPM_OK) {
        fprintf(stderr, "mpm-consistency: pool setup failed\n");
        goto out;
    }

    if (run_block_reference(db_block, mpm_scratch_pool_get(sp, 0U), data, &ref) != 0 ||
        run_mixed(db_mixed, mpm_scratch_pool_get(sp, 0U), stp, data, &mix) != 0) {
        goto out;
    }
    if (ref.overflow || mix.overflow) {
        fprintf(stderr, "mpm-consistency: match buffer overflow\n");
        goto out;
    }
    qsort(ref.recs, ref.count, sizeof(*ref.recs), cons_cmp);
    qsort(mix.recs, mix.count, sizeof(*mix.recs), cons_cmp);
    if (ref.count != mix.count || memcmp(ref.recs, mix.recs, ref.count * sizeof(*ref.recs)) != 0) {
        fprintf(stderr, "mpm-consistency: stream results differ from block (%zu vs %zu)\n",
                mix.count, ref.count);
        goto out;
    }
    digest = cons_digest(&ref);
    (void)snprintf(result, sizeof(result),
                   "rules=%u\npatterns=%" PRIu64 "\nsessions=%u\nmatches=%zu\ndigest=0x%016" PRIx64
                   "\n",
                   CONS_RULES, rs.patterns, CONS_SESSIONS, ref.count, digest);
    printf("mpm-consistency: arch=%s backend=%s libhs=%s\n%s", info.arch_name, info.backend_name,
           info.hs_version, result);

    if (write_path != NULL) {
        FILE *f = fopen(write_path, "wb");
        if (f == NULL || fputs(result, f) < 0) {
            fprintf(stderr, "mpm-consistency: cannot write %s\n", write_path);
            if (f != NULL) {
                (void)fclose(f);
            }
            goto out;
        }
        (void)fclose(f);
    }
    if (expected != NULL) {
        char want[512];
        if (read_expected(expected, want, sizeof(want)) != 0) {
            goto out;
        }
        if (strcmp(want, result) != 0) {
            fprintf(stderr, "mpm-consistency: MISMATCH against %s\nexpected:\n%s", expected, want);
            goto out;
        }
        printf("mpm-consistency: PASS (matches checked-in digest)\n");
    }
    rc = 0;
out:
    mpm_stream_pool_destroy(stp);
    mpm_scratch_pool_destroy(sp);
    mpm_group_destroy(db_mixed);
    mpm_group_destroy(db_block);
    free(mix.recs);
    free(ref.recs);
    free(text);
    return rc;
}
