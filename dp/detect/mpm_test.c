/* author : devin_ai */

#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "mpm_engine.h"
#include "mpm_internal.h"
#include "mpm_stream_flow.h"

struct match_collector {
    uint32_t ids[64];
    uint64_t froms[64];
    uint64_t tos[64];
    size_t count;
    size_t stop_after;
};

static int collect_cb(const struct mpm_match *m, void *user_ctx)
{
    struct match_collector *col = (struct match_collector *)user_ctx;

    if (col->count < 64U) {
        col->ids[col->count] = m->id;
        col->froms[col->count] = m->from;
        col->tos[col->count] = m->to;
    }
    col->count++;
    if (col->stop_after > 0U && col->count >= col->stop_after) {
        return 1;
    }
    return 0;
}

static bool has_match_id(const struct match_collector *col, uint32_t id)
{
    size_t i;

    for (i = 0U; i < col->count && i < 64U; i++) {
        if (col->ids[i] == id) {
            return true;
        }
    }
    return false;
}

static void test_backend_info(void **state)
{
    struct mpm_backend_info info;

    (void)state;
    mpm_backend_get_info(&info);
    assert_non_null(info.arch_name);
    assert_non_null(info.backend_name);
    assert_non_null(info.hs_version);
#if defined(__x86_64__)
    assert_int_equal(info.arch, MPM_ARCH_X86_64);
#elif defined(__aarch64__)
    assert_int_equal(info.arch, MPM_ARCH_AARCH64);
#endif
    if (info.available) {
        assert_true(info.backend == MPM_BACKEND_HYPERSCAN ||
                    info.backend == MPM_BACKEND_VECTORSCAN);
        assert_true(info.ver_major >= 5U);
    } else {
        assert_int_equal(info.backend, MPM_BACKEND_NONE);
    }
    mpm_backend_get_info(NULL);
}

static void test_grouped_literal_and_regex(void **state)
{
    static const uint8_t bin_pat[] = {'\xde', '\xad', '\x00', '\xbe', '\xef'};
    static const uint8_t uri_pat[] = "/admin/login";
    static const uint8_t regex_pat[] = "select[[:space:]]+\\*[[:space:]]+from";
    static const uint8_t host_pat[] = "evil.example.com";
    struct mpm_pattern_spec specs[4] = {
        {
            .bytes = bin_pat,
            .length = (uint32_t)sizeof(bin_pat),
            .id = 1001U,
            .buffer_id = RULE_BUFFER_PAYLOAD,
            .flags = MPM_PAT_F_SOM_LEFTMOST,
        },
        {
            .bytes = uri_pat,
            .length = (uint32_t)(sizeof(uri_pat) - 1U),
            .id = 2001U,
            .buffer_id = RULE_BUFFER_HTTP_URI,
            .flags = MPM_PAT_F_CASELESS | MPM_PAT_F_SOM_LEFTMOST,
        },
        {
            .bytes = regex_pat,
            .length = (uint32_t)(sizeof(regex_pat) - 1U),
            .id = 2002U,
            .buffer_id = RULE_BUFFER_HTTP_URI,
            .flags = MPM_PAT_F_REGEX | MPM_PAT_F_CASELESS | MPM_PAT_F_SINGLEMATCH,
        },
        {
            .bytes = host_pat,
            .length = (uint32_t)(sizeof(host_pat) - 1U),
            .id = 3001U,
            .buffer_id = RULE_BUFFER_HTTP_HOST,
            .flags = MPM_PAT_F_CASELESS,
        },
    };
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *pool = NULL;
    struct mpm_worker_scratch *ws = NULL;
    struct mpm_compile_error err;
    struct match_collector col;
    uint32_t mcount = 0U;

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }

    assert_int_equal(mpm_group_compile(specs, 4U, MPM_MODE_BLOCK, &db, &err), MPM_OK);
    assert_non_null(db);
    assert_int_equal(mpm_group_buffer_count(db), 3U);
    assert_true(mpm_group_has_buffer(db, RULE_BUFFER_PAYLOAD));
    assert_true(mpm_group_has_buffer(db, RULE_BUFFER_HTTP_URI));
    assert_true(mpm_group_has_buffer(db, RULE_BUFFER_HTTP_HOST));
    assert_false(mpm_group_has_buffer(db, RULE_BUFFER_DNS_QUERY));
    assert_int_equal(mpm_group_total_patterns(db), 4U);
    assert_int_equal(mpm_group_buffer_pattern_count(db, RULE_BUFFER_HTTP_URI), 2U);
    assert_true(mpm_group_total_db_bytes(db) > 0U);
    assert_true(mpm_group_buffer_db_bytes(db, RULE_BUFFER_PAYLOAD) > 0U);
    assert_int_equal(mpm_group_buffer_mode(db, RULE_BUFFER_PAYLOAD), MPM_MODE_BLOCK);

    assert_int_equal(mpm_scratch_pool_create(db, 2U, &pool), MPM_OK);
    assert_int_equal(mpm_scratch_pool_workers(pool), 2U);
    ws = mpm_scratch_pool_get(pool, 0U);
    assert_non_null(ws);
    assert_true(mpm_worker_scratch_bytes(ws) > 0U);
    assert_null(mpm_scratch_pool_get(pool, 2U));

    /* 含内部 NUL 的二进制字面量扫描 */
    {
        const uint8_t payload[] = {'A', 'B', '\xde', '\xad', '\x00', '\xbe', '\xef', 'Z'};
        memset(&col, 0, sizeof(col));
        assert_int_equal(mpm_group_scan_block(db, ws, RULE_BUFFER_PAYLOAD, payload, sizeof(payload),
                                              collect_cb, &col, &mcount),
                         MPM_OK);
        assert_int_equal(mcount, 1U);
        assert_int_equal(col.ids[0], 1001U);
        assert_int_equal(col.froms[0], 2U);
        assert_int_equal(col.tos[0], 7U);
    }

    /* 混合字面量与正则缓冲区扫描（通过 T11 detect_buf 接口） */
    {
        const uint8_t uri[] = "GET /ADMIN/LOGIN?q=SELECT   *  FROM users";
        struct detect_buf buf;
        assert_true(detect_buf_init(&buf, RULE_BUFFER_HTTP_URI, uri, (uint32_t)(sizeof(uri) - 1U),
                                    DETECT_BUF_F_NORMALIZED));
        memset(&col, 0, sizeof(col));
        assert_int_equal(mpm_group_scan_buf(db, ws, &buf, collect_cb, &col, &mcount), MPM_OK);
        assert_int_equal(mcount, 2U);
        assert_true(has_match_id(&col, 2001U));
        assert_true(has_match_id(&col, 2002U));
    }

    /* 回调返回非 0 提前中止扫描 */
    {
        const uint8_t uri[] = "/admin/login?q=select * from t";
        memset(&col, 0, sizeof(col));
        col.stop_after = 1U;
        assert_int_equal(mpm_group_scan_block(db, ws, RULE_BUFFER_HTTP_URI, uri, sizeof(uri) - 1U,
                                              collect_cb, &col, &mcount),
                         MPM_OK);
        assert_int_equal(mcount, 1U);
    }

    /* 无规则缓冲区 O(1) 快速跳过 */
    assert_int_equal(mpm_group_scan_block(db, ws, RULE_BUFFER_DNS_QUERY, (const uint8_t *)"a.com",
                                          5U, NULL, NULL, &mcount),
                     MPM_OK);
    assert_int_equal(mcount, 0U);

    /* 超限扫描走降级路径并计数 */
    assert_int_equal(mpm_group_scan_block(db, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"x",
                                          MPM_GROUP_MAX_SCAN_BYTES + 1U, NULL, NULL, &mcount),
                     MPM_ERR_LIMIT);
    assert_int_equal(mpm_worker_scratch_limit_drops(ws), 1U);
    assert_true(mpm_worker_scratch_scans(ws) >= 3U);
    assert_true(mpm_worker_scratch_matches(ws) >= 4U);

    mpm_scratch_pool_destroy(pool);
    mpm_group_destroy(db);
}

static void test_compile_from_t40_rules(void **state)
{
    static const char *const rule_texts[] = {
        "alert http any any -> any any (msg:\"URI explicit fp\"; http.uri; "
        "content:\"short\"; content:\"longer_pattern_here\"; nocase; fast_pattern:7,7; sid:41001;)",
        "alert http any any -> any any (msg:\"Host auto longest\"; http.host; "
        "content:\"ab\"; content:\"malware.test\"; nocase; sid:41002;)",
        "alert tcp any any -> any any (msg:\"Negated only skipped\"; content:!\"benign\"; "
        "sid:41003;)",
        "alert tcp any any -> any any (msg:\"Unsupported skipped\"; content:\"abc\"; "
        "unknown_kw:1; sid:41004;)",
    };
    struct rule *rules[4] = {NULL, NULL, NULL, NULL};
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *pool = NULL;
    struct mpm_worker_scratch *ws = NULL;
    struct mpm_compile_error err;
    struct match_collector col;
    uint32_t mcount = 0U;
    size_t i;

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }

    for (i = 0U; i < 4U; i++) {
        assert_int_equal(
            rule_parse((const uint8_t *)rule_texts[i], strlen(rule_texts[i]), &rules[i], NULL),
            RULE_OK);
    }

    assert_int_equal(
        mpm_group_compile_rules((const struct rule *const *)rules, 4U, MPM_MODE_BLOCK, &db, &err),
        MPM_OK);
    /* 仅前两条规则可提取有效 fast_pattern，分布在 http.uri 与 http.host 两个缓冲区 */
    assert_int_equal(mpm_group_total_patterns(db), 2U);
    assert_int_equal(mpm_group_buffer_count(db), 2U);

    assert_int_equal(mpm_scratch_pool_create(db, 1U, &pool), MPM_OK);
    ws = mpm_scratch_pool_get(pool, 0U);

    /* fast_pattern:7,7 从 "longer_pattern_here" 截取 "pattern" 且继承 nocase */
    memset(&col, 0, sizeof(col));
    assert_int_equal(mpm_group_scan_block(db, ws, RULE_BUFFER_HTTP_URI,
                                          (const uint8_t *)"/x/PATTERN/y", 12U, collect_cb, &col,
                                          &mcount),
                     MPM_OK);
    assert_int_equal(mcount, 1U);
    assert_int_equal(col.ids[0], 41001U);
    assert_int_equal(col.froms[0], 3U);
    assert_int_equal(col.tos[0], 10U);

    memset(&col, 0, sizeof(col));
    assert_int_equal(mpm_group_scan_block(db, ws, RULE_BUFFER_HTTP_HOST,
                                          (const uint8_t *)"sub.MALWARE.TEST", 16U, collect_cb,
                                          &col, &mcount),
                     MPM_OK);
    assert_int_equal(mcount, 1U);
    assert_int_equal(col.ids[0], 41002U);

    mpm_scratch_pool_destroy(pool);
    mpm_group_destroy(db);
    for (i = 0U; i < 4U; i++) {
        rule_free(rules[i]);
    }
}

static void test_serialize_roundtrip_and_tamper(void **state)
{
    static const uint8_t p1[] = "alpha";
    static const uint8_t p2[] = "omega";
    struct mpm_pattern_spec specs[2] = {
        {.bytes = p1, .length = 5U, .id = 11U, .buffer_id = 0U, .flags = MPM_PAT_F_CASELESS},
        {.bytes = p2, .length = 5U, .id = 22U, .buffer_id = 5U, .flags = 0U},
    };
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_group_db *loaded = NULL;
    struct mpm_scratch_pool *pool = NULL;
    struct mpm_worker_scratch *ws = NULL;
    struct mpm_serial_info shdr;
    struct mpm_compile_error err;
    uint8_t *blob = NULL;
    size_t blob_len = 0U;
    uint8_t *tampered = NULL;
    uint32_t mcount = 0U;

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }

    assert_int_equal(mpm_group_compile(specs, 2U, MPM_MODE_BLOCK, &db, &err), MPM_OK);
    assert_int_equal(mpm_group_serialize(db, &blob, &blob_len), MPM_OK);
    assert_non_null(blob);
    assert_true(blob_len > MPM_SERIAL_HEADER_BYTES);

    assert_int_equal(mpm_serial_inspect(blob, blob_len, &shdr), MPM_OK);
    assert_int_equal(shdr.magic, MPM_SERIAL_MAGIC);
    assert_int_equal(shdr.format_version, MPM_SERIAL_FORMAT_VERSION);
    assert_int_equal(shdr.arch, (uint16_t)info.arch);
    assert_int_equal(shdr.backend, (uint16_t)info.backend);
    assert_int_equal(shdr.buffer_count, 2U);
    assert_int_equal(shdr.total_patterns, 2U);

    /* 正常反序列化并扫描验证结果一致 */
    assert_int_equal(mpm_group_deserialize(blob, blob_len, &loaded, &err), MPM_OK);
    assert_non_null(loaded);
    assert_int_equal(mpm_group_buffer_count(loaded), 2U);
    assert_int_equal(mpm_group_total_patterns(loaded), 2U);

    assert_int_equal(mpm_scratch_pool_create(loaded, 1U, &pool), MPM_OK);
    ws = mpm_scratch_pool_get(pool, 0U);
    assert_int_equal(
        mpm_group_scan_block(loaded, ws, 0U, (const uint8_t *)"ALPHA", 5U, NULL, NULL, &mcount),
        MPM_OK);
    assert_int_equal(mcount, 1U);
    assert_int_equal(
        mpm_group_scan_block(loaded, ws, 5U, (const uint8_t *)"omega", 5U, NULL, NULL, &mcount),
        MPM_OK);
    assert_int_equal(mcount, 1U);
    mpm_scratch_pool_destroy(pool);
    mpm_group_destroy(loaded);
    loaded = NULL;

    /* 篡改检查：跨架构、跨后端、跨版本、坏魔数、坏 CRC、截断都必须被拒绝 */
    tampered = malloc(blob_len);
    assert_non_null(tampered);

    memcpy(tampered, blob, blob_len);
    mpm_put_u16(tampered + 6U, info.arch == MPM_ARCH_X86_64 ? (uint16_t)MPM_ARCH_AARCH64
                                                            : (uint16_t)MPM_ARCH_X86_64);
    assert_int_equal(mpm_group_deserialize(tampered, blob_len, &loaded, &err), MPM_ERR_ARGUMENT);
    assert_null(loaded);

    memcpy(tampered, blob, blob_len);
    mpm_put_u16(tampered + 8U, info.backend == MPM_BACKEND_HYPERSCAN
                                   ? (uint16_t)MPM_BACKEND_VECTORSCAN
                                   : (uint16_t)MPM_BACKEND_HYPERSCAN);
    assert_int_equal(mpm_group_deserialize(tampered, blob_len, &loaded, &err), MPM_ERR_ARGUMENT);

    memcpy(tampered, blob, blob_len);
    mpm_put_u16(tampered + 12U, (uint16_t)(info.ver_major + 1U));
    assert_int_equal(mpm_group_deserialize(tampered, blob_len, &loaded, &err), MPM_ERR_ARGUMENT);

    memcpy(tampered, blob, blob_len);
    tampered[0] ^= 0xFFU;
    assert_int_equal(mpm_group_deserialize(tampered, blob_len, &loaded, &err), MPM_ERR_ARGUMENT);

    memcpy(tampered, blob, blob_len);
    tampered[blob_len - 1U] ^= 0x01U;
    assert_int_equal(mpm_group_deserialize(tampered, blob_len, &loaded, &err), MPM_ERR_ARGUMENT);

    assert_int_equal(mpm_group_deserialize(blob, blob_len - 1U, &loaded, &err), MPM_ERR_ARGUMENT);

    free(tampered);
    mpm_bytes_free(blob);
    mpm_group_destroy(db);
}

struct worker_thread_arg {
    const struct mpm_group_db *db;
    struct mpm_worker_scratch *ws;
    uint32_t iterations;
    uint32_t total_matches;
    enum mpm_status last_status;
};

static void *worker_scan_thread(void *arg)
{
    struct worker_thread_arg *ctx = (struct worker_thread_arg *)arg;
    static const uint8_t sample_uri[] = "/api/v1/exploit?cmd=whoami";
    static const uint8_t sample_host[] = "c2.bad.example";
    uint32_t i;

    ctx->total_matches = 0U;
    ctx->last_status = MPM_OK;
    for (i = 0U; i < ctx->iterations; i++) {
        uint32_t m = 0U;
        enum mpm_status st =
            mpm_group_scan_block(ctx->db, ctx->ws, RULE_BUFFER_HTTP_URI, sample_uri,
                                 sizeof(sample_uri) - 1U, NULL, NULL, &m);
        if (st != MPM_OK) {
            ctx->last_status = st;
            return NULL;
        }
        ctx->total_matches += m;

        st = mpm_group_scan_block(ctx->db, ctx->ws, RULE_BUFFER_HTTP_HOST, sample_host,
                                  sizeof(sample_host) - 1U, NULL, NULL, &m);
        if (st != MPM_OK) {
            ctx->last_status = st;
            return NULL;
        }
        ctx->total_matches += m;
    }
    return NULL;
}

static void test_per_worker_scratch_concurrent_and_grow(void **state)
{
    static const uint8_t p1[] = "exploit";
    static const uint8_t p2[] = "bad.example";
    static const uint8_t p3[] = "extra_pattern_for_hot_reload";
    struct mpm_pattern_spec specs1[2] = {
        {.bytes = p1, .length = 7U, .id = 1U, .buffer_id = RULE_BUFFER_HTTP_URI, .flags = 0U},
        {.bytes = p2, .length = 11U, .id = 2U, .buffer_id = RULE_BUFFER_HTTP_HOST, .flags = 0U},
    };
    struct mpm_pattern_spec specs2[1] = {
        {.bytes = p3, .length = 28U, .id = 3U, .buffer_id = RULE_BUFFER_PAYLOAD, .flags = 0U},
    };
    struct mpm_backend_info info;
    struct mpm_group_db *db1 = NULL;
    struct mpm_group_db *db2 = NULL;
    struct mpm_scratch_pool *pool = NULL;
    pthread_t tids[4];
    struct worker_thread_arg args[4];
    uint32_t w;
    uint32_t mcount = 0U;

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }

    assert_int_equal(mpm_group_compile(specs1, 2U, MPM_MODE_BLOCK, &db1, NULL), MPM_OK);
    assert_int_equal(mpm_group_compile(specs2, 1U, MPM_MODE_BLOCK, &db2, NULL), MPM_OK);
    assert_int_equal(mpm_scratch_pool_create(db1, 4U, &pool), MPM_OK);

    for (w = 0U; w < 4U; w++) {
        args[w].db = db1;
        args[w].ws = mpm_scratch_pool_get(pool, w);
        args[w].iterations = 200U;
        assert_non_null(args[w].ws);
        assert_int_equal(pthread_create(&tids[w], NULL, worker_scan_thread, &args[w]), 0);
    }
    for (w = 0U; w < 4U; w++) {
        assert_int_equal(pthread_join(tids[w], NULL), 0);
        assert_int_equal(args[w].last_status, MPM_OK);
        assert_int_equal(args[w].total_matches, 400U);
    }

    /* 热更新扩展 scratch 池，验证新旧数据库均可正常扫描 */
    assert_int_equal(mpm_scratch_pool_grow(pool, db2), MPM_OK);
    assert_int_equal(mpm_group_scan_block(db2, mpm_scratch_pool_get(pool, 3U), RULE_BUFFER_PAYLOAD,
                                          p3, sizeof(p3) - 1U, NULL, NULL, &mcount),
                     MPM_OK);
    assert_int_equal(mcount, 1U);

    mpm_scratch_pool_destroy(pool);
    mpm_group_destroy(db2);
    mpm_group_destroy(db1);
}

static void test_argument_and_error_paths(void **state)
{
    static const uint8_t bad_regex[] = "[unclosed";
    struct mpm_pattern_spec bad_spec = {
        .bytes = bad_regex,
        .length = (uint32_t)(sizeof(bad_regex) - 1U),
        .id = 9U,
        .buffer_id = 0U,
        .flags = MPM_PAT_F_REGEX,
    };
    struct mpm_pattern_spec invalid_buf = {
        .bytes = (const uint8_t *)"abc",
        .length = 3U,
        .id = 1U,
        .buffer_id = MPM_GROUP_MAX_BUFFERS,
        .flags = 0U,
    };
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *pool = NULL;
    struct mpm_compile_error err;
    struct mpm_backend_info info;

    (void)state;
    mpm_backend_get_info(&info);

    assert_int_equal(mpm_group_compile(NULL, 1U, MPM_MODE_BLOCK, &db, &err), MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_group_compile(&invalid_buf, 1U, MPM_MODE_BLOCK, &db, &err),
                     MPM_ERR_ARGUMENT);
    assert_int_equal(
        mpm_group_compile(&bad_spec, MPM_GROUP_MAX_PATTERNS + 1U, MPM_MODE_BLOCK, &db, &err),
        MPM_ERR_LIMIT);
    assert_int_equal(mpm_group_compile_rules(NULL, 1U, MPM_MODE_BLOCK, &db, &err),
                     MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_scratch_pool_create(NULL, 1U, &pool), MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_group_serialize(NULL, NULL, NULL), MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_serial_inspect(NULL, 0U, NULL), MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_group_deserialize(NULL, 0U, &db, &err), MPM_ERR_ARGUMENT);

    if (info.available) {
        assert_int_equal(mpm_group_compile(&bad_spec, 1U, MPM_MODE_BLOCK, &db, &err),
                         MPM_ERR_COMPILE);
        assert_null(db);
        assert_true(err.message[0] != '\0');
    }
}

static enum mpm_status build_stream_db(struct mpm_group_db **db)
{
    static const uint8_t lit[] = "attack";
    static const uint8_t tail[] = "tail$";
    static const uint8_t uri[] = "/admin";
    struct mpm_pattern_spec specs[3] = {
        {.bytes = lit,
         .length = 6U,
         .id = 501U,
         .buffer_id = RULE_BUFFER_PAYLOAD,
         .flags = MPM_PAT_F_SOM_LEFTMOST},
        {.bytes = tail,
         .length = 5U,
         .id = 502U,
         .buffer_id = RULE_BUFFER_PAYLOAD,
         .flags = MPM_PAT_F_REGEX},
        {.bytes = uri, .length = 6U, .id = 503U, .buffer_id = RULE_BUFFER_HTTP_URI, .flags = 0U},
    };
    uint8_t modes[MPM_GROUP_MAX_BUFFERS];

    memset(modes, MPM_MODE_BLOCK, sizeof(modes));
    modes[RULE_BUFFER_PAYLOAD] = MPM_MODE_STREAM;
    return mpm_group_compile_ex(specs, 3U, modes, sizeof(modes), MPM_MODE_BLOCK, db, NULL);
}

static void test_stream_cross_chunk_and_eod(void **state)
{
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *sp = NULL;
    struct mpm_stream_pool *pool = NULL;
    struct mpm_stream_pool_config cfg = {4U, 0U, 0U};
    struct mpm_session_stream *ss;
    struct mpm_worker_scratch *ws;
    struct mpm_stream_stats st;
    struct match_collector col;
    uint32_t n = 0U;

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }
    assert_int_equal(build_stream_db(&db), MPM_OK);
    assert_int_equal(mpm_group_buffer_mode(db, RULE_BUFFER_PAYLOAD), MPM_MODE_STREAM);
    assert_int_equal(mpm_scratch_pool_create(db, 1U, &sp), MPM_OK);
    ws = mpm_scratch_pool_get(sp, 0U);
    assert_int_equal(mpm_stream_pool_create(db, &cfg, &pool), MPM_OK);
    assert_ptr_equal(mpm_stream_pool_db(pool), db);
    ss = mpm_stream_acquire(pool);
    assert_non_null(ss);
    assert_ptr_equal(mpm_session_stream_pool(ss), pool);

    /* "attack" 跨三个分段：仅在最后一段报命中，偏移相对流起点 */
    memset(&col, 0, sizeof(col));
    assert_int_equal(mpm_stream_scan(ss, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"xxat", 4U,
                                     collect_cb, &col, &n),
                     MPM_OK);
    assert_int_equal(n, 0U);
    assert_int_equal(mpm_stream_scan(ss, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"ta", 2U,
                                     collect_cb, &col, &n),
                     MPM_OK);
    assert_int_equal(n, 0U);
    assert_int_equal(mpm_stream_scan(ss, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"ck..tail", 8U,
                                     collect_cb, &col, &n),
                     MPM_OK);
    assert_int_equal(n, 1U);
    assert_int_equal(col.ids[0], 501U);
    assert_int_equal(col.froms[0], 2U);
    assert_int_equal(col.tos[0], 8U);
    assert_int_equal(mpm_session_stream_bytes(ss, RULE_BUFFER_PAYLOAD), 14U);
    assert_int_equal(mpm_session_stream_bytes(ss, RULE_BUFFER_HTTP_URI), 0U);

    /* 块模式缓冲区不能走流扫描；无规则缓冲区直接跳过 */
    assert_int_equal(mpm_stream_scan(ss, ws, RULE_BUFFER_HTTP_URI, (const uint8_t *)"/admin", 6U,
                                     NULL, NULL, &n),
                     MPM_ERR_ARGUMENT);
    assert_int_equal(
        mpm_stream_scan(ss, ws, RULE_BUFFER_DNS_QUERY, (const uint8_t *)"x", 1U, NULL, NULL, &n),
        MPM_OK);

    /* "tail$" 只在流结束（EOD）时成立，由 release 上报 */
    memset(&col, 0, sizeof(col));
    assert_int_equal(mpm_stream_release(ss, ws, collect_cb, &col, &n), MPM_OK);
    assert_int_equal(n, 1U);
    assert_int_equal(col.ids[0], 502U);
    assert_int_equal(col.tos[0], 14U);

    mpm_stream_pool_get_stats(pool, &st);
    assert_int_equal(st.sessions_in_use, 0U);
    assert_int_equal(st.stream_buffers, 1U);
    assert_int_equal(st.flush_matches, 1U);
    assert_int_equal(st.matches, 1U);
    assert_true(st.stream_state_bytes > 0U);
    assert_true(st.total_bytes > st.stream_state_bytes);

    mpm_stream_pool_destroy(pool);
    mpm_scratch_pool_destroy(sp);
    mpm_group_destroy(db);
}

static void test_stream_session_isolation_and_limits(void **state)
{
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *sp = NULL;
    struct mpm_stream_pool *pool = NULL;
    struct mpm_stream_pool_config cfg = {2U, 0U, 0U};
    struct mpm_session_stream *a;
    struct mpm_session_stream *b;
    struct mpm_worker_scratch *ws;
    struct mpm_stream_stats st;
    struct detect_buf buf;
    uint32_t n = 0U;

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }
    assert_int_equal(build_stream_db(&db), MPM_OK);
    assert_int_equal(mpm_scratch_pool_create(db, 1U, &sp), MPM_OK);
    ws = mpm_scratch_pool_get(sp, 0U);
    assert_int_equal(mpm_stream_pool_create(db, &cfg, &pool), MPM_OK);

    a = mpm_stream_acquire(pool);
    b = mpm_stream_acquire(pool);
    assert_non_null(a);
    assert_non_null(b);
    assert_ptr_not_equal(a, b);
    assert_null(mpm_stream_acquire(pool));

    /* 两会话交错送入 "att" / "ack"：状态互不串扰 */
    assert_int_equal(
        mpm_stream_scan(a, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"att", 3U, NULL, NULL, &n),
        MPM_OK);
    assert_true(detect_buf_init(&buf, RULE_BUFFER_PAYLOAD, (const uint8_t *)"ack", 3U, 0U));
    assert_int_equal(mpm_stream_scan_buf(b, ws, &buf, NULL, NULL, &n), MPM_OK);
    assert_int_equal(n, 0U);
    assert_int_equal(mpm_stream_scan_buf(a, ws, &buf, NULL, NULL, &n), MPM_OK);
    assert_int_equal(n, 1U);

    /* 释放后复用：流状态已重置，前缀不残留 */
    assert_int_equal(mpm_stream_release(a, ws, NULL, NULL, &n), MPM_OK);
    assert_int_equal(mpm_stream_release(a, ws, NULL, NULL, &n), MPM_ERR_ARGUMENT);
    assert_int_equal(
        mpm_stream_scan(b, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"att", 3U, NULL, NULL, &n),
        MPM_OK);
    assert_int_equal(mpm_stream_release(b, NULL, NULL, NULL, &n), MPM_OK);
    a = mpm_stream_acquire(pool);
    assert_non_null(a);
    assert_int_equal(
        mpm_stream_scan(a, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"ack", 3U, NULL, NULL, &n),
        MPM_OK);
    assert_int_equal(n, 0U);
    assert_int_equal(mpm_stream_scan(a, ws, RULE_BUFFER_PAYLOAD, NULL, 1U, NULL, NULL, &n),
                     MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_stream_scan(a, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"x",
                                     (size_t)MPM_GROUP_MAX_SCAN_BYTES + 1U, NULL, NULL, &n),
                     MPM_ERR_LIMIT);
    assert_int_equal(mpm_stream_release(a, ws, NULL, NULL, &n), MPM_OK);

    mpm_stream_pool_get_stats(pool, &st);
    assert_int_equal(st.acquire_fail, 1U);
    assert_int_equal(st.acquire_ok, 3U);
    mpm_stream_pool_destroy(pool);
    pool = NULL;

    /* 深度限制：仅扫描前 4 字节，"attack" 被截断不命中 */
    cfg.max_stream_bytes = 4U;
    cfg.streams_per_buffer = 1U;
    assert_int_equal(mpm_stream_pool_create(db, &cfg, &pool), MPM_OK);
    a = mpm_stream_acquire(pool);
    b = mpm_stream_acquire(pool);
    assert_int_equal(
        mpm_stream_scan(a, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"atta", 4U, NULL, NULL, &n),
        MPM_OK);
    assert_int_equal(
        mpm_stream_scan(a, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"ck", 2U, NULL, NULL, &n),
        MPM_OK);
    assert_int_equal(n, 0U);
    /* 每缓冲区仅 1 个预开流：第二个会话取流失败 */
    assert_int_equal(
        mpm_stream_scan(b, ws, RULE_BUFFER_PAYLOAD, (const uint8_t *)"a", 1U, NULL, NULL, &n),
        MPM_ERR_LIMIT);
    mpm_stream_pool_get_stats(pool, &st);
    assert_int_equal(st.depth_truncated, 1U);
    assert_int_equal(st.stream_exhausted, 1U);
    assert_int_equal(mpm_stream_release(a, ws, NULL, NULL, &n), MPM_OK);
    assert_int_equal(mpm_stream_release(b, ws, NULL, NULL, &n), MPM_OK);
    mpm_stream_pool_destroy(pool);

    mpm_scratch_pool_destroy(sp);
    mpm_group_destroy(db);
}

static void test_stream_flow_attach_and_errors(void **state)
{
    static const uint8_t lit[] = "abc";
    struct mpm_pattern_spec spec = {
        .bytes = lit, .length = 3U, .id = 1U, .buffer_id = 0U, .flags = 0U};
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_group_db *block_db = NULL;
    struct mpm_stream_pool *pool = NULL;
    struct mpm_stream_pool_config cfg = {1U, 0U, 0U};
    struct mpm_session_stream *ss;
    struct dp_flow flow;
    uint32_t n = 7U;

    (void)state;
    assert_null(mpm_stream_acquire(NULL));
    assert_null(mpm_flow_stream(NULL));
    assert_int_equal(mpm_stream_pool_create(NULL, &cfg, &pool), MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_stream_release(NULL, NULL, NULL, NULL, &n), MPM_ERR_ARGUMENT);
    assert_int_equal(n, 0U);
    mpm_stream_pool_destroy(NULL);
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }
    assert_int_equal(mpm_group_compile(&spec, 1U, MPM_MODE_STREAM, &db, NULL), MPM_OK);
    assert_int_equal(mpm_group_compile(&spec, 1U, MPM_MODE_BLOCK, &block_db, NULL), MPM_OK);
    /* 无流模式缓冲区或容量为 0/超限均拒绝 */
    assert_int_equal(mpm_stream_pool_create(block_db, &cfg, &pool), MPM_ERR_ARGUMENT);
    cfg.session_capacity = 0U;
    assert_int_equal(mpm_stream_pool_create(db, &cfg, &pool), MPM_ERR_ARGUMENT);
    cfg.session_capacity = MPM_STREAM_MAX_SESSIONS + 1U;
    assert_int_equal(mpm_stream_pool_create(db, &cfg, &pool), MPM_ERR_LIMIT);
    cfg.session_capacity = 1U;
    assert_int_equal(mpm_stream_pool_create(db, &cfg, &pool), MPM_OK);

    /* 流状态挂在会话 detect_state 上：重复 attach 返回同一句柄，detach 归还并清空 */
    memset(&flow, 0, sizeof(flow));
    ss = mpm_flow_stream_attach(&flow, pool);
    assert_non_null(ss);
    assert_ptr_equal(mpm_flow_stream(&flow), ss);
    assert_ptr_equal(mpm_flow_stream_attach(&flow, pool), ss);
    assert_int_equal(mpm_flow_stream_detach(&flow, NULL, NULL, NULL, &n), MPM_OK);
    assert_null(flow.cl3.detect_state);
    assert_int_equal(mpm_flow_stream_detach(&flow, NULL, NULL, NULL, &n), MPM_OK);
    assert_int_equal(mpm_flow_stream_detach(NULL, NULL, NULL, NULL, &n), MPM_ERR_ARGUMENT);
    assert_null(mpm_flow_stream_attach(NULL, pool));
    ss = mpm_flow_stream_attach(&flow, pool);
    assert_non_null(ss);
    /* 有回调但无 scratch 时拒绝释放 */
    assert_int_equal(mpm_stream_release(ss, NULL, collect_cb, NULL, &n), MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_flow_stream_detach(&flow, NULL, NULL, NULL, &n), MPM_OK);

    mpm_stream_pool_destroy(pool);
    mpm_group_destroy(block_db);
    mpm_group_destroy(db);
}

static void test_literal_compile_uses_explicit_length(void **state)
{
    struct mpm_backend_info info;
    struct mpm_group_db *db = NULL;
    uint8_t bytes[20U * 1024U];
    const struct mpm_pattern_spec spec = {.bytes = bytes, .length = 3U, .id = 1U};

    (void)state;
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }
    memset(bytes, 'a', sizeof(bytes) - 1U);
    bytes[sizeof(bytes) - 1U] = '\0';
    assert_int_equal(mpm_group_compile(&spec, 1U, MPM_MODE_BLOCK, &db, NULL), MPM_OK);
    mpm_group_destroy(db);
}

static void test_rules_compile_text(void **state)
{
    static const char text[] =
        "# comment line\n"
        "alert http any any -> any any (msg:\"ok\"; http.uri; content:\"/login\"; sid:1;)\n"
        "alert tcp any any -> any any (msg:\"ok2\"; content:\"evil\"; nocase; sid:2;)\n"
        "alert tcp any any -> any any (msg:\"bad\"; content:\"x\" sid:3;)\n"
        "alert tcp any any -> any any (msg:\"unsupported\"; content:\"abc\"; unknown_kw:1; "
        "sid:4;)\n"
        "alert tcp any any -> any any (msg:\"no fp\"; content:!\"benign\"; sid:5;)\n";
    struct mpm_backend_info info;
    struct mpm_rules_stats rs;
    struct mpm_compile_error err;
    struct mpm_group_db *db = NULL;

    (void)state;
    assert_int_equal(mpm_rules_compile_text(NULL, 1U, NULL, 0U, MPM_MODE_BLOCK, &db, &rs, &err),
                     MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_rules_compile_text((const uint8_t *)text, sizeof(text) - 1U, NULL, 0U,
                                            MPM_MODE_BLOCK, NULL, &rs, &err),
                     MPM_ERR_ARGUMENT);
    assert_int_equal(mpm_rules_compile_text((const uint8_t *)"# only\n", 7U, NULL, 0U,
                                            MPM_MODE_BLOCK, &db, &rs, &err),
                     MPM_ERR_ARGUMENT);
    assert_null(db);
    mpm_backend_get_info(&info);
    if (!info.available) {
        skip();
    }
    assert_int_equal(mpm_rules_compile_text((const uint8_t *)text, sizeof(text) - 1U, NULL, 0U,
                                            MPM_MODE_BLOCK, &db, &rs, &err),
                     MPM_OK);
    assert_int_equal(rs.records, 5U);
    assert_int_equal(rs.parsed, 4U);
    assert_int_equal(rs.rejected, 1U);
    assert_int_equal(rs.unsupported, 1U);
    assert_int_equal(rs.no_fast_pattern, 1U);
    assert_int_equal(rs.patterns, 2U);
    assert_int_equal(rs.input_bytes, sizeof(text) - 1U);
    assert_int_equal(mpm_group_total_patterns(db), 2U);
    assert_true(mpm_group_has_buffer(db, RULE_BUFFER_HTTP_URI));
    assert_true(mpm_group_has_buffer(db, RULE_BUFFER_PAYLOAD));
    mpm_group_destroy(db);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_backend_info),
        cmocka_unit_test(test_grouped_literal_and_regex),
        cmocka_unit_test(test_compile_from_t40_rules),
        cmocka_unit_test(test_serialize_roundtrip_and_tamper),
        cmocka_unit_test(test_per_worker_scratch_concurrent_and_grow),
        cmocka_unit_test(test_argument_and_error_paths),
        cmocka_unit_test(test_stream_cross_chunk_and_eod),
        cmocka_unit_test(test_stream_session_isolation_and_limits),
        cmocka_unit_test(test_stream_flow_attach_and_errors),
        cmocka_unit_test(test_literal_compile_uses_explicit_length),
        cmocka_unit_test(test_rules_compile_text),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
