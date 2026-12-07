/* author : devin_ai */

#include "engine.h"
#include "mpm_engine.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

struct result {
    uint32_t count, sid;
    uint8_t hit_count;
    struct engine_hit hits[RULE_MAX_OPTIONS];
};

static void require_mpm(void)
{
    struct mpm_backend_info backend;
    mpm_backend_get_info(&backend);
    if (!backend.available)
        skip();
}

static struct rule *parse(const char *text)
{
    struct rule *r;
    assert_int_equal(rule_parse((const uint8_t *)text, strlen(text), &r, NULL), RULE_OK);
    return r;
}

static void record(void *arg, const struct pkt_meta *meta, const struct rule *r,
                   const struct engine_hit *hits, uint8_t hit_count)
{
    (void)meta;
    struct result *out = arg;
    out->count++;
    out->sid = r->sid;
    out->hit_count = hit_count;
    memcpy(out->hits, hits, hit_count * sizeof(*hits));
}

static struct result run(const char *rule, const struct detect_buf *buffers, uint32_t count,
                         struct engine_stats *stats)
{
    struct rule *r = parse(rule);
    const struct rule *const rules[] = {r};
    struct engine_db *db = engine_compile(rules, 1, NULL);
    assert_non_null(db);
    struct engine_worker *w = engine_worker_create(db, 0, false);
    assert_non_null(w);
    struct result result = {0};
    engine_scan(w, buffers, count, NULL, record, &result);
    if (stats != NULL)
        *stats = *engine_worker_stats(w);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    rule_free(r);
    return result;
}

static void positions(void **state)
{
    (void)state;
    require_mpm();
    const uint8_t raw[] = {0xff, 'A', 0, 'b', '-', 'z', 'z', 'B', 'z'};
    const struct detect_buf b = {raw, sizeof(raw), RULE_BUFFER_PAYLOAD, 0};
    struct result result =
        run("alert tcp any any -> any any (content:\"a|00|B\"; nocase; offset:1; depth:3; "
            "content:\"B\"; distance:2; within:4; sid:89;)",
            &b, 1, NULL);
    assert_int_equal(result.sid, 89);
    assert_int_equal(result.hit_count, 2);
    assert_int_equal(result.hits[0].start, 1);
    assert_int_equal(result.hits[0].end, 4);
    assert_int_equal(result.hits[1].start, 7);
    assert_int_equal(result.hits[1].end, 8);
    assert_int_equal(run("alert tcp any any -> any any (content:\"zz\"; offset:6; depth:2;"
                         "sid:1;)",
                         &b, 1, NULL)
                         .count,
                     0);
    assert_int_equal(run("alert tcp any any -> any any (content:\"zz\"; content:\"zB\"; "
                         "distance:-1; within:1; sid:1;)",
                         &b, 1, NULL)
                         .count,
                     1);
}

static void backtrack_across_buffers(void **state)
{
    (void)state;
    require_mpm();
    const struct detect_buf buf[] = {
        {(const uint8_t *)"ABC", 3, RULE_BUFFER_HTTP_METHOD, DETECT_BUF_F_NORMALIZED},
        {(const uint8_t *)"ab--abZ", 7, RULE_BUFFER_HTTP_URI, DETECT_BUF_F_NORMALIZED},
    };
    const char *rule = "alert http any any -> any any (http.uri; content:\"ab\"; fast_pattern:0,1; "
                       "http.method; content:\"ABC\"; http.uri; content:\"Z\"; within:1; "
                       "content:!\"!\"; distance:0; sid:1;)";
    const struct result result = run(rule, buf, 2, NULL);
    assert_int_equal(result.count, 1);
    assert_int_equal(result.hit_count, 3);
    assert_int_equal(result.hits[0].start, 4);
    assert_int_equal(result.hits[2].buffer_id, RULE_BUFFER_HTTP_URI);
    assert_int_equal(result.hits[2].start, 6);
    assert_int_equal(run(rule, buf, 1, NULL).count, 0);
}

static void jit_and_negation(void **state)
{
    (void)state;
    const struct detect_buf b = {(const uint8_t *)"a00aXX", 6, RULE_BUFFER_PAYLOAD, 0};
    const struct result result =
        run("alert tcp any any -> any any (pcre:\"/a/\"; pcre:\"/(x)\\1/AiR\"; "
            "pcre:!\"/bad/\"; sid:1;)",
            &b, 1, NULL);
    assert_int_equal(result.count, 1);
    assert_int_equal(result.hit_count, 2);
    assert_int_equal(result.hits[0].start, 3);
    assert_int_equal(result.hits[1].start, 4);
    assert_int_equal(result.hits[1].end, 6);
    assert_int_equal(
        run("alert tcp any any -> any any (content:!\"a\"; sid:1;)", &b, 1, NULL).count, 0);
    const struct detect_buf empty = {NULL, 0, RULE_BUFFER_PAYLOAD, 0};
    assert_int_equal(
        run("alert tcp any any -> any any (pcre:\"/^$/\"; sid:1;)", &empty, 1, NULL).count, 1);
}

static void anchored_regex_retry(void **state)
{
    (void)state;
    const struct detect_buf b = {(const uint8_t *)"aaZ", 3, RULE_BUFFER_PAYLOAD, 0};
    assert_int_equal(
        run("alert tcp any any -> any any (pcre:\"/a/A\"; pcre:\"/Z/AR\"; sid:1;)", &b, 1, NULL)
            .count,
        0);
    const struct result result =
        run("alert tcp any any -> any any (pcre:\"/a/\"; pcre:\"/Z/AR\"; sid:1;)", &b, 1, NULL);
    assert_int_equal(result.count, 1);
    assert_int_equal(result.hits[1].start, 2);
}

static void reset_start_regex_retry(void **state)
{
    (void)state;
    const struct detect_buf b = {(const uint8_t *)"aaaaZ", 5, RULE_BUFFER_PAYLOAD, 0};
    const struct result result = run(
        "alert tcp any any -> any any (pcre:\"/aa\\Ka/\"; pcre:\"/Z/AR\"; sid:1;)", &b, 1, NULL);
    assert_int_equal(result.count, 1);
    assert_int_equal(result.hit_count, 2);
    assert_int_equal(result.hits[0].start, 3);
    assert_int_equal(result.hits[0].end, 4);
    assert_int_equal(result.hits[1].start, 4);
}

static void lookbehind_reset_start(void **state)
{
    (void)state;
    const struct detect_buf b = {(const uint8_t *)"ab", 2, RULE_BUFFER_PAYLOAD, 0};
    const struct result result =
        run("alert tcp any any -> any any (pcre:\"/a/\"; "
            "pcre:\"/(?<=(?&prefix))b(?(DEFINE)(?<prefix>\\Ka))/R\"; sid:1;)",
            &b, 1, NULL);
    assert_int_equal(result.count, 1);
    assert_int_equal(result.hit_count, 2);
    assert_int_equal(result.hits[1].start, 0);
    assert_int_equal(result.hits[1].end, 2);
}

static void invalid_input(void **state)
{
    (void)state;
    const struct detect_buf b[] = {
        {(const uint8_t *)"x", 1, RULE_BUFFER_PAYLOAD, DETECT_BUF_F_TRUNCATED},
        {(const uint8_t *)"x", 1, RULE_BUFFER_PAYLOAD, 0},
        {NULL, 1, RULE_BUFFER_HTTP_URI, 0},
    };
    const char *rule = "alert tcp any any -> any any (content:!\"bad\"; sid:1;)";
    struct engine_stats stats;
    assert_int_equal(run(rule, b, 3, &stats).count, 0);
    assert_int_equal(stats.truncated_buffers, 1);
    assert_int_equal(stats.invalid_buffers, 1);
    assert_int_equal(run(rule, b + 1, 2, &stats).count, 1);
    assert_int_equal(stats.invalid_buffers, 1);
    assert_int_equal(run(rule, b, ENGINE_BUFFER_COUNT + 1, &stats).count, 0);
    assert_int_equal(stats.invalid_buffers, 1);
}

static void reject_unimplemented(void **state)
{
    (void)state;
    static const char *const text[] = {
        "alert tcp any any -> any any (content:\"x\"; offset:variable; sid:1;)",
        "alert tcp any any -> any any (content:\"x\"; within:2; sid:1;)",
        "alert tcp any any -> any any (pcre:\"/[a/\"; sid:1;)",
        "alert tcp any any -> any any (pcre:\"/a/U\"; sid:1;)",
        "alert tcp any any -> any any (pcre:\"/(*UTF)a/\"; sid:1;)",
        "alert tcp any any -> any any (pcre:\"/(*NO_JIT)a/\"; sid:1;)",
    };
    for (size_t i = 0; i < sizeof(text) / sizeof(text[0]); i++) {
        struct rule *r = parse(text[i]);
        const struct rule *const rules[] = {r};
        struct engine_error error;
        assert_null(engine_compile(rules, 1, &error));
        assert_int_equal(error.rule_index, 0);
        assert_non_null(error.reason);
        rule_free(r);
    }
}

static void budgets(void **state)
{
    (void)state;
    require_mpm();
    struct rule *r = parse("alert tcp any any -> any any (content:\"a\"; sid:1;)");
    const struct rule *refs[ENGINE_MAX_CANDIDATES + 1];
    for (size_t i = 0; i < ENGINE_MAX_CANDIDATES + 1U; i++)
        refs[i] = r;
    struct engine_db *db = engine_compile(refs, ENGINE_MAX_CANDIDATES + 1, NULL);
    assert_non_null(db);
    struct engine_worker *w = engine_worker_create(db, 0, false);
    assert_non_null(w);
    struct result out = {0};
    const struct detect_buf b = {(const uint8_t *)"aaaaaaaa", 8, RULE_BUFFER_PAYLOAD, 0};
    engine_scan(w, &b, 1, NULL, record, &out);
    assert_int_equal(out.count, ENGINE_MAX_CANDIDATES);
    assert_int_equal(engine_worker_stats(w)->candidate_limits, 1);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    rule_free(r);

    static uint8_t large[DETECT_BUF_MAX_SIZE];
    memset(large, 'a', sizeof(large));
    const struct detect_buf pathological = {large, sizeof(large), RULE_BUFFER_PAYLOAD, 0};
    struct engine_stats stats;
    assert_int_equal(run("alert tcp any any -> any any (content:\"a\"; content:\"z\"; "
                         "within:4; sid:1;)",
                         &pathological, 1, &stats)
                         .count,
                     0);
    assert_int_equal(stats.work_limits, 1);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(positions),
        cmocka_unit_test(backtrack_across_buffers),
        cmocka_unit_test(jit_and_negation),
        cmocka_unit_test(anchored_regex_retry),
        cmocka_unit_test(reset_start_regex_retry),
        cmocka_unit_test(lookbehind_reset_start),
        cmocka_unit_test(invalid_input),
        cmocka_unit_test(reject_unimplemented),
        cmocka_unit_test(budgets),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
