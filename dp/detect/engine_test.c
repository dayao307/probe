/* author : devin_ai */

#include "engine.h"
#include "../proto/http/http.h"
#include "flow.h"
#include "mpm_engine.h"
#include "pkt_meta.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

struct result {
    uint32_t count, sid;
    uint8_t hit_count;
    struct engine_hit hits[RULE_MAX_OPTIONS];
};

static const struct pkt_meta tcp = {.key = {.ip_version = 4, .l4_proto = IPPROTO_TCP}};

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

static void record(void *arg, const struct engine_alert *event)
{
    struct result *out = arg;
    out->count++;
    out->sid = event->sid;
    out->hit_count = event->hit_count;
    memcpy(out->hits, event->hits, event->hit_count * sizeof(*event->hits));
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
    struct pkt_meta meta = tcp;
    meta.app_proto_id = HTTP_APP_PROTO_ID;
    engine_scan(w, buffers, count, &meta, NULL, record, &result);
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

static void reject_unmatched_sticky_buffers(void **state)
{
    (void)state;
    static const char *const text[] = {
        "alert tcp any any -> any any (http.uri; sid:1;)",
        "alert tcp any any -> any any (http.uri; http.host; content:\"x\"; sid:1;)",
        "alert tcp any any -> any any (http.uri; content:\"x\"; http_host; sid:1;)",
        "alert tcp any any -> any any (http.uri; content:\"x\"; http.host; sid:1;)",
    };
    static const uint8_t options[] = {0, 0, 0, 2};
    for (size_t i = 0; i < RTE_DIM(text); i++) {
        struct rule *r = parse(text[i]);
        const struct rule *const rules[] = {r};
        struct engine_error error;
        assert_null(engine_compile(rules, 1, &error));
        assert_int_equal(error.option, options[i]);
        assert_string_equal(error.reason, "sticky buffer requires a content or PCRE matcher");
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
    engine_scan(w, &b, 1, &tcp, NULL, record, &out);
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

static struct engine_worker *open_worker(const struct rule *const *rules, size_t count,
                                         struct engine_db **db)
{
    *db = engine_compile(rules, count, NULL);
    assert_non_null(*db);
    struct engine_worker *w = engine_worker_create(*db, 0, false);
    assert_non_null(w);
    return w;
}

static void flow_conditions(void **state)
{
    (void)state;
    struct rule *r = parse("alert tcp [10.0.0.0/8, !10.1.0.0/16] [1024:65535] <> any 443 "
                           "(flow:from_client,established,only_stream,no_frag; sid:12;)");
    struct rule *s = parse("alert udp any any -> any any "
                           "(flow:not_established,to_client,no_stream,only_frag; sid:13;)");
    struct rule *t = parse("alert icmp any any -> any any (flow:stateless; sid:14;)");
    const struct rule *rules[] = {r, s, t};
    struct engine_db *db;
    struct engine_worker *w = open_worker(rules, RTE_DIM(rules), &db);
    struct dp_flow flow;
    dp_flow_init(&flow, 0, 44);
    struct pkt_meta meta = tcp;
    meta.flow = &flow;
    meta.key.address.ipv4.dst = rte_cpu_to_be_32(0x0a020304);
    meta.key.src_port = rte_cpu_to_be_16(443);
    meta.key.dst_port = rte_cpu_to_be_16(1234);
    struct result out = {0};
    struct engine_context ctx = {.flags = ENGINE_STATE_KNOWN | ENGINE_ESTABLISHED | ENGINE_STREAM};
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 0);
    engine_scan(w, NULL, 0, &meta, &ctx, record, &out);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.sid, 12);
    assert_int_equal(out.hit_count, 0);
    meta.key.address.ipv4.dst = rte_cpu_to_be_32(0x0a010304);
    engine_scan(w, NULL, 0, &meta, &ctx, record, &out);
    assert_int_equal(out.count, 1);
    meta.key.address.ipv4.dst = rte_cpu_to_be_32(0x0a020304);
    meta.flags = PKT_META_F_FRAGMENT;
    engine_scan(w, NULL, 0, &meta, &ctx, record, &out);
    assert_int_equal(out.count, 1);
    meta.key.l4_proto = IPPROTO_UDP;
    meta.direction = PKT_DIR_S2C;
    ctx.flags = ENGINE_STATE_KNOWN;
    engine_scan(w, NULL, 0, &meta, &ctx, record, &out);
    assert_int_equal(out.count, 2);
    assert_int_equal(out.sid, 13);
    ctx.flags |= ENGINE_STREAM;
    engine_scan(w, NULL, 0, &meta, &ctx, record, &out);
    assert_int_equal(out.count, 2);
    meta.flow = NULL;
    ctx.flags = ENGINE_STATE_KNOWN;
    engine_scan(w, NULL, 0, &meta, &ctx, record, &out);
    assert_int_equal(out.count, 2);
    meta.key.l4_proto = IPPROTO_ICMP;
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 3);
    assert_int_equal(out.sid, 14);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    for (size_t i = 0; i < RTE_DIM(rules); i++)
        rule_free((struct rule *)rules[i]);
}

static void single_header_terms(void **state)
{
    (void)state;
    struct rule *r = parse("alert udp 10.0.0.0/24 any <> any !443 (sid:1;)");
    const struct rule *rules[] = {r};
    struct engine_db *db;
    struct engine_worker *w = open_worker(rules, RTE_DIM(rules), &db);
    struct pkt_meta meta = {.key = {.ip_version = 4, .l4_proto = IPPROTO_UDP}};
    meta.key.address.ipv4.dst = rte_cpu_to_be_32(0x0a000001);
    meta.key.src_port = rte_cpu_to_be_16(443);
    struct result out = {0};
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 0);
    meta.key.src_port = rte_cpu_to_be_16(9000);
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 1);
    meta.flags = PKT_META_F_FRAGMENT;
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 1);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    rule_free(r);
}

static void fragment_ports(void **state)
{
    (void)state;
    struct rule *zero = parse("alert tcp 10.0.0.1 0 <> any any (sid:1;)");
    struct rule *excluded = parse("alert tcp any any -> any [!443] (sid:2;)");
    struct rule *any = parse("alert tcp any any -> any any (sid:3;)");
    const struct rule *rules[] = {zero, excluded, any};
    struct engine_db *db;
    struct engine_worker *w = open_worker(rules, RTE_DIM(rules), &db);
    struct pkt_meta meta = tcp;
    meta.key.address.ipv4.dst = rte_cpu_to_be_32(0x0a000001);
    meta.flags = PKT_META_F_FRAGMENT;
    struct result out = {0};
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.sid, 3);
    meta.flags = 0;
    engine_scan(w, NULL, 0, &meta, NULL, record, &out);
    assert_int_equal(out.count, 4);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    rule_free(zero);
    rule_free(excluded);
    rule_free(any);
}

static void flowbit_lifecycle(void **state)
{
    (void)state;
    require_mpm();
    static const char *const text[] = {
        "alert tcp any any -> any any (content:\"set\"; flowbits:set,a & b; flowbits:noalert; "
        "sid:1;)",
        "alert tcp any any -> any any (content:\"set\"; flowbits:isset,a&b; sid:2;)",
        "alert tcp any any -> any any (content:\"fail\"; content:\"missing\"; flowbits:set,c; "
        "sid:3;)",
        "alert tcp any any -> any any (content:\"check\"; flowbits:isnotset,c; "
        "flowbits:isset,b|c; sid:4;)",
        "alert tcp any any -> any any (content:\"clear\"; flowbits:unset,b; flowbits:toggle,a; "
        "flowbits:noalert; sid:5;)",
        "alert tcp any any -> any any (content:\"clear\"; flowbits:isnotset,a&b; sid:6;)",
        "alert tcp any any -> any any (content:\"check\"; flowbits:isnotset,a|c; sid:7;)",
    };
    struct rule *rules[RTE_DIM(text)];
    const struct rule *refs[RTE_DIM(text)];
    for (size_t i = 0; i < RTE_DIM(text); i++)
        refs[i] = rules[i] = parse(text[i]);
    struct engine_db *db;
    struct engine_worker *w = open_worker(refs, RTE_DIM(refs), &db);
    struct dp_flow flow, other;
    dp_flow_init(&flow, 0, 17);
    dp_flow_init(&other, 1, 18);
    struct pkt_meta meta = tcp;
    meta.flow = &flow;
    struct result out = {0};
    struct detect_buf b = {(const uint8_t *)"set", 3, RULE_BUFFER_PAYLOAD, 0};
    engine_scan(w, &b, 1, &meta, NULL, record, &out);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.sid, 2);
    assert_int_equal(flow.cl3.alert_count, 1);
    b.data = (const uint8_t *)"fail check";
    b.length = 10;
    engine_scan(w, &b, 1, &meta, NULL, record, &out);
    assert_int_equal(out.count, 3);
    assert_int_equal(out.sid, 7);
    meta.flow = &other;
    engine_scan(w, &b, 1, &meta, NULL, record, &out);
    assert_int_equal(out.count, 4);
    assert_int_equal(out.sid, 7);
    meta.flow = NULL;
    engine_scan(w, &b, 1, &meta, NULL, record, &out);
    assert_int_equal(out.count, 4);
    meta.flow = &flow;
    b.data = (const uint8_t *)"clear";
    b.length = 5;
    engine_scan(w, &b, 1, &meta, NULL, record, &out);
    assert_int_equal(out.sid, 6);
    assert_int_equal(out.count, 5);
    engine_flow_release(w, &flow);
    assert_null(flow.cl3.flowbits_handle);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    for (size_t i = 0; i < RTE_DIM(text); i++)
        rule_free(rules[i]);
}

static void verify_alert(void *arg, const struct engine_alert *event)
{
    assert_int_equal(event->session_id, 89);
    assert_int_equal(event->sid, 21);
    assert_int_equal(event->rev, 3);
    assert_int_equal(event->action, RULE_ALERT);
    assert_int_equal(event->msg.length, 5);
    assert_memory_equal(event->rule_bytes + event->msg.offset, "alert", event->msg.length);
    assert_int_equal(event->classtype.length, 15);
    assert_memory_equal(event->rule_bytes + event->classtype.offset, "attempted-admin",
                        event->classtype.length);
    assert_int_equal(event->meta->key.l4_proto, IPPROTO_TCP);
    record(arg, event);
}

static void thresholds(void **state)
{
    (void)state;
    static const struct {
        const char *rule;
        uint8_t expected[7];
    } cases[] = {
        {"threshold:type limit,track by_src,count 2,seconds 1;", {1, 2, 3, 4, 4, 5, 6}},
        {"threshold:type threshold,track by_dst,count 2,seconds 1;", {0, 1, 1, 1, 2, 2, 3}},
        {"threshold:type both,track by_both,count 2,seconds 1;", {0, 0, 1, 1, 1, 1, 1}},
        {"threshold:type limit,track by_rule,count 2,seconds 1;", {1, 2, 2, 2, 2, 3, 4}},
    };
    for (size_t i = 0; i < RTE_DIM(cases); i++) {
        char text[256];
        assert_true(snprintf(text, sizeof(text),
                             "alert tcp any any -> any any (msg:\"alert\"; "
                             "classtype:attempted-admin; %s sid:21; rev:3;)",
                             cases[i].rule) > 0);
        struct rule *r = parse(text);
        const struct rule *refs[] = {r};
        struct engine_db *db;
        struct engine_worker *w = open_worker(refs, RTE_DIM(refs), &db);
        struct dp_flow flow;
        dp_flow_init(&flow, 0, 89);
        struct pkt_meta meta = tcp;
        meta.flow = &flow;
        struct result out = {0};
        engine_scan(w, NULL, 0, &meta, NULL, verify_alert, &out);
        assert_int_equal(out.count, 0);
        assert_int_equal(engine_worker_stats(w)->threshold_limits, 1);
        struct engine_context ctx = {.flags = ENGINE_TIME_KNOWN};
        static const uint8_t endpoints[][2] = {{1, 2}, {3, 2}, {2, 1}, {1, 2},
                                               {1, 2}, {1, 2}, {2, 2}};
        for (size_t j = 0; j < RTE_DIM(endpoints); j++) {
            ctx.time_ns = j < 5 ? j : UINT64_C(1000000000) + j;
            meta.key.ip_version = 6;
            meta.key.address.ipv6.src[15] = endpoints[j][0];
            meta.key.address.ipv6.dst[15] = endpoints[j][1];
            engine_scan(w, NULL, 0, &meta, &ctx, verify_alert, &out);
            assert_int_equal(out.count, cases[i].expected[j]);
        }
        assert_int_equal(flow.cl3.alert_count, out.count);
        assert_int_equal(engine_worker_stats(w)->alerts, out.count);
        engine_worker_destroy(w);
        engine_db_destroy(db);
        rule_free(r);
    }
}

static void shared_threshold_commits(void **state)
{
    (void)state;
    struct rule *src = parse("alert tcp any any -> any any ("
                             "threshold:type both,track by_src,count 2,seconds 1; sid:61;)");
    struct rule *dst = parse("alert tcp any any -> any any ("
                             "threshold:type both,track by_dst,count 2,seconds 1; sid:62;)");
    const struct rule *refs[] = {src, dst};
    struct engine_db *db = engine_compile(refs, RTE_DIM(refs), NULL);
    struct engine_threshold_table *table = engine_threshold_create(0, false);
    struct engine_threshold_table *other = engine_threshold_create(0, false);
    struct engine_stats stats = {0};
    struct engine_context context = {.flags = ENGINE_TIME_KNOWN};
    struct pkt_meta meta = tcp;
    const uint32_t src_rule = 0U, dst_rule = 1U;
    meta.key.ip_version = 6;

    assert_non_null(db);
    assert_non_null(table);
    assert_non_null(other);
    meta.key.address.ipv6.src[15] = 1U;
    meta.key.address.ipv6.dst[15] = 2U;
    assert_false(engine_threshold_commit(table, db, src_rule, &meta, &context, &stats));
    meta.key.address.ipv6.dst[15] = 3U;
    assert_false(engine_threshold_commit(other, db, src_rule, &meta, &context, &stats));
    assert_true(engine_threshold_commit(table, db, src_rule, &meta, &context, &stats));
    assert_false(engine_threshold_commit(table, db, dst_rule, &meta, &context, &stats));
    meta.key.address.ipv6.src[15] = 4U;
    assert_true(engine_threshold_commit(table, db, dst_rule, &meta, &context, &stats));
    assert_int_equal(stats.threshold_limits, 0U);

    engine_threshold_destroy(other);
    engine_threshold_destroy(table);
    engine_db_destroy(db);
    rule_free(dst);
    rule_free(src);
}

static void tcp_flags_and_window(void **state)
{
    (void)state;
    require_mpm();
    struct rule *r = parse("alert tcp any any -> any any (flags:S; "
                           "threshold:type both,track by_src,count 2,seconds 1; sid:92;)");
    const struct rule *const rules[] = {r};
    struct engine_db *db = engine_compile(rules, 1, NULL);
    assert_non_null(db);
    struct engine_worker *w = engine_worker_create(db, 0, false);
    assert_non_null(w);
    struct pkt_meta meta = tcp;
    struct result result = {0};
    struct engine_context context = {.flags = ENGINE_TIME_KNOWN, .tcp_flags = 2};
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    context.flags |= ENGINE_TCP_FLAGS_KNOWN;
    context.tcp_flags = 0x12;
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    context.tcp_flags = 2;
    context.flags |= ENGINE_STREAM;
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    context.flags &= ~ENGINE_STREAM;
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    assert_int_equal(result.count, 0);
    context.time_ns = UINT64_C(1000000000);
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    assert_int_equal(result.count, 0);
    meta.key.address.ipv4.src = 1;
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    assert_int_equal(result.count, 0);
    meta.key.address.ipv4.src = 0;
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    engine_scan(w, NULL, 0, &meta, &context, record, &result);
    assert_int_equal(result.count, 1);
    assert_int_equal(result.sid, 92);
    engine_worker_destroy(w);
    engine_db_destroy(db);
    rule_free(r);

    r = parse("alert tcp any any -> any any (flags:+S; sid:93;)");
    assert_int_equal(r->tier, RULE_T3);
    rule_free(r);
}

static void rule_profile(void **state)
{
    (void)state;
    struct rule *matched = parse("alert tcp any any -> any any (sid:910; rev:2;)");
    struct rule *rejected = parse("alert udp any any -> any any (sid:911;)");
    const struct rule *const rules[] = {matched, rejected};
    struct engine_db *db = engine_compile(rules, RTE_DIM(rules), NULL);
    assert_non_null(db);
    struct engine_worker *w = engine_worker_create(db, 0, false);
    assert_non_null(w);
    struct engine_rule_profile sample;
    struct result result = {0};
    assert_false(engine_worker_rule_profile(w, 0, &sample));
    assert_true(engine_worker_set_profiling(w, true, 0));
    for (uint32_t i = 0; i < ENGINE_PROFILE_PERIOD - 1; i++)
        engine_scan(w, NULL, 0, &tcp, NULL, record, &result);
    assert_true(engine_worker_rule_profile(w, 0, &sample));
    assert_int_equal(sample.checks, 0);
    engine_scan(w, NULL, 0, &tcp, NULL, record, &result);
    assert_true(engine_worker_set_profiling(w, false, 0));
    for (uint32_t i = 0; i < ENGINE_PROFILE_PERIOD; i++)
        engine_scan(w, NULL, 0, &tcp, NULL, record, &result);
    assert_int_equal(result.count, 2 * ENGINE_PROFILE_PERIOD);
    assert_true(engine_worker_rule_profile(w, 0, &sample));
    assert_int_equal(sample.sid, 910);
    assert_int_equal(sample.rev, 2);
    assert_int_equal(sample.checks, 1);
    assert_int_equal(sample.matches, 1);
    assert_true(sample.cycles > 0);
    assert_true(engine_worker_rule_profile(w, 1, &sample));
    assert_int_equal(sample.checks, 1);
    assert_int_equal(sample.matches, 0);
    assert_false(engine_worker_rule_profile(w, 2, &sample));
    engine_worker_destroy(w);
    engine_db_destroy(db);
    rule_free(rejected);
    rule_free(matched);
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
        cmocka_unit_test(reject_unmatched_sticky_buffers),
        cmocka_unit_test(budgets),
        cmocka_unit_test(flow_conditions),
        cmocka_unit_test(single_header_terms),
        cmocka_unit_test(fragment_ports),
        cmocka_unit_test(flowbit_lifecycle),
        cmocka_unit_test(thresholds),
        cmocka_unit_test(shared_threshold_commits),
        cmocka_unit_test(tcp_flags_and_window),
        cmocka_unit_test(rule_profile),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
