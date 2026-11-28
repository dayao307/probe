#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>
#include <yyjson.h>

#include "xdr_internal.h"

static const struct dp_xdr_identity identity = {"probe", "00112233445566778899aabbccddeeff"};
static const char session[] =
    "{\"record_type\":\"session\",\"src_ip\":\"10.0.0.1\",\"dst_ip\":\"2001:db8::1\","
    "\"dst_port\":443,\"app\":\"demo\",\"is_final\":true,\"counter_mode\":\"delta\",\"up_bytes\":"
    "13}";
static const char interim[] =
    "{\"record_type\":\"session\",\"is_final\":false,\"interim_seq\":1,\"up_bytes\":5}";
static const char http[] =
    "{\"record_type\":\"http\",\"txn_seq\":1,\"http_host\":\"example\",\"http_uri\":\"éabc\","
    "\"http_cookie\":\"raw\",\"http_user_agent\":\"drop\",\"http_req_body\":\"eA==\"}";
static const char alert[] = "{\"record_type\":\"alert\",\"txn_seq\":2,\"rule_id\":1}";

struct capture {
    yyjson_doc *doc;
    bool fail;
};

static bool capture_record(void *arg, enum dp_xdr_kind kind, const char *json, size_t length)
{
    struct capture *out = arg;
    (void)kind;
    yyjson_doc_free(out->doc);
    out->doc = yyjson_read(json, length, 0U);
    assert_non_null(out->doc);
    return !out->fail;
}

static yyjson_val *field(const struct capture *capture, const char *key)
{
    return yyjson_obj_get(yyjson_doc_get_root(capture->doc), key);
}

static bool submit(struct dp_xdr *xdr, const char *json, uint16_t type, uint64_t ts, uint16_t flags)
{
    struct dp_output_json input = {
        .data = (char *)json,
        .length = strlen(json),
        .type = type,
        .session_id = 5U,
        .ts_ns = ts,
    };
    return xdr_process(xdr, &input, flags);
}

static void test_identity_and_quality(void **unused)
{
    (void)unused;
    struct dp_xdr_identity id;
    assert_true(dp_xdr_identity_init(&id, "device"));
    assert_int_equal(strlen(id.boot_id), DP_XDR_BOOT_LENGTH);
    assert_false(dp_xdr_identity_init(&id, ""));
    uint32_t txn = 0U;
    assert_true(dp_xdr_txn_next(&txn));
    assert_int_equal(txn, 1U);
    txn = UINT32_MAX;
    assert_false(dp_xdr_txn_next(&txn));
    assert_int_equal(txn, UINT32_MAX);

    struct capture capture = {0};
    struct dp_xdr_policy policy = {
        .kinds = DP_XDR_ALL_KINDS, .sample_per_million = DP_XDR_SAMPLE_SCALE, .quality_period = 1U};
    struct dp_xdr *xdr = dp_xdr_create(&identity, &policy, NULL, 0U, capture_record, &capture);
    assert_non_null(xdr);
    struct dp_xdr_stats stats;
    assert_true(dp_xdr_get_stats(xdr, DP_XDR_SESSION, &stats));
    assert_int_equal(stats.generated, 0U);
    assert_true(submit(xdr, interim, DP_EVENT_SESSION, 0U, 0U));
    assert_string_equal(yyjson_get_str(field(&capture, "record_id")),
                        "probe-00112233445566778899aabbccddeeff-0000000000000005-session-0-1");
    assert_string_equal(yyjson_get_str(field(&capture, "counter_mode")), "cumulative");
    assert_int_equal(yyjson_get_uint(field(&capture, "out_seq")), 1U);
    assert_int_equal(yyjson_get_uint(field(&capture, "up_bytes")), 5U);
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 0U, 0U));
    assert_string_equal(yyjson_get_str(field(&capture, "record_id")),
                        "probe-00112233445566778899aabbccddeeff-0000000000000005-session-0");
    assert_string_equal(yyjson_get_str(field(&capture, "counter_mode")), "delta");
    assert_int_equal(yyjson_get_uint(field(&capture, "up_bytes")), 13U);
    assert_int_equal(yyjson_get_uint(field(&capture, "out_seq")), 2U);
    assert_true(submit(xdr, http, DP_EVENT_XDR, 0U, 0U));
    assert_string_equal(yyjson_get_str(field(&capture, "record_id")),
                        "probe-00112233445566778899aabbccddeeff-0000000000000005-http-1");
    assert_false(submit(xdr, "{}", DP_EVENT_XDR, 0U, 0U));
    assert_false(submit(xdr, "{\"record_type\":\"dns\"}", DP_EVENT_XDR, 0U, 0U));
    capture.fail = true;
    assert_false(submit(xdr, session, DP_EVENT_SESSION, 0U, 0U));
    capture.fail = false;
    assert_true(submit(xdr, alert, DP_EVENT_ALERT, 0U, 0U));
    assert_int_equal(yyjson_get_uint(field(&capture, "out_seq")), 5U);
    assert_int_equal(dp_xdr_final_count(xdr), 1U);
    assert_int_equal(dp_xdr_invalid_count(xdr), 1U);
    assert_true(dp_xdr_get_stats(xdr, DP_XDR_SESSION, &stats));
    assert_int_equal(stats.generated, 3U);
    assert_int_equal(stats.output, 2U);
    assert_int_equal(stats.sink_error, 1U);
    assert_int_equal(stats.quality_samples, 3U);
    assert_int_equal(stats.key_filled, 2U);
    yyjson_doc_free(capture.doc);
    dp_xdr_destroy(xdr);
}

static void test_policy(void **unused)
{
    (void)unused;
    static const struct dp_xdr_field_rule fields[] = {
        {"http_uri", 1U << DP_XDR_HTTP, DP_XDR_KEEP, 3U},
        {"http_user_agent", 1U << DP_XDR_HTTP, DP_XDR_DROP, 0U},
        {"http_req_body", 1U << DP_XDR_HTTP, DP_XDR_MASK, 0U},
    };
    struct capture capture = {0};
    struct dp_xdr_policy policy = {
        .kinds = 1U << DP_XDR_HTTP,
        .sample_per_million = DP_XDR_SAMPLE_SCALE,
        .fields = fields,
        .field_count = RTE_DIM(fields),
    };
    struct dp_xdr *xdr = dp_xdr_create(&identity, &policy, NULL, 0U, capture_record, &capture);
    assert_non_null(xdr);
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 0U, 0U));
    assert_null(capture.doc);
    assert_true(submit(xdr, http, DP_EVENT_XDR, 0U, 0U));
    assert_string_equal(yyjson_get_str(field(&capture, "http_uri")), "éa");
    assert_true(yyjson_get_bool(field(&capture, "http_uri_truncated")));
    assert_string_equal(yyjson_get_str(field(&capture, "http_cookie")), "***");
    assert_string_equal(yyjson_get_str(field(&capture, "http_req_body")), "Kioq");
    assert_null(field(&capture, "http_user_agent"));
    struct dp_xdr_stats stats;
    assert_true(dp_xdr_get_stats(xdr, DP_XDR_SESSION, &stats));
    assert_int_equal(stats.disabled, 1U);
    dp_xdr_destroy(xdr);
    yyjson_doc_free(capture.doc);
    capture = (struct capture){0};

    const struct dp_xdr_network net = {{0x20, 0x01, 0x0d, 0xb8}, 6U, 32U};
    const uint16_t port = 443U;
    const char *app = "demo";
    policy = (struct dp_xdr_policy){
        .kinds = DP_XDR_ALL_KINDS,
        .sample_per_million = 0U,
        .networks = &net,
        .network_count = 1U,
        .ports = &port,
        .port_count = 1U,
        .apps = &app,
        .app_count = 1U,
        .direction_mask = 1U << DP_XDR_EXTERNAL,
    };
    xdr = dp_xdr_create(&identity, &policy, NULL, 0U, capture_record, &capture);
    assert_non_null(xdr);
    assert_true(submit(xdr, interim, DP_EVENT_SESSION, 0U, 0U));
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 0U, 0U));
    assert_null(capture.doc);
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 0U, DP_XDR_EVENT_ALERT_ASSOCIATED));
    assert_int_equal(yyjson_get_uint(field(&capture, "out_seq")), 1U);
    assert_true(dp_xdr_get_stats(xdr, DP_XDR_SESSION, &stats));
    assert_int_equal(stats.filtered, 1U);
    assert_int_equal(stats.sampled, 1U);
    assert_int_equal(stats.output, 1U);
    yyjson_doc_free(capture.doc);
    dp_xdr_destroy(xdr);
    const struct dp_xdr_network wrong_net = {{11}, 4U, 8U};
    const uint16_t wrong_port = 80U;
    const char *wrong_app = "other";
    capture = (struct capture){0};
    policy.sample_per_million = DP_XDR_SAMPLE_SCALE;
    for (unsigned i = 0; i < 4U; i++) {
        struct dp_xdr_policy mismatch = policy;
        if (i == 0U) {
            mismatch.networks = &wrong_net;
        } else if (i == 1U) {
            mismatch.ports = &wrong_port;
        } else if (i == 2U) {
            mismatch.apps = &wrong_app;
        } else {
            mismatch.direction_mask = 1U << DP_XDR_OUT;
        }
        xdr = dp_xdr_create(&identity, &mismatch, NULL, 0U, capture_record, &capture);
        assert_non_null(xdr);
        assert_true(submit(xdr, session, DP_EVENT_SESSION, 0U, 0U));
        assert_null(capture.doc);
        assert_true(dp_xdr_get_stats(xdr, DP_XDR_SESSION, &stats));
        assert_int_equal(stats.filtered, 1U);
        dp_xdr_destroy(xdr);
    }
    policy.port_count = DP_XDR_MAX_RULES + 1U;
    assert_null(dp_xdr_create(&identity, &policy, NULL, 0U, capture_record, &capture));
}

static void test_tables(void **unused)
{
    (void)unused;
    const struct dp_xdr_row rows[] = {
        {.kind = DP_XDR_INTERNAL_NET, .network = {{10}, 4U, 8U}},
        {.kind = DP_XDR_GEOGRAPHY,
         .network = {{0x20, 1}, 6U, 16U},
         .value = "{\"country\":\"wide\"}"},
        {.kind = DP_XDR_GEOGRAPHY,
         .network = {{0x20, 1, 0x0d, 0xb8}, 6U, 32U},
         .value = "{\"country\":\"narrow\"}"},
        {.kind = DP_XDR_ASSET, .network = {{10, 0, 0, 1}, 4U, 32U}, .value = "{\"name\":\"host\"}"},
        {.kind = DP_XDR_ACCOUNT,
         .network = {{10, 0, 0, 1}, 4U, 32U},
         .value = "private",
         .expires_ns = 10U},
        {.kind = DP_XDR_APPLICATION, .app = "demo", .value = "testing"},
    };
    struct dp_xdr_tables *tables = dp_xdr_tables_create(2U);
    assert_non_null(tables);
    assert_int_equal(dp_xdr_tables_load(tables, rows, RTE_DIM(rows)), DP_XDR_LOAD_OK);
    assert_int_equal(dp_xdr_tables_load(tables, rows, SIZE_MAX), DP_XDR_LOAD_LIMIT);
    assert_int_equal(dp_xdr_tables_limit_count(tables), 1U);
    const struct dp_xdr_row dup[] = {rows[0], rows[0]};
    assert_int_equal(dp_xdr_tables_load(tables, dup, RTE_DIM(dup)), DP_XDR_LOAD_INVALID);

    struct capture capture = {0};
    const struct dp_xdr_field_rule category = {"app_category", DP_XDR_ALL_KINDS, DP_XDR_KEEP, 4U};
    struct dp_xdr_policy policy = {.kinds = DP_XDR_ALL_KINDS,
                                   .sample_per_million = DP_XDR_SAMPLE_SCALE,
                                   .fields = &category,
                                   .field_count = 1U};
    struct dp_xdr *xdr = dp_xdr_create(&identity, &policy, tables, 0U, capture_record, &capture);
    assert_non_null(xdr);
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 9U, 0U));
    assert_string_equal(yyjson_get_str(field(&capture, "direction")), "out");
    assert_string_equal(yyjson_get_str(field(&capture, "user_src")), "***");
    assert_string_equal(yyjson_get_str(field(&capture, "geo_dst")), rows[2].value);
    assert_string_equal(yyjson_get_str(field(&capture, "asset_src")), rows[3].value);
    assert_string_equal(yyjson_get_str(field(&capture, "app_category")), "test");
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 10U, 0U));
    assert_null(field(&capture, "user_src"));

    struct dp_rcu_reader reader = {0};
    const struct xdr_snapshot *old = xdr_tables_acquire(tables, &reader, 1U);
    assert_non_null(old);
    assert_int_equal(dp_xdr_tables_load(tables, NULL, 0U), DP_XDR_LOAD_OK);
    assert_string_equal(xdr_lookup_app(old, "demo"), "testing");
    assert_int_equal(dp_xdr_tables_load(tables, rows, RTE_DIM(rows)), DP_XDR_LOAD_BUSY);
    assert_true(submit(xdr, session, DP_EVENT_SESSION, 9U, 0U));
    assert_string_equal(yyjson_get_str(field(&capture, "direction")), "external");
    assert_null(field(&capture, "geo_dst"));
    dp_rcu_read_unlock(&tables->rcu, &reader);
    assert_int_equal(dp_xdr_tables_load(tables, rows, RTE_DIM(rows)), DP_XDR_LOAD_OK);
    yyjson_doc_free(capture.doc);
    dp_xdr_destroy(xdr);
    dp_xdr_tables_destroy(tables);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_identity_and_quality),
        cmocka_unit_test(test_policy),
        cmocka_unit_test(test_tables),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
