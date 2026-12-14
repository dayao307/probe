/* 从协议文件钩子验证进程扫描、沙箱结果与 XDR。author : devin_ai */
#define _GNU_SOURCE
#include "file_detection.h"
#include "file_test_util.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include <cmocka.h>
#include <yyjson.h>

#include "../proto/http/http.h"

static const char *scanner, *sandbox;
static const struct dp_xdr_identity identity = {"probe", "00112233445566778899aabbccddeeff"};

struct capture {
    struct dp_output_prepare prepare;
    yyjson_doc *files[4], *alerts[4];
    size_t file_count, alert_count;
};

static bool write_record(void *arg, enum dp_xdr_kind kind, const char *json, size_t len)
{
    struct capture *cap = arg;
    assert_true(kind == DP_XDR_FILE || kind == DP_XDR_ALERT);
    size_t *count = kind == DP_XDR_FILE ? &cap->file_count : &cap->alert_count;
    yyjson_doc **rows = kind == DP_XDR_FILE ? cap->files : cap->alerts;
    assert_true(*count < 4U);
    rows[*count] = yyjson_read(json, len, 0U);
    assert_non_null(rows[(*count)++]);
    return true;
}

static bool emit(void *arg, const uint8_t *data, size_t len)
{
    struct capture *cap = arg;
    struct dp_output_json json;
    assert_true(dp_output_serialize(data, len, &json));
    const struct dp_output_event_view view = {.event = data, .length = len, .json = &json};
    const bool ok = cap->prepare.process(cap->prepare.context, &view, NULL, NULL);
    dp_output_json_clear(&json);
    return ok;
}

static uint64_t send_file(struct file_restore *restore, const char *data, uint32_t seq, bool done)
{
    struct http_file_event e = {
        .type = HTTP_FILE_BEGIN,
        .session_id = 5U,
        .txn_seq = seq,
        .status = 200U,
        .flags = HTTP_FILE_F_HAS_LENGTH,
        .content_length = strlen(data),
        .filename = {.data = (const uint8_t *)"file.bin", .length = 8U},
        .content_type = {.data = (const uint8_t *)"application/octet-stream", .length = 24U},
    };
    e.file_id = file_restore_http(restore, &e);
    assert_true(e.file_id > 0U);
    e.type = HTTP_FILE_DATA;
    e.data = (const uint8_t *)data;
    e.length = (uint32_t)strlen(data);
    file_restore_http(restore, &e);
    if (done) {
        e.type = HTTP_FILE_END;
        e.size = e.length;
        file_restore_http(restore, &e);
    }
    return e.file_id;
}

static void drain_scans(struct file_detection *d)
{
    const struct timespec pause = {.tv_nsec = 1000000L};
    for (unsigned i = 0; i < 10000U; ++i) {
        if (file_detection_pump(d) == 0U) {
            return;
        }
        (void)nanosleep(&pause, NULL);
    }
    fail();
}

static yyjson_val *get(yyjson_doc *doc, const char *key)
{
    return yyjson_obj_get(yyjson_doc_get_root(doc), key);
}

static void remove_object(const char *repository, yyjson_doc *doc)
{
    char path[512];
    const char *sha = yyjson_get_str(get(doc, "file_store_ref"));
    assert_non_null(sha);
    assert_int_equal(strlen(sha), 64U);
    assert_true(snprintf(path, sizeof(path), "%s/%s", repository, sha) > 0);
    assert_int_equal(unlink(path), 0);
}

static void integration(void **state)
{
    (void)state;
    char repository[] = "/tmp/probe-file-detect-XXXXXX", rules[] = "/tmp/probe-yara-XXXXXX";
    assert_non_null(mkdtemp(repository));
    const int fd = mkstemp(rules);
    assert_true(fd >= 0);
    static const char rule[] =
        "rule t44_marker { strings: $a = \"T44_TEST_MARKER\" condition: $a }\n";
    assert_int_equal(write(fd, rule, strlen(rule)), strlen(rule));
    assert_int_equal(close(fd), 0);

    struct capture cap = {0};
    const struct dp_xdr_policy policy = {.kinds = DP_XDR_ALL_KINDS,
                                         .sample_per_million = DP_XDR_SAMPLE_SCALE};
    struct dp_xdr *xdr = dp_xdr_create(&identity, &policy, NULL, 0U, write_record, &cap);
    assert_non_null(xdr);
    cap.prepare = dp_xdr_prepare(xdr);
    const unsigned cpus[] = {(unsigned)sched_getcpu(), (unsigned)sched_getcpu()};
    struct file_detection_config cfg = {
        .scan = {.scanner = scanner,
                 .rules = rules,
                 .sandbox_url = sandbox,
                 .cpus = cpus,
                 .processes = 2U,
                 .queue_slots = 1U,
                 .scan_seconds = 2U,
                 .sandbox_seconds = 2U},
        .identity = identity,
        .emit = emit,
        .arg = &cap,
    };
    struct file_restore_config restore_cfg = file_test_config();
    restore_cfg.directory = repository;
    restore_cfg.repository_bytes = 65536U;
    restore_cfg.repository_files = 8U;
    struct file_detection *d = file_detection_create(&cfg, &restore_cfg);
    assert_non_null(d);
    struct file_restore *restore = file_detection_restore(d);
    assert_int_equal(send_file(restore, "T44_TEST_MARKER", 7U, true), 1U);
    assert_int_equal(send_file(restore, "queue dropped", 8U, true), 2U);
    assert_int_equal(file_restore_drain(restore, 6U, 0U), 6U);
    drain_scans(d);
    assert_int_equal(send_file(restore, "sandbox only", 9U, true), 3U);
    assert_int_equal(send_file(restore, "unfinished", 10U, false), 4U);
    assert_int_equal(file_restore_drain(restore, 5U, 1U), 5U);
    drain_scans(d);
    file_detection_flush(d);
    assert_int_equal(cap.file_count, 4U);
    assert_int_equal(cap.alert_count, 2U);
    assert_string_equal(yyjson_get_str(get(cap.alerts[0], "rule_name")), "t44_marker");
    assert_string_equal(yyjson_get_str(get(cap.alerts[0], "category")), "yara");
    assert_string_equal(yyjson_get_str(get(cap.alerts[1], "category")), "sandbox");
    yyjson_doc *hit = cap.files[1];
    assert_string_equal(yyjson_get_str(get(hit, "record_id")), yyjson_get_str(get(hit, "file_id")));
    assert_string_equal(yyjson_get_str(get(hit, "file_src_record_id")),
                        "probe-00112233445566778899aabbccddeeff-0000000000000005-http-7");
    assert_string_equal(yyjson_get_str(get(hit, "file_src_proto")), "http");
    assert_string_equal(yyjson_get_str(get(hit, "file_mime")), "application/octet-stream");
    assert_string_equal(yyjson_get_str(get(hit, "file_verdict")), "malicious");
    assert_string_equal(yyjson_get_str(get(hit, "file_sha256")),
                        yyjson_get_str(get(cap.alerts[0], "ioc")));
    assert_int_equal(yyjson_get_uint(get(hit, "file_size")), strlen("T44_TEST_MARKER"));
    assert_int_equal(yyjson_get_uint(get(hit, "file_stored_size")), strlen("T44_TEST_MARKER"));
    assert_string_equal(yyjson_get_str(get(cap.files[0], "file_verdict")), "unknown");
    assert_string_equal(yyjson_get_str(get(cap.files[2], "file_verdict")), "malicious");
    assert_false(yyjson_get_bool(get(cap.files[3], "file_complete")));
    assert_false(yyjson_get_bool(get(cap.files[3], "file_stored")));
    assert_int_equal(file_detection_stats(d).scan.queue_drops, 1U);
    assert_int_equal(file_detection_stats(d).dropped, 0U);
    assert_int_equal(file_detection_stats(d).scan.scan_errors, 0U);
    file_detection_destroy(d);
    dp_xdr_destroy(xdr);
    for (size_t i = 0; i < cap.file_count; ++i) {
        if (i < 3U) {
            remove_object(repository, cap.files[i]);
        }
        yyjson_doc_free(cap.files[i]);
    }
    for (size_t i = 0; i < cap.alert_count; ++i) {
        yyjson_doc_free(cap.alerts[i]);
    }
    assert_int_equal(rmdir(repository), 0);
    assert_int_equal(unlink(rules), 0);
}

int main(int argc, char **argv)
{
    if (argc != 3 || smb_test_eal() < 0) {
        return EXIT_FAILURE;
    }
    scanner = argv[1];
    sandbox = argv[2];
    const struct CMUnitTest tests[] = {cmocka_unit_test(integration)};
    const int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
