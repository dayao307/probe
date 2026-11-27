#include <arpa/inet.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <cmocka.h>
#include <yyjson.h>

#include "sinks.h"
#include "test_fixture.h"

static void test_queue(void **state)
{
    (void)state;
    struct sample_queue f;
    uint8_t event[SAMPLE_SIZE];
    struct dp_event_slot slot;
    uint32_t len = sample_session(event, 1U, 64U);
    assert_true(len > 0U);
    assert_false(dp_output_queue_init(&f.queue, f.ready, f.ready, f.arena, sizeof(f.arena), 8U,
                                      SAMPLE_SIZE));
    assert_false(
        dp_output_queue_init(&f.queue, f.ready, f.recycle, f.arena, SAMPLE_SIZE, 8U, SAMPLE_SIZE));
    assert_true(sample_queue_init(&f));
    assert_false(dp_output_submit(&f.queue, event, SAMPLE_SIZE + 1U));
    assert_int_equal(atomic_load_explicit(&f.queue.invalid, memory_order_relaxed), 1U);
    assert_false(dp_output_take(&f.queue, &slot));
    for (unsigned i = 0; i < 8U; i++) {
        event[24] = (uint8_t)i;
        assert_true(dp_output_submit(&f.queue, event, len));
    }
    assert_false(dp_output_submit(&f.queue, event, len));
    assert_int_equal(atomic_load_explicit(&f.queue.full, memory_order_relaxed), 1U);
    for (unsigned i = 0; i < 8U; i++) {
        assert_true(dp_output_take(&f.queue, &slot));
        assert_int_equal(slot.length, len);
        assert_int_equal(slot.data[24], i);
        dp_output_release(&f.queue, &slot);
    }
    assert_true(dp_output_submit(&f.queue, event, len));
    assert_true(dp_output_take(&f.queue, &slot));
    dp_output_release(&f.queue, &slot);
}

static void test_json(void **state)
{
    (void)state;
    uint8_t event[SAMPLE_SIZE];
    const uint8_t vlans[] = {3, 0, 1, 1};
    const uint8_t ipv4[] = {192, 0, 2, 1};
    const uint8_t mac[] = {0, 1, 2, 3, 4, 5};
    const uint8_t list[] = {1, 0, 'x', 3, 0, 'a', 'b', 'c'};
    const uint8_t yes[] = {1};
    const struct dp_event_tlv fields[] = {
        {DP_XDR_DNS_FIELD_RECORD_TYPE, 3, (const uint8_t *)"dns"},
        {DP_XDR_DNS_FIELD_DNS_QNAME, 9, (const uint8_t *)"test.name"},
        {DP_XDR_DNS_FIELD_DNS_QNAME_TRUNCATED, sizeof(yes), yes},
        {DP_XDR_DNS_FIELD_VLAN_ID, sizeof(vlans), vlans},
        {DP_XDR_DNS_FIELD_SRC_IP, sizeof(ipv4), ipv4},
        {DP_XDR_DNS_FIELD_SRC_MAC, sizeof(mac), mac},
        {DP_XDR_DNS_FIELD_DNS_FLAGS, sizeof(list), list},
    };
    uint32_t len =
        sample_event(event, DP_EVENT_XDR, 5U, fields, sizeof(fields) / sizeof(fields[0]));
    struct dp_output_json out;
    assert_true(dp_output_serialize(event, len, &out));
    yyjson_doc *doc = yyjson_read(out.data, out.length, 0);
    assert_non_null(doc);
    yyjson_val *root = yyjson_doc_get_root(doc);
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "record_type")), "dns");
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "dns_qname")), "test.name");
    assert_true(yyjson_get_bool(yyjson_obj_get(root, "dns_qname_truncated")));
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "src_ip")), "192.0.2.1");
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "src_mac")), "00:01:02:03:04:05");
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "schema_version")), "1.0.0");
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "session_id")), "0000000000000005");
    assert_int_equal(yyjson_get_uint(yyjson_arr_get(yyjson_obj_get(root, "vlan_id"), 1U)), 257U);
    assert_string_equal(yyjson_get_str(yyjson_arr_get(yyjson_obj_get(root, "dns_flags"), 1U)),
                        "abc");
    yyjson_doc_free(doc);
    dp_output_json_clear(&out);
    assert_false(dp_output_serialize(event, len - 1U, &out));
    len = sample_event(event, DP_EVENT_XDR, 0, NULL, 0);
    assert_false(dp_output_serialize(event, len, &out));

    const uint8_t payload[] = {0xff, 0x00};
    const struct dp_event_tlv alerts[] = {
        {DP_XDR_ALERT_FIELD_PAYLOAD, sizeof(payload), payload},
    };
    len = sample_event(event, DP_EVENT_ALERT, 0, alerts, 1U);
    assert_true(dp_output_serialize(event, len, &out));
    assert_string_equal(out.data, "{\"payload\":\"/wA=\",\"record_type\":\"alert\","
                                  "\"schema_version\":\"1.0.0\"}");
    dp_output_json_clear(&out);
    len = sample_event(event, DP_EVENT_FILE, 0, alerts, 1U);
    assert_false(dp_output_serialize(event, len, &out));
    const struct dp_event_tlv duplicate[] = {fields[0], fields[0]};
    len = sample_event(event, DP_EVENT_XDR, 0, duplicate, 2U);
    assert_false(dp_output_serialize(event, len, &out));
    const struct dp_event_tlv invalid_utf8 = {DP_XDR_SESSION_FIELD_DEVICE_ID, 1U, payload};
    len = sample_event(event, DP_EVENT_SESSION, 0, &invalid_utf8, 1U);
    assert_false(dp_output_serialize(event, len, &out));
}

static void test_syslog_headers(void **state)
{
    (void)state;
    const char *tz = getenv("TZ");
    char *saved_tz = tz == NULL ? NULL : strdup(tz);
    if (tz != NULL) {
        assert_non_null(saved_tz);
    }
    assert_int_equal(setenv("TZ", "UTC-8", 1), 0);
    tzset();
    char header[128];
    assert_true(output_syslog_header(DP_OUTPUT_RFC5424, "probe01", 134U, SAMPLE_NS, header,
                                     sizeof(header)) > 0U);
    assert_string_equal(header, "<134>1 2023-11-14T22:13:20.123456Z probe01 probe - - - ");
    assert_true(output_syslog_header(DP_OUTPUT_RFC3164, "probe01", 13U, SAMPLE_NS, header,
                                     sizeof(header)) > 0U);
    assert_string_equal(header, "<13>Nov 15 06:13:20 probe01 probe: ");
    assert_int_equal(
        output_syslog_header(DP_OUTPUT_RFC5424, "host two", 13U, SAMPLE_NS, header, sizeof(header)),
        0U);
    assert_int_equal(output_syslog_header(DP_OUTPUT_RFC5424, "host", 13U, SAMPLE_NS, header, 8U),
                     0U);
    assert_int_equal(saved_tz == NULL ? unsetenv("TZ") : setenv("TZ", saved_tz, 1), 0);
    free(saved_tz);
    tzset();
}

static void test_file_append(void **state)
{
    const char *existing = *state;
    char path[] = "/tmp/probe-output-append-XXXXXX";
    int fd = mkstemp(path);
    assert_true(fd >= 0);
    size_t length = strlen(existing);
    assert_int_equal(write(fd, existing, length), length);
    assert_int_equal(close(fd), 0);

    struct sample_queue queue;
    assert_true(sample_queue_init(&queue));
    struct dp_output_queue *queues[] = {&queue.queue};
    const struct dp_output_config config = {
        .file_mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION),
        .file_path = path,
    };
    struct dp_output *output = dp_output_start(&config, queues, 1U);
    assert_non_null(output);
    uint8_t event[SAMPLE_SIZE];
    const uint32_t len = sample_session(event, 1U, 123U);
    assert_true(dp_output_submit(&queue.queue, event, len));
    struct dp_output_stats stats;
    dp_output_stop(output, &stats);
    assert_int_equal(stats.processed, 1U);
    assert_int_equal(stats.file_errors, 0U);

    FILE *file = fopen(path, "r");
    assert_non_null(file);
    assert_int_equal(unlink(path), 0);
    char line[512];
    assert_non_null(fgets(line, sizeof(line), file));
    assert_string_equal(line, "{\"old\":true}\n");
    assert_non_null(fgets(line, sizeof(line), file));
    yyjson_doc *doc = yyjson_read(line, strlen(line), 0);
    assert_non_null(doc);
    assert_int_equal(yyjson_get_uint(yyjson_obj_get(yyjson_doc_get_root(doc), "up_bytes")), 123U);
    yyjson_doc_free(doc);
    assert_int_equal(fgetc(file), EOF);
    assert_int_equal(fclose(file), 0);
}

static void test_file_append_separator_failure(void **state)
{
    (void)state;
    char path[] = "/tmp/probe-output-append-failure-XXXXXX";
    const char existing[] = "{\"old\":true}";
    int fd = mkstemp(path);
    assert_true(fd >= 0);
    assert_int_equal(write(fd, existing, sizeof(existing) - 1U), sizeof(existing) - 1U);
    assert_int_equal(close(fd), 0);

    struct sample_queue queue;
    assert_true(sample_queue_init(&queue));
    struct dp_output_queue *queues[] = {&queue.queue};
    const struct dp_output_config config = {
        .file_mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION),
        .file_path = path,
    };

    struct rlimit saved_limit;
    assert_int_equal(getrlimit(RLIMIT_FSIZE, &saved_limit), 0);
    struct rlimit limit = saved_limit;
    limit.rlim_cur = sizeof(existing) - 1U;
    struct sigaction ignore = {.sa_handler = SIG_IGN}, saved_action;
    assert_int_equal(sigemptyset(&ignore.sa_mask), 0);
    assert_int_equal(sigaction(SIGXFSZ, &ignore, &saved_action), 0);
    const int set_limit = setrlimit(RLIMIT_FSIZE, &limit);
    struct dp_output *output = set_limit == 0 ? dp_output_start(&config, queues, 1U) : NULL;
    const int restore_limit = setrlimit(RLIMIT_FSIZE, &saved_limit);
    const int restore_action = sigaction(SIGXFSZ, &saved_action, NULL);
    const bool started = output != NULL;
    dp_output_stop(output, NULL);
    assert_int_equal(unlink(path), 0);
    assert_int_equal(set_limit, 0);
    assert_int_equal(restore_limit, 0);
    assert_int_equal(restore_action, 0);
    assert_false(started);
}

static void test_worker_and_sinks(void **state)
{
    bool tcp = state != NULL && *state != NULL;
    int listener = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    assert_true(listener >= 0);
    const struct timeval timeout = {.tv_sec = 2};
    assert_int_equal(setsockopt(listener, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t address_len = sizeof(address);
    assert_int_equal(bind(listener, (struct sockaddr *)&address, sizeof(address)), 0);
    assert_int_equal(getsockname(listener, (struct sockaddr *)&address, &address_len), 0);
    if (tcp) {
        assert_int_equal(listen(listener, 1), 0);
    }
    char port[6];
    (void)snprintf(port, sizeof(port), "%u", (unsigned)ntohs(address.sin_port));
    char path[] = "/tmp/probe-output-test-XXXXXX";
    int fd = mkstemp(path);
    assert_true(fd >= 0);
    assert_int_equal(close(fd), 0);
    struct sample_queue first, second;
    struct dp_output_queue *queues[] = {&first.queue, &second.queue};
    assert_true(sample_queue_init(&first));
    assert_true(sample_queue_init(&second));
    const struct dp_output_config config = {
        .file_mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION),
        .file_path = path,
        .syslog = {.mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION),
                   .host = "127.0.0.1",
                   .port = port,
                   .hostname = "test",
                   .priority = 134U,
                   .transport = tcp ? DP_OUTPUT_TCP : DP_OUTPUT_UDP,
                   .format = tcp ? DP_OUTPUT_RFC3164 : DP_OUTPUT_RFC5424},
    };
    struct dp_output *out = dp_output_start(&config, queues, 2U);
    assert_non_null(out);
    uint8_t event[SAMPLE_SIZE];
    uint32_t len = sample_session(event, 1U, 123U);
    assert_true(dp_output_submit(&first.queue, event, len));
    len = sample_event(event, DP_EVENT_ALERT, 1U, NULL, 0U);
    assert_true(dp_output_submit(&second.queue, event, len));
    memset(event, 0, DP_EVENT_HEADER_SIZE);
    assert_true(dp_output_submit(&second.queue, event, DP_EVENT_HEADER_SIZE));
    struct dp_output_stats stats;
    dp_output_stop(out, &stats);
    assert_int_equal(stats.processed, 2U);
    assert_int_equal(stats.invalid, 1U);
    assert_int_equal(stats.file_errors, 0U);
    assert_int_equal(stats.syslog_errors, 0U);
    char line[512], message[512];
    FILE *file = fopen(path, "r");
    assert_non_null(file);
    assert_int_equal(unlink(path), 0);
    assert_non_null(fgets(line, sizeof(line), file));
    size_t line_len = strlen(line);
    assert_true(line_len > 0U);
    assert_int_equal(line[line_len - 1U], '\n');
    line[line_len - 1U] = '\0';
    assert_int_equal(fgetc(file), EOF);
    assert_int_equal(fclose(file), 0);
    if (tcp) {
        int fd_tcp = accept(listener, NULL, NULL);
        assert_true(fd_tcp >= 0);
        FILE *stream = fdopen(fd_tcp, "r");
        assert_non_null(stream);
        size_t n = fread(message, 1U, sizeof(message) - 1U, stream);
        message[n] = '\0';
        assert_int_equal(fclose(stream), 0);
        char *body = strchr(message, ' ');
        assert_non_null(body);
        assert_int_equal(strtoul(message, NULL, 10), strlen(body + 1));
        assert_true(strlen(body) > strlen(line));
        assert_string_equal(body + strlen(body) - strlen(line), line);
    } else {
        ssize_t n = recv(listener, message, sizeof(message) - 1U, 0);
        assert_true(n > 0 && (size_t)n >= strlen(line));
        message[n] = '\0';
        assert_string_equal(message + n - strlen(line), line);
    }
    assert_int_equal(close(listener), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_queue),
        cmocka_unit_test(test_json),
        cmocka_unit_test(test_syslog_headers),
        cmocka_unit_test_prestate(test_file_append, "{\"old\":true}"),
        cmocka_unit_test_prestate(test_file_append, "{\"old\":true}\n"),
        cmocka_unit_test(test_file_append_separator_failure),
        cmocka_unit_test(test_worker_and_sinks),
        cmocka_unit_test_prestate(test_worker_and_sinks, "tcp"),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
