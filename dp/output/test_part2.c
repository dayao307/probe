#include <arpa/inet.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <cmocka.h>
#include <librdkafka/rdkafka.h>
#include <librdkafka/rdkafka_mock.h>

#include "sinks.h"
#include "spool.h"
#include "test_fixture.h"

static void test_spool(void **state)
{
    (void)state;
    char path[] = "/tmp/probe-output-spool-XXXXXX";
    assert_non_null(mkdtemp(path));
    struct dp_output_stats stats = {0};
    struct output_spool *spool = output_spool_open(path, 3U * 4096U, &stats);
    assert_non_null(spool);
    assert_null(output_spool_open(path, 3U * 4096U, &stats));
    const struct output_spool_record session = {
        .destination = OUTPUT_DEST_CLICKHOUSE,
        .type = DP_EVENT_SESSION,
        .count = 10U,
        .length = 1U,
        .key = 0U,
    };
    struct output_spool_record metadata = session;
    metadata.type = DP_EVENT_XDR;
    const struct output_spool_record alert = {
        .destination = OUTPUT_DEST_KAFKA,
        .type = DP_EVENT_ALERT,
        .count = 1U,
        .length = 1U,
        .key = 42U,
    };
    assert_true(output_spool_put(spool, session, "s"));
    assert_true(output_spool_put(spool, metadata, "m"));
    assert_true(output_spool_put(spool, alert, "a"));
    struct output_spool_entry *entry = output_spool_next(spool, OUTPUT_DEST_KAFKA);
    assert_non_null(entry);
    output_spool_pin(entry, true);
    assert_true(output_spool_put(spool, alert, "b"));
    assert_int_equal(stats.spool_dropped[DP_EVENT_SESSION], 10U);
    char large[4096] = {0};
    struct output_spool_record incoming = alert;
    incoming.destination = OUTPUT_DEST_CLICKHOUSE;
    incoming.length = sizeof(large);
    assert_false(output_spool_put(spool, incoming, large));
    assert_int_equal(stats.spool_dropped[DP_EVENT_XDR], 0U);
    assert_int_equal(stats.spool_pending, 12U);
    assert_true(output_spool_put(spool, alert, "c"));
    assert_int_equal(stats.spool_dropped[DP_EVENT_XDR], 10U);
    assert_false(output_spool_put(spool, session, "x"));
    assert_false(output_spool_put(spool, alert, "x"));
    assert_int_equal(stats.spool_dropped[DP_EVENT_SESSION], 20U);
    assert_int_equal(stats.spool_dropped[DP_EVENT_ALERT], 2U);
    assert_int_equal(stats.spool_pending, 3U);
    assert_true(output_spool_ack(spool, entry));
    output_spool_close(spool);

    stats = (struct dp_output_stats){0};
    spool = output_spool_open(path, 3U * 4096U, &stats);
    assert_non_null(spool);
    assert_int_equal(stats.spool_pending, 2U);
    assert_null(output_spool_next(spool, OUTPUT_DEST_CLICKHOUSE));
    for (unsigned i = 0; i < 2U; i++) {
        entry = output_spool_next(spool, OUTPUT_DEST_KAFKA);
        assert_non_null(entry);
        assert_int_equal(output_spool_metadata(entry).key, 42U);
        char *data = output_spool_read(spool, entry);
        assert_non_null(data);
        assert_int_equal(data[0], 'b' + i);
        free(data);
        assert_true(output_spool_ack(spool, entry));
    }
    assert_int_equal(stats.spool_pending, 0U);
    assert_null(output_spool_next(spool, OUTPUT_DEST_KAFKA));
    struct output_spool_record replay = session;
    replay.destination = OUTPUT_DEST_KAFKA;
    replay.count = 1U;
    assert_true(output_spool_put(spool, replay, "1"));
    struct output_spool_entry *first = output_spool_next_unpinned(spool, OUTPUT_DEST_KAFKA);
    assert_non_null(first);
    output_spool_pin(first, true);
    assert_true(output_spool_put(spool, replay, "2"));
    struct output_spool_entry *second = output_spool_next_unpinned(spool, OUTPUT_DEST_KAFKA);
    assert_non_null(second);
    output_spool_pin(second, true);
    assert_true(output_spool_put(spool, replay, "3"));
    struct output_spool_entry *third = output_spool_next_unpinned(spool, OUTPUT_DEST_KAFKA);
    assert_non_null(third);
    output_spool_pin(third, true);
    assert_false(output_spool_put(spool, alert, "d"));
    assert_null(output_spool_next_unpinned(spool, OUTPUT_DEST_KAFKA));
    assert_true(output_spool_ack(spool, first));
    assert_true(output_spool_ack(spool, second));
    assert_true(output_spool_ack(spool, third));
    output_spool_close(spool);
    char lock[sizeof(path) + 6U];
    (void)snprintf(lock, sizeof(lock), "%s/.lock", path);
    assert_int_equal(unlink(lock), 0);
    assert_int_equal(rmdir(path), 0);
}

struct plugin_fixture {
    unsigned opened;
    unsigned written;
    unsigned flushed;
    unsigned closed;
};

static bool plugin_open(void *context)
{
    struct plugin_fixture *fixture = context;
    fixture->opened++;
    return true;
}

static bool plugin_write(void *context, const struct dp_output_event_view *event)
{
    struct plugin_fixture *fixture = context;
    struct dp_event_header header;
    if (dp_event_header_decode(event->event, event->length, &header) != DP_EVENT_OK ||
        event->json->type != DP_EVENT_ALERT || event->json->session_id != header.session_id) {
        return false;
    }
    fixture->written++;
    return header.session_id == 1U;
}

static bool plugin_flush(void *context)
{
    struct plugin_fixture *fixture = context;
    fixture->flushed++;
    return true;
}

static void plugin_close(void *context)
{
    struct plugin_fixture *fixture = context;
    fixture->closed++;
}

static uint32_t sample_flow(uint8_t data[SAMPLE_SIZE], bool ipv6, bool delta)
{
    const uint8_t src[16] = {192U, 0U, 2U, 1U};
    const uint8_t dst[16] = {192U, 0U, 2U, 2U};
    const uint8_t source[] = {0x39U, 0x30U};
    const uint8_t destination[] = {0xbbU, 0x01U};
    const uint8_t proto[] = {6U};
    uint8_t ts[8], up[8], down[8];
    sample_le(ts, sizeof(ts), SAMPLE_NS);
    sample_le(up, sizeof(up), 1000U);
    sample_le(down, sizeof(down), ipv6 ? 0U : 2000U);
    const uint16_t width = ipv6 ? 16U : 4U;
    const struct dp_event_tlv fields[] = {
        {DP_XDR_SESSION_FIELD_SRC_IP, width, src},
        {DP_XDR_SESSION_FIELD_DST_IP, width, dst},
        {DP_XDR_SESSION_FIELD_SRC_PORT, sizeof(source), source},
        {DP_XDR_SESSION_FIELD_DST_PORT, sizeof(destination), destination},
        {DP_XDR_SESSION_FIELD_PROTO, sizeof(proto), proto},
        {DP_XDR_SESSION_FIELD_UP_BYTES, sizeof(up), up},
        {DP_XDR_SESSION_FIELD_DOWN_BYTES, sizeof(down), down},
        {DP_XDR_SESSION_FIELD_TS, sizeof(ts), ts},
        {DP_XDR_SESSION_FIELD_COUNTER_MODE, delta ? 5U : 10U,
         (const uint8_t *)(delta ? "delta" : "cumulative")},
    };
    return sample_event(data, DP_EVENT_SESSION, 7U, fields, sizeof(fields) / sizeof(fields[0]));
}

static uint64_t from_be(const uint8_t *data, size_t width)
{
    uint64_t value = 0U;
    for (size_t i = 0U; i < width; i++) {
        value = (value << 8U) | data[i];
    }
    return value;
}

static void check_header(const uint8_t *packet, ssize_t size, uint32_t sequence)
{
    assert_true(size >= 16);
    assert_int_equal(from_be(packet, 2U), 10U);
    assert_int_equal(from_be(packet + 2U, 2U), size);
    assert_int_equal(from_be(packet + 8U, 4U), sequence);
    assert_int_equal(from_be(packet + 12U, 4U), 73U);
}

static void test_ipfix_plugin(void **state)
{
    (void)state;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert_true(fd >= 0);
    struct timeval timeout = {.tv_sec = 1};
    assert_int_equal(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert_int_equal(bind(fd, (const struct sockaddr *)&address, sizeof(address)), 0);
    socklen_t size = sizeof(address);
    assert_int_equal(getsockname(fd, (struct sockaddr *)&address, &size), 0);
    char port[6];
    (void)snprintf(port, sizeof(port), "%u", (unsigned)ntohs(address.sin_port));
    struct plugin_fixture fixture = {0};
    const struct dp_output_plugin plugin = {
        .mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_ALERT),
        .context = &fixture,
        .open = plugin_open,
        .write = plugin_write,
        .flush = plugin_flush,
        .close = plugin_close,
    };
    const struct dp_output_config config = {
        .ipfix = {.host = "127.0.0.1", .port = port, .observation_domain = 73U},
        .plugins = &plugin,
        .plugin_count = 1U,
    };
    struct sample_queue queue;
    assert_true(sample_queue_init(&queue));
    struct dp_output_queue *queues[] = {&queue.queue};
    struct dp_output *out = dp_output_start(&config, queues, 1U);
    assert_non_null(out);
    uint8_t data[SAMPLE_SIZE];
    uint32_t length = sample_flow(data, false, false);
    assert_true(dp_output_submit(&queue.queue, data, length));
    assert_true(dp_output_submit(&queue.queue, data, length));
    length = sample_flow(data, true, false);
    assert_true(dp_output_submit(&queue.queue, data, length));
    length = sample_flow(data, false, true);
    assert_true(dp_output_submit(&queue.queue, data, length));
    length = sample_session(data, 3U, 45U);
    assert_true(dp_output_submit(&queue.queue, data, length));
    for (uint64_t id = 1U; id <= 2U; id++) {
        length = sample_event(data, DP_EVENT_ALERT, id, NULL, 0U);
        assert_true(dp_output_submit(&queue.queue, data, length));
    }
    struct dp_output_stats stats;
    dp_output_stop(out, &stats);
    assert_int_equal(fixture.opened, 1U);
    assert_int_equal(fixture.closed, 1U);
    assert_int_equal(fixture.written, 2U);
    assert_int_equal(fixture.flushed, 1U);
    assert_int_equal(stats.plugin_errors[0], 1U);
    assert_int_equal(stats.ipfix_errors, 0U);
    assert_int_equal(stats.ipfix_skipped, 1U);
    assert_int_equal(stats.ipfix_exported, 7U);

    uint8_t packet[256];
    ssize_t received = recv(fd, packet, sizeof(packet), 0);
    check_header(packet, received, 0U);
    assert_int_equal(received, 156U);
    assert_int_equal(from_be(packet + 16U, 2U), 2U);
    assert_int_equal(from_be(packet + 18U, 2U), 44U);
    assert_int_equal(from_be(packet + 24U, 4U), (8U << 16U) | 4U);
    assert_int_equal(from_be(packet + 44U, 4U), (86U << 16U) | 8U);
    assert_int_equal(from_be(packet + 48U, 4U), (85U << 16U) | 8U);
    assert_int_equal(from_be(packet + 60U, 2U), 256U);
    assert_int_equal(from_be(packet + 64U, 4U), UINT32_C(0xc0000201));
    assert_int_equal(from_be(packet + 72U, 2U), 12345U);
    assert_int_equal(from_be(packet + 85U, 8U), 1000U);
    assert_int_equal(from_be(packet + 93U, 8U), SAMPLE_NS / 1000000U);
    assert_int_equal(from_be(packet + 109U, 4U), UINT32_C(0xc0000202));
    assert_int_equal(from_be(packet + 117U, 2U), 443U);
    assert_int_equal(from_be(packet + 130U, 8U), 2000U);
    received = recv(fd, packet, sizeof(packet), 0);
    check_header(packet, received, 2U);
    assert_int_equal(from_be(packet + 16U, 2U), 256U);
    received = recv(fd, packet, sizeof(packet), 0);
    check_header(packet, received, 4U);
    assert_int_equal(received, 136U);
    assert_int_equal(from_be(packet + 20U, 2U), 257U);
    assert_int_equal(from_be(packet + 24U, 4U), (27U << 16U) | 16U);
    assert_int_equal(from_be(packet + 60U, 2U), 257U);
    received = recv(fd, packet, sizeof(packet), 0);
    check_header(packet, received, 5U);
    assert_int_equal(from_be(packet + 20U, 2U), 258U);
    assert_int_equal(from_be(packet + 44U, 4U), (2U << 16U) | 8U);
    assert_int_equal(from_be(packet + 48U, 4U), (1U << 16U) | 8U);
    assert_int_equal(close(fd), 0);
}

static void test_kafka_replay_window(void **state)
{
    (void)state;
    rd_kafka_conf_t *conf = rd_kafka_conf_new();
    assert_int_equal(rd_kafka_conf_set(conf, "log_level", "0", NULL, 0U), RD_KAFKA_CONF_OK);
    rd_kafka_t *client = rd_kafka_new(RD_KAFKA_PRODUCER, conf, NULL, 0U);
    assert_non_null(client);
    rd_kafka_mock_cluster_t *cluster = rd_kafka_mock_cluster_new(client, 1);
    assert_non_null(cluster);
    assert_int_equal(rd_kafka_mock_topic_create(cluster, "replay", 1, 1),
                     RD_KAFKA_RESP_ERR_NO_ERROR);
    assert_int_equal(rd_kafka_mock_broker_set_rtt(cluster, 1, 100), RD_KAFKA_RESP_ERR_NO_ERROR);
    char path[] = "/tmp/probe-output-replay-XXXXXX";
    assert_non_null(mkdtemp(path));
    struct dp_output_stats stats = {0};
    struct output_spool *spool = output_spool_open(path, 64U * 4096U, &stats);
    assert_non_null(spool);
    const struct dp_output_config config = {
        .kafka =
            {
                .mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION),
                .brokers = rd_kafka_mock_cluster_bootstraps(cluster),
                .topics = {[DP_EVENT_SESSION] = "replay"},
            },
    };
    struct output_kafka *sink = output_kafka_open(&config, &stats, spool);
    assert_non_null(sink);
    const struct output_spool_record record = {
        .destination = OUTPUT_DEST_KAFKA,
        .type = DP_EVENT_SESSION,
        .key = 1U,
        .count = 1U,
        .length = 2U,
    };
    for (unsigned i = 0; i < 64U; i++) {
        assert_true(output_spool_put(spool, record, "{}"));
    }
    const uint64_t deadline = output_now_ms() + 2200U;
    const struct timespec pause = {.tv_nsec = 1000000L};
    while (stats.spool_pending != 0U && output_now_ms() < deadline) {
        output_kafka_poll(sink);
        (void)nanosleep(&pause, NULL);
    }
    const uint64_t pending = stats.spool_pending;
    output_kafka_close(sink);
    struct output_spool_entry *entry;
    while ((entry = output_spool_next(spool, OUTPUT_DEST_KAFKA)) != NULL) {
        assert_true(output_spool_ack(spool, entry));
    }
    output_spool_close(spool);
    rd_kafka_mock_cluster_destroy(cluster);
    rd_kafka_destroy(client);
    char lock[sizeof(path) + 6U];
    (void)snprintf(lock, sizeof(lock), "%s/.lock", path);
    assert_int_equal(unlink(lock), 0);
    assert_int_equal(rmdir(path), 0);
    assert_int_equal(pending, 0U);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_spool),
        cmocka_unit_test(test_ipfix_plugin),
        cmocka_unit_test(test_kafka_replay_window),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
