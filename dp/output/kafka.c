#include "sinks.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include <librdkafka/rdkafka.h>

#define KAFKA_REPLAY_WINDOW 64U

struct output_kafka {
    rd_kafka_t *client;
    rd_kafka_topic_t *topics[DP_EVENT_STAT + 1U];
    struct dp_output_stats *stats;
    struct output_spool *spool;
    size_t inflight;
    size_t replay_inflight;
    uint64_t retry_ms;
};

struct kafka_delivery {
    struct output_spool_record record;
    struct output_spool_entry *replay;
};

static void delivered(rd_kafka_t *client, const rd_kafka_message_t *msg, void *opaque)
{
    (void)client;
    struct output_kafka *sink = opaque;
    struct kafka_delivery *delivery = msg->_private;
    const bool ok = msg->err == RD_KAFKA_RESP_ERR_NO_ERROR;
    sink->inflight--;
    if (ok) {
        sink->stats->kafka_delivered++;
    } else {
        sink->stats->kafka_errors++;
        sink->retry_ms = output_now_ms() + 1000U;
    }
    if (delivery->replay != NULL) {
        sink->replay_inflight--;
        output_spool_pin(delivery->replay, false);
        if (ok) {
            (void)output_spool_ack(sink->spool, delivery->replay);
        }
    } else if (!ok) {
        (void)output_spool_put(sink->spool, delivery->record, msg->payload);
    }
    free(delivery);
}

static bool set(rd_kafka_conf_t *conf, const char *key, const char *value)
{
    return value == NULL || rd_kafka_conf_set(conf, key, value, NULL, 0U) == RD_KAFKA_CONF_OK;
}

struct output_kafka *output_kafka_open(const struct dp_output_config *config,
                                       struct dp_output_stats *stats, struct output_spool *spool)
{
    const char *compression = config->kafka.compression;
    if (config->kafka.brokers == NULL || *config->kafka.brokers == '\0' ||
        (compression != NULL && strcmp(compression, "lz4") != 0 &&
         strcmp(compression, "zstd") != 0)) {
        return NULL;
    }
    rd_kafka_conf_t *conf = rd_kafka_conf_new();
    if (!set(conf, "builtin.features", "ssl,sasl_plain,sasl_scram,lz4,zstd") ||
        !set(conf, "bootstrap.servers", config->kafka.brokers) || !set(conf, "linger.ms", "5") ||
        !set(conf, "batch.size", "1048576") || !set(conf, "enable.idempotence", "true") ||
        !set(conf, "delivery.timeout.ms", "3000") ||
        !set(conf, "compression.type", compression == NULL ? "lz4" : compression) ||
        !set(conf, "queue.buffering.max.kbytes", "65536") ||
        !set(conf, "queue.buffering.max.messages", "65536") ||
        !set(conf, "security.protocol", config->kafka.security_protocol) ||
        !set(conf, "ssl.ca.location", config->kafka.ca_file) ||
        !set(conf, "sasl.mechanism", config->kafka.sasl_mechanism) ||
        !set(conf, "sasl.username", config->kafka.sasl_username) ||
        !set(conf, "sasl.password", config->kafka.sasl_password)) {
        rd_kafka_conf_destroy(conf);
        return NULL;
    }
    struct output_kafka *sink = calloc(1, sizeof(*sink));
    if (sink == NULL) {
        rd_kafka_conf_destroy(conf);
        return NULL;
    }
    sink->stats = stats;
    sink->spool = spool;
    rd_kafka_conf_set_opaque(conf, sink);
    rd_kafka_conf_set_dr_msg_cb(conf, delivered);
    sink->client = rd_kafka_new(RD_KAFKA_PRODUCER, conf, NULL, 0U);
    if (sink->client == NULL) {
        rd_kafka_conf_destroy(conf);
        free(sink);
        return NULL;
    }
    for (unsigned type = DP_EVENT_SESSION; type <= DP_EVENT_STAT; type++) {
        if ((config->kafka.mask & DP_OUTPUT_TYPE_MASK(type)) == 0U) {
            continue;
        }
        const char *topic = config->kafka.topics[type];
        if (topic == NULL ||
            (sink->topics[type] = rd_kafka_topic_new(sink->client, topic, NULL)) == NULL) {
            output_kafka_close(sink);
            return NULL;
        }
    }
    return sink;
}

static bool produce(struct output_kafka *sink, struct output_spool_record record, const void *data,
                    struct output_spool_entry *replay)
{
    struct kafka_delivery *delivery = malloc(sizeof(*delivery));
    if (delivery == NULL || sink->topics[record.type] == NULL) {
        free(delivery);
        sink->stats->kafka_errors++;
        return false;
    }
    *delivery = (struct kafka_delivery){.record = record, .replay = replay};
    char key[17];
    (void)snprintf(key, sizeof(key), "%016" PRIx64, record.key);
    const bool has_key = record.key != 0U;
    if (rd_kafka_produce(sink->topics[record.type], RD_KAFKA_PARTITION_UA, RD_KAFKA_MSG_F_COPY,
                         (void *)data, record.length, has_key ? key : NULL, has_key ? 16U : 0U,
                         delivery) == -1) {
        free(delivery);
        sink->stats->kafka_errors++;
        return false;
    }
    sink->inflight++;
    return true;
}

void output_kafka_send(struct output_kafka *sink, const struct dp_output_json *json)
{
    const struct output_spool_record record = {
        .destination = OUTPUT_DEST_KAFKA,
        .type = json->type,
        .count = 1U,
        .length = (uint32_t)json->length,
        .key = json->session_id,
    };
    if (output_spool_next(sink->spool, OUTPUT_DEST_KAFKA) != NULL ||
        !produce(sink, record, json->data, NULL)) {
        (void)output_spool_put(sink->spool, record, json->data);
    }
}

void output_kafka_poll(struct output_kafka *sink)
{
    (void)rd_kafka_poll(sink->client, 0);
    if (sink->inflight != sink->replay_inflight || output_now_ms() < sink->retry_ms) {
        return;
    }
    while (sink->replay_inflight < KAFKA_REPLAY_WINDOW) {
        struct output_spool_entry *entry =
            output_spool_next_unpinned(sink->spool, OUTPUT_DEST_KAFKA);
        if (entry == NULL) {
            return;
        }
        void *data = output_spool_read(sink->spool, entry);
        const bool queued =
            data != NULL && produce(sink, output_spool_metadata(entry), data, entry);
        free(data);
        if (!queued) {
            sink->retry_ms = output_now_ms() + 1000U;
            return;
        }
        output_spool_pin(entry, true);
        sink->replay_inflight++;
    }
}

void output_kafka_close(struct output_kafka *sink)
{
    if (rd_kafka_flush(sink->client, 5000) == RD_KAFKA_RESP_ERR__TIMED_OUT) {
        (void)rd_kafka_purge(sink->client, RD_KAFKA_PURGE_F_QUEUE | RD_KAFKA_PURGE_F_INFLIGHT);
        (void)rd_kafka_poll(sink->client, 0);
    }
    for (unsigned i = DP_EVENT_SESSION; i <= DP_EVENT_STAT; i++) {
        if (sink->topics[i] != NULL) {
            rd_kafka_topic_destroy(sink->topics[i]);
        }
    }
    rd_kafka_destroy(sink->client);
    free(sink);
}
