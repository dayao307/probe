#include "sinks.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include <librdkafka/rdkafka.h>

struct output_kafka {
    rd_kafka_t *client;
    rd_kafka_topic_t *topics[DP_EVENT_STAT + 1U];
    struct dp_output_stats *stats;
};

static void delivered(rd_kafka_t *client, const rd_kafka_message_t *msg, void *opaque)
{
    (void)client;
    struct dp_output_stats *stats = opaque;
    if (msg->err == RD_KAFKA_RESP_ERR_NO_ERROR) {
        stats->kafka_delivered++;
    } else {
        stats->kafka_errors++;
    }
}

static bool set(rd_kafka_conf_t *conf, const char *key, const char *value)
{
    return value == NULL || rd_kafka_conf_set(conf, key, value, NULL, 0U) == RD_KAFKA_CONF_OK;
}

struct output_kafka *output_kafka_open(const struct dp_output_config *config,
                                       struct dp_output_stats *stats)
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
    rd_kafka_conf_set_opaque(conf, stats);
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

void output_kafka_send(struct output_kafka *sink, const struct dp_output_json *json)
{
    char key[17];
    (void)snprintf(key, sizeof(key), "%016" PRIx64, json->session_id);
    bool has_key = json->session_id != 0U;
    if (rd_kafka_produce(sink->topics[json->type], RD_KAFKA_PARTITION_UA, RD_KAFKA_MSG_F_COPY,
                         json->data, json->length, has_key ? key : NULL, has_key ? 16U : 0U,
                         NULL) == -1) {
        sink->stats->kafka_errors++;
    }
}

void output_kafka_poll(struct output_kafka *sink) { (void)rd_kafka_poll(sink->client, 0); }

void output_kafka_close(struct output_kafka *sink)
{
    if (rd_kafka_flush(sink->client, 5000) == RD_KAFKA_RESP_ERR__TIMED_OUT) {
        (void)rd_kafka_purge(sink->client, RD_KAFKA_PURGE_F_QUEUE | RD_KAFKA_PURGE_F_INFLIGHT);
        output_kafka_poll(sink);
    }
    for (unsigned i = DP_EVENT_SESSION; i <= DP_EVENT_STAT; i++) {
        if (sink->topics[i] != NULL) {
            rd_kafka_topic_destroy(sink->topics[i]);
        }
    }
    rd_kafka_destroy(sink->client);
    free(sink);
}
