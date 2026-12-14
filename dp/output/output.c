#include "sinks.h"

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define OUTPUT_BURST 32U
#define FLUSH_INTERVAL 1024U

struct dp_output {
    _Atomic bool stopping __rte_cache_aligned;
    pthread_t thread;
    size_t count;
    struct dp_output_queue *queues[DP_OUTPUT_MAX_WORKERS];
    struct dp_output_stats stats;
    FILE *file;
    struct output_syslog *syslog;
    struct output_kafka *kafka;
    struct output_clickhouse *clickhouse;
    struct output_spool *spool;
    struct output_ipfix *ipfix;
    struct dp_output_plugin plugins[DP_OUTPUT_MAX_PLUGINS];
    unsigned plugin_pending[DP_OUTPUT_MAX_PLUGINS];
    size_t plugin_count;
    struct dp_output_prepare prepare;
    uint32_t file_mask;
    uint32_t syslog_mask;
    uint32_t kafka_mask;
    uint32_t clickhouse_mask;
    unsigned pending_file;
} __rte_cache_aligned;

uint64_t output_now_ms(void)
{
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

static void flush_file(struct dp_output *output)
{
    if (output->pending_file != 0U) {
        if (fflush(output->file) != 0) {
            output->stats.file_errors++;
        }
        output->pending_file = 0U;
    }
}

static void flush_plugin(struct dp_output *output, size_t index)
{
    const struct dp_output_plugin *plugin = &output->plugins[index];
    if (output->plugin_pending[index] != 0U) {
        if (!plugin->flush(plugin->context)) {
            output->stats.plugin_errors[index]++;
        }
        output->plugin_pending[index] = 0U;
    }
}

static void flush_plugins(struct dp_output *output)
{
    for (size_t i = 0U; i < output->plugin_count; i++) {
        flush_plugin(output, i);
    }
}

static void send_binary(struct dp_output *output, const struct dp_event_slot *slot,
                        const struct dp_output_json *json)
{
    const uint32_t mask = DP_OUTPUT_TYPE_MASK(json->type);
    if ((output->clickhouse_mask & mask) != 0U) {
        output_clickhouse_add(output->clickhouse, json->type, slot->data, slot->length);
    }
    if (output->ipfix != NULL && json->type == DP_EVENT_SESSION) {
        output_ipfix_send(output->ipfix, slot->data, slot->length);
    }
    const struct dp_output_event_view event = {
        .event = slot->data,
        .length = slot->length,
        .json = json,
    };
    for (size_t i = 0U; i < output->plugin_count; i++) {
        const struct dp_output_plugin *plugin = &output->plugins[i];
        if ((plugin->mask & mask) == 0U) {
            continue;
        }
        if (!plugin->write(plugin->context, &event)) {
            output->stats.plugin_errors[i]++;
        } else if (plugin->flush != NULL && ++output->plugin_pending[i] >= FLUSH_INTERVAL) {
            flush_plugin(output, i);
        }
    }
}

static void send_event(struct dp_output *output, const struct dp_output_json *json)
{
    const uint32_t mask = DP_OUTPUT_TYPE_MASK(json->type);
    if ((output->file_mask & mask) != 0U) {
        if (fwrite(json->data, 1U, json->length, output->file) != json->length ||
            fputc('\n', output->file) == EOF) {
            output->stats.file_errors++;
        } else if (++output->pending_file >= FLUSH_INTERVAL) {
            flush_file(output);
        }
    }
    if ((output->syslog_mask & mask) != 0U && !output_syslog_send(output->syslog, json)) {
        output->stats.syslog_errors++;
    }
    if ((output->kafka_mask & mask) != 0U) {
        output_kafka_send(output->kafka, json);
    }
}

static bool send_prepared(void *context, const struct dp_output_json *json)
{
    struct dp_output *output = context;
    if (json == NULL || json->type < DP_EVENT_SESSION || json->type >= DP_EVENT_STAT ||
        (output->prepare.mask & DP_OUTPUT_TYPE_MASK(json->type)) == 0U) {
        return false;
    }
    const bool ok = (output->clickhouse_mask & DP_OUTPUT_TYPE_MASK(json->type)) == 0U ||
                    output_clickhouse_add_prepared(output->clickhouse, json);
    send_event(output, json);
    return ok;
}

static bool sweep(struct dp_output *output)
{
    bool progressed = false;
    for (size_t i = 0U; i < output->count; i++) {
        struct dp_event_slot slot;
        struct dp_output_queue *queue = output->queues[i];
        for (unsigned j = 0U; j < OUTPUT_BURST && dp_output_take(queue, &slot); j++) {
            struct dp_output_json json;
            const bool valid = dp_output_serialize(slot.data, slot.length, &json);
            progressed = true;
            if (!valid) {
                dp_output_release(queue, &slot);
                output->stats.invalid++;
                continue;
            }
            if ((output->prepare.mask & DP_OUTPUT_TYPE_MASK(json.type)) != 0U) {
                const struct dp_output_event_view event = {slot.data, slot.length, &json};
                if (!output->prepare.process(output->prepare.context, &event, send_prepared,
                                             output)) {
                    output->stats.prepare_errors++;
                }
                dp_output_release(queue, &slot);
            } else {
                if (output->clickhouse != NULL || output->ipfix != NULL ||
                    output->plugin_count != 0U) {
                    send_binary(output, &slot, &json);
                }
                dp_output_release(queue, &slot);
                send_event(output, &json);
            }
            dp_output_json_clear(&json);
            output->stats.processed++;
        }
    }
    if (output->kafka != NULL) {
        output_kafka_poll(output->kafka);
    }
    if (output->clickhouse != NULL) {
        output_clickhouse_poll(output->clickhouse, false);
    }
    return progressed;
}

static void close_sinks(struct dp_output *output)
{
    if (output->file != NULL && fclose(output->file) != 0) {
        output->stats.file_errors++;
    }
    if (output->syslog != NULL) {
        output_syslog_close(output->syslog);
    }
    if (output->kafka != NULL) {
        output_kafka_close(output->kafka);
    }
    if (output->clickhouse != NULL) {
        output_clickhouse_close(output->clickhouse);
    }
    output_spool_close(output->spool);
    if (output->ipfix != NULL) {
        output_ipfix_close(output->ipfix);
    }
    for (size_t i = output->plugin_count; i != 0U; i--) {
        const struct dp_output_plugin *plugin = &output->plugins[i - 1U];
        if (plugin->close != NULL) {
            plugin->close(plugin->context);
        }
    }
}

static void *run(void *context)
{
    struct dp_output *output = context;
    sigset_t mask;
    (void)sigemptyset(&mask);
    (void)sigaddset(&mask, SIGPIPE);
    (void)pthread_sigmask(SIG_BLOCK, &mask, NULL);
    const struct timespec idle = {.tv_nsec = 1000000L};
    while (!atomic_load_explicit(&output->stopping, memory_order_acquire)) {
        if (!sweep(output)) {
            flush_file(output);
            flush_plugins(output);
            (void)nanosleep(&idle, NULL);
        }
    }
    for (unsigned i = 0U; i < DP_EVENT_RING_MAX_CAPACITY / OUTPUT_BURST && sweep(output); i++) {
    }
    flush_file(output);
    flush_plugins(output);
    if (output->clickhouse != NULL) {
        output_clickhouse_poll(output->clickhouse, true);
    }
    close_sinks(output);
    return NULL;
}

static FILE *open_file(const char *path)
{
    if (path == NULL) {
        return NULL;
    }
    const int fd = open(path, O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0640);
    if (fd < 0) {
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        char last;
        if (st.st_size > 0 && (pread(fd, &last, 1U, st.st_size - 1) != 1 ||
                               (last != '\n' && write(fd, "\n", 1U) != 1))) {
            (void)close(fd);
            return NULL;
        }
        FILE *file = fdopen(fd, "a");
        if (file != NULL) {
            return file;
        }
    }
    (void)close(fd);
    return NULL;
}

static bool open_sinks(struct dp_output *output, const struct dp_output_config *config)
{
    output->file_mask = config->file_mask;
    output->syslog_mask = config->syslog.mask;
    output->kafka_mask = config->kafka.mask;
    output->clickhouse_mask = config->clickhouse.mask;
    output->prepare = config->prepare;
    if ((output->prepare.mask & ~(DP_OUTPUT_ALL_TYPES & ~DP_OUTPUT_TYPE_MASK(DP_EVENT_STAT))) !=
            0U ||
        (output->prepare.mask != 0U && output->prepare.process == NULL) ||
        (config->ipfix.host != NULL &&
         (output->prepare.mask & DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION)) != 0U)) {
        return false;
    }
    if (((output->file_mask | output->syslog_mask | output->kafka_mask) & ~DP_OUTPUT_ALL_TYPES) !=
        0U) {
        return false;
    }
    if ((output->clickhouse_mask & ~(DP_OUTPUT_ALL_TYPES & ~DP_OUTPUT_TYPE_MASK(DP_EVENT_STAT))) !=
        0U) {
        return false;
    }
    if ((output->kafka_mask | output->clickhouse_mask) != 0U) {
        const char *directory = config->spool.directory;
        const uint64_t limit = config->spool.max_bytes;
        output->spool =
            output_spool_open(directory == NULL ? DP_OUTPUT_SPOOL_DEFAULT_DIRECTORY : directory,
                              limit == 0U ? DP_OUTPUT_SPOOL_DEFAULT_BYTES : limit, &output->stats);
        if (output->spool == NULL) {
            return false;
        }
    }
    if (output->file_mask != 0U && (output->file = open_file(config->file_path)) == NULL) {
        return false;
    }
    if (output->syslog_mask != 0U && (output->syslog = output_syslog_open(config)) == NULL) {
        return false;
    }
    if (output->kafka_mask != 0U &&
        (output->kafka = output_kafka_open(config, &output->stats, output->spool)) == NULL) {
        return false;
    }
    if (output->clickhouse_mask != 0U && (output->clickhouse = output_clickhouse_open(
                                              config, &output->stats, output->spool)) == NULL) {
        return false;
    }
    if (config->ipfix.host != NULL &&
        (output->ipfix = output_ipfix_open(config, &output->stats)) == NULL) {
        return false;
    }
    if (config->plugin_count > DP_OUTPUT_MAX_PLUGINS ||
        (config->plugin_count != 0U && config->plugins == NULL)) {
        return false;
    }
    for (size_t i = 0U; i < config->plugin_count; i++) {
        const struct dp_output_plugin *plugin = &config->plugins[i];
        if (plugin->write == NULL || (plugin->mask & ~DP_OUTPUT_ALL_TYPES) != 0U ||
            (plugin->mask & output->prepare.mask) != 0U ||
            (plugin->open != NULL && !plugin->open(plugin->context))) {
            return false;
        }
        output->plugins[output->plugin_count++] = *plugin;
    }
    return true;
}

struct dp_output *dp_output_start(const struct dp_output_config *config,
                                  struct dp_output_queue *const *queues, size_t count)
{
    if (config == NULL || queues == NULL || count == 0U || count > DP_OUTPUT_MAX_WORKERS) {
        return NULL;
    }
    for (size_t i = 0U; i < count; i++) {
        if (queues[i] == NULL) {
            return NULL;
        }
        for (size_t j = 0U; j < i; j++) {
            if (queues[j] == queues[i]) {
                return NULL;
            }
        }
    }
    struct dp_output *output = aligned_alloc(_Alignof(struct dp_output), sizeof(*output));
    if (output == NULL) {
        return NULL;
    }
    *output = (struct dp_output){.count = count};
    atomic_init(&output->stopping, false);
    for (size_t i = 0U; i < count; i++) {
        output->queues[i] = queues[i];
    }
    if (!open_sinks(output, config) || pthread_create(&output->thread, NULL, run, output) != 0) {
        close_sinks(output);
        free(output);
        return NULL;
    }
    return output;
}

void dp_output_stop(struct dp_output *output, struct dp_output_stats *stats)
{
    if (output == NULL) {
        return;
    }
    atomic_store_explicit(&output->stopping, true, memory_order_release);
    (void)pthread_join(output->thread, NULL);
    if (stats != NULL) {
        *stats = output->stats;
    }
    free(output);
}
