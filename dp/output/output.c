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
    uint32_t file_mask;
    uint32_t syslog_mask;
    uint32_t kafka_mask;
    unsigned pending_file;
} __rte_cache_aligned;

static void flush_file(struct dp_output *output)
{
    if (output->pending_file != 0U) {
        if (fflush(output->file) != 0) {
            output->stats.file_errors++;
        }
        output->pending_file = 0U;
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

static bool sweep(struct dp_output *output)
{
    bool progressed = false;
    for (size_t i = 0U; i < output->count; i++) {
        struct dp_event_slot slot;
        struct dp_output_queue *queue = output->queues[i];
        for (unsigned j = 0U; j < OUTPUT_BURST && dp_output_take(queue, &slot); j++) {
            struct dp_output_json json;
            const bool valid = dp_output_serialize(slot.data, slot.length, &json);
            dp_output_release(queue, &slot);
            progressed = true;
            if (!valid) {
                output->stats.invalid++;
                continue;
            }
            send_event(output, &json);
            dp_output_json_clear(&json);
            output->stats.processed++;
        }
    }
    if (output->kafka != NULL) {
        output_kafka_poll(output->kafka);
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
            (void)nanosleep(&idle, NULL);
        }
    }
    for (unsigned i = 0U; i < DP_EVENT_RING_MAX_CAPACITY / OUTPUT_BURST && sweep(output); i++) {
    }
    flush_file(output);
    close_sinks(output);
    return NULL;
}

static bool open_file(struct dp_output *output, const char *path)
{
    if (path == NULL) {
        return false;
    }
    const int fd = open(path, O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0640);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        char last;
        if (st.st_size > 0 && (pread(fd, &last, 1U, st.st_size - 1) != 1 ||
                               (last != '\n' && write(fd, "\n", 1U) != 1))) {
            output->stats.file_errors++;
            output->file_mask = 0U;
            (void)close(fd);
            return true;
        }
        output->file = fdopen(fd, "a");
        if (output->file != NULL) {
            return true;
        }
    }
    (void)close(fd);
    return false;
}

static bool open_sinks(struct dp_output *output, const struct dp_output_config *config)
{
    output->file_mask = config->file_mask;
    output->syslog_mask = config->syslog.mask;
    output->kafka_mask = config->kafka.mask;
    if (((output->file_mask | output->syslog_mask | output->kafka_mask) & ~DP_OUTPUT_ALL_TYPES) !=
        0U) {
        return false;
    }
    if (output->file_mask != 0U && !open_file(output, config->file_path)) {
        return false;
    }
    if (output->syslog_mask != 0U && (output->syslog = output_syslog_open(config)) == NULL) {
        return false;
    }
    return output->kafka_mask == 0U ||
           (output->kafka = output_kafka_open(config, &output->stats)) != NULL;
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
