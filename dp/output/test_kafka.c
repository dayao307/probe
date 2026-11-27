#include <stdio.h>
#include <string.h>
#include <time.h>

#include "test_fixture.h"

int main(int argc, char **argv)
{
    if (argc != 6 && argc != 7) {
        return 1;
    }
    const struct dp_output_config config = {
        .spool.directory = argv[5],
        .kafka =
            {
                .mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION) | DP_OUTPUT_TYPE_MASK(DP_EVENT_ALERT),
                .brokers = argv[1],
                .compression = argv[2],
                .topics = {[DP_EVENT_SESSION] = argv[3], [DP_EVENT_ALERT] = argv[4]},
            },
    };
    struct sample_queue sample;
    if (!sample_queue_init(&sample)) {
        return 1;
    }
    struct dp_output_queue *queues[] = {&sample.queue};
    struct dp_output *output = dp_output_start(&config, queues, 1U);
    if (output == NULL) {
        return 1;
    }
    const bool replay = argc == 7 && strcmp(argv[6], "replay") == 0;
    const bool offline = argc == 7 && strcmp(argv[6], "offline") == 0;
    bool submitted_session = true;
    bool submitted_alert = true;
    if (replay) {
        const struct timespec wait = {.tv_sec = 4};
        (void)nanosleep(&wait, NULL);
    } else {
        uint8_t data[SAMPLE_SIZE];
        uint32_t len = sample_session(data, 1U, 67U);
        submitted_session = dp_output_submit(&sample.queue, data, len);
        len = sample_event(data, DP_EVENT_ALERT, 2U, NULL, 0U);
        submitted_alert = dp_output_submit(&sample.queue, data, len);
    }
    struct dp_output_stats stats;
    dp_output_stop(output, &stats);
    if (!submitted_session || !submitted_alert || stats.kafka_delivered != (offline ? 0U : 2U) ||
        stats.spool_pending != (offline ? 2U : 0U) || stats.spool_errors != 0U ||
        (!offline && !replay && stats.kafka_errors != 0U)) {
        fprintf(stderr, "Kafka: delivered=%llu pending=%llu errors=%llu\n",
                (unsigned long long)stats.kafka_delivered, (unsigned long long)stats.spool_pending,
                (unsigned long long)stats.kafka_errors);
        return 1;
    }
    return 0;
}
