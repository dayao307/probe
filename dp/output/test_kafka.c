#include <stdio.h>

#include "test_fixture.h"

int main(int argc, char **argv)
{
    if (argc != 5) {
        return 1;
    }
    const struct dp_output_config config = {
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
    uint8_t data[SAMPLE_SIZE];
    uint32_t len = sample_session(data, 1U, 67U);
    bool submitted_session = dp_output_submit(&sample.queue, data, len);
    len = sample_event(data, DP_EVENT_ALERT, 2U, NULL, 0U);
    bool submitted_alert = dp_output_submit(&sample.queue, data, len);
    struct dp_output_stats stats;
    dp_output_stop(output, &stats);
    if (!submitted_session || !submitted_alert || stats.kafka_delivered != 2U ||
        stats.kafka_errors != 0U) {
        fprintf(stderr, "Kafka: delivered=%llu errors=%llu\n",
                (unsigned long long)stats.kafka_delivered, (unsigned long long)stats.kafka_errors);
        return 1;
    }
    return 0;
}
