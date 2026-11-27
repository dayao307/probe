#include "test_fixture.h"

int main(int argc, char **argv)
{
    if (argc != 4) {
        return 2;
    }
    const struct dp_output_config config = {
        .syslog =
            {
                .mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION),
                .host = argv[1],
                .port = argv[2],
                .ca_file = argv[3],
                .hostname = "test",
                .priority = 134U,
                .transport = DP_OUTPUT_TLS,
            },
    };
    struct sample_queue sample;
    if (!sample_queue_init(&sample)) {
        return 2;
    }
    struct dp_output_queue *queues[] = {&sample.queue};
    struct dp_output *output = dp_output_start(&config, queues, 1U);
    if (output == NULL) {
        return 2;
    }
    uint8_t data[SAMPLE_SIZE];
    const uint32_t len = sample_session(data, 1U, 67U);
    const bool submitted = dp_output_submit(&sample.queue, data, len);
    struct dp_output_stats stats;
    dp_output_stop(output, &stats);
    if (!submitted || stats.processed != 1U) {
        return 2;
    }
    return stats.syslog_errors != 0U;
}
