#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "test_fixture.h"

static uint32_t sample_row(uint8_t data[SAMPLE_SIZE], uint64_t id)
{
    uint8_t time[8], bytes[8];
    sample_le(time, sizeof(time), SAMPLE_NS);
    sample_le(bytes, sizeof(bytes), 67U);
    const uint8_t src[] = {192U, 0U, 2U, 1U};
    const uint8_t dst[16] = {0x20U, 0x01U, 0x0dU, 0xb8U, [15] = 1U};
    const uint8_t mac[] = {0U, 1U, 2U, 3U, 4U, 5U};
    const uint8_t vlans[] = {7U, 0U, 0xfeU, 0x0fU};
    const struct dp_event_tlv fields[] = {
        {DP_XDR_SESSION_FIELD_DEVICE_ID, 4U, (const uint8_t *)"test"},
        {DP_XDR_SESSION_FIELD_LINK_TAG, 3U, (const uint8_t *)"lan"},
        {DP_XDR_SESSION_FIELD_TS, sizeof(time), time},
        {DP_XDR_SESSION_FIELD_START_TS, sizeof(time), time},
        {DP_XDR_SESSION_FIELD_UP_BYTES, sizeof(bytes), bytes},
        {DP_XDR_SESSION_FIELD_SRC_IP, sizeof(src), src},
        {DP_XDR_SESSION_FIELD_DST_IP, sizeof(dst), dst},
        {DP_XDR_SESSION_FIELD_SRC_MAC, sizeof(mac), mac},
        {DP_XDR_SESSION_FIELD_VLAN_ID, sizeof(vlans), vlans},
    };
    return sample_event(data, DP_EVENT_SESSION, id, fields, sizeof(fields) / sizeof(fields[0]));
}

int main(int argc, char **argv)
{
    if (argc != 6 && argc != 7) {
        return 1;
    }
    const struct dp_output_config config = {
        .clickhouse =
            {
                .mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION) | DP_OUTPUT_TYPE_MASK(DP_EVENT_ALERT),
                .host = "127.0.0.1",
                .port = argv[1],
            },
        .spool.directory = argv[2],
        .spool.max_bytes = argc == 7 ? strtoull(argv[6], NULL, 10) : 0U,
    };
    enum { OVERSIZE_ROWS = 32 };
    struct dp_output_queue queue;
    struct dp_event_slot ready[OVERSIZE_ROWS], recycle[OVERSIZE_ROWS];
    uint8_t arena[OVERSIZE_ROWS * SAMPLE_SIZE];
    if (!dp_output_queue_init(&queue, ready, recycle, arena, sizeof(arena), OVERSIZE_ROWS,
                              SAMPLE_SIZE)) {
        return 1;
    }
    struct dp_output_queue *queues[] = {&queue};
    struct dp_output *output = dp_output_start(&config, queues, 1U);
    if (output == NULL) {
        return 1;
    }
    bool ok = true;
    const bool oversize = strcmp(argv[3], "oversize") == 0;
    if (oversize) {
        uint8_t data[SAMPLE_SIZE];
        for (uint64_t id = 1U; id <= OVERSIZE_ROWS; id++) {
            const uint32_t len = sample_row(data, id);
            ok = dp_output_submit(&queue, data, len) && ok;
        }
    } else if (strcmp(argv[3], "produce") == 0) {
        uint8_t data[SAMPLE_SIZE];
        for (uint64_t id = 1U; id <= 3U; id++) {
            uint32_t len = sample_row(data, id);
            ok = dp_output_submit(&queue, data, len) && ok;
        }
        const uint32_t len = sample_event(data, DP_EVENT_ALERT, 4U, NULL, 0U);
        ok = dp_output_submit(&queue, data, len) && ok;
    } else {
        const struct timespec wait = {.tv_sec = 2};
        (void)nanosleep(&wait, NULL);
    }
    struct dp_output_stats stats;
    dp_output_stop(output, &stats);
    const uint64_t dropped = stats.spool_dropped[DP_EVENT_SESSION];
    printf("ClickHouse: delivered=%" PRIu64 " pending=%" PRIu64 " errors=%" PRIu64
           " spool_errors=%" PRIu64 " dropped_sessions=%" PRIu64 " submitted=%d\n",
           stats.clickhouse_delivered, stats.spool_pending, stats.clickhouse_errors,
           stats.spool_errors, dropped, ok);
    const bool pending = strcmp(argv[4], "some") == 0
                             ? stats.spool_pending > 0U
                             : stats.spool_pending == strtoull(argv[4], NULL, 10);
    return ok && stats.spool_errors == 0U && pending &&
                   (!oversize ||
                    (dropped > 0U && stats.spool_pending + dropped == OVERSIZE_ROWS)) &&
                   stats.clickhouse_delivered == strtoull(argv[5], NULL, 10)
               ? 0
               : 1;
}
