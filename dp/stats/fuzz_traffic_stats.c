#include <stdlib.h>

#include "test_stats_support.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct traffic_stats_worker worker;
    static struct traffic_minute result;
    struct test_stats_frame frame;
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct traffic_stats_worker *workers[] = {&worker};
    uint8_t next;

    if (size < 10U || !traffic_stats_init(&worker, 0U, 1U, 0U)) {
        return 0;
    }
    uint16_t length = (uint16_t)RTE_MIN(sizeof(frame.data), size - 10U);
    test_stats_frame_init(&frame, length);
    memcpy(frame.data, data + 10U, length);
    frame.meta.key.ip_version = (data[0] & 1U) == 0U ? 4U : 6U;
    frame.meta.key.l4_proto = (data[1] & 1U) == 0U ? 6U : data[1];
    frame.meta.port_id = data[2];
    frame.meta.offsets.outer_l2 = data[3];
    frame.meta.offsets.outer_l4 = (uint16_t)((data[4] << 8U) | data[5]);
    frame.meta.offsets.inner_l3 = data[6];
    frame.meta.offsets.inner_l4 = (uint16_t)((data[7] << 8U) | data[8]);
    frame.meta.app_proto_id = data[9];

    uint16_t split = RTE_MIN((uint16_t)data[4], length);
    struct rte_mbuf tail = {.buf_addr = frame.data + split,
                            .buf_len = length - split,
                            .data_len = length - split,
                            .nb_segs = 1U};
    frame.mbuf.next = &tail;
    frame.mbuf.data_len = split;
    frame.mbuf.nb_segs = 2U;
    struct rte_mbuf *packet = &frame.mbuf;
    (void)traffic_stats_stage.process(&ctx, &packet, 1U, &next);
    traffic_stats_tick(&worker, 60U);
    if (!traffic_stats_collect(workers, 1U, 0U, &result) || result.total.packets != 1U ||
        result.total.bytes != length || next != DP_NEXT_CONTINUE) {
        abort();
    }
    return 0;
}
