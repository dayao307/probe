#include <stdio.h>
#include <stdlib.h>

#include "test_stats_support.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct traffic_stats_worker worker;
    static struct traffic_minute result;
    static struct traffic_sketch_result *sketch;
    static FILE *sink;
    struct test_stats_frame frame;
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct traffic_stats_worker *workers[] = {&worker};
    uint8_t next;

    if (sketch == NULL) {
        sketch = traffic_sketch_result_create(1U);
        sink = fopen("/dev/null", "w");
    }
    if (size < 10U || sketch == NULL || sink == NULL ||
        !traffic_stats_init(&worker, 0U, 1U, 0U, (data[0] & 2U) == 0U ? 60U : 1U)) {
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
    memcpy(&frame.meta.key.address, data + 10U,
           RTE_MIN(size - 10U, sizeof(frame.meta.key.address)));
    frame.meta.key.src_port = (uint16_t)((data[1] << 8U) | data[2]);
    frame.meta.key.dst_port = (uint16_t)((data[3] << 8U) | data[9]);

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
    bool named = traffic_stats_domain(&worker, 0U, (const char *)data + 10U, size - 10U);
    traffic_stats_tick(&worker, 60U);
    if (!traffic_stats_collect(workers, 1U, 0U, &result) || result.total.packets != 1U ||
        result.total.bytes != length || next != DP_NEXT_CONTINUE ||
        result.topn[TRAFFIC_TOPN_SRC_IP].total != length ||
        result.topn[TRAFFIC_TOPN_DOMAIN].total != (uint64_t)named ||
        !traffic_stats_write(sink, &result, 1U + data[5] % TRAFFIC_TOPN_CAPACITY) ||
        !traffic_stats_sketch_collect(workers, 1U, 0U, sketch) || sketch->used != 1U ||
        sketch->cms.total[TRAFFIC_CMS_PACKETS] != 1U ||
        !traffic_stats_sketch_write(sink, sketch, data[6] & 3U)) {
        abort();
    }
    return 0;
}
