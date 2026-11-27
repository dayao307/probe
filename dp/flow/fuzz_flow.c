#define _GNU_SOURCE

#include <stdlib.h>
#include <string.h>

#include "test_support.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    return flow_test_eal("64") < 0 ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct flow_worker_params params = flow_test_params(8U);
    struct flow_worker *worker;
    uint64_t second = 0U;

    params.source_buckets = 2U;
    params.source_rate = 1U;
    params.source_burst = 2U;
    worker = flow_worker_create("flow-fuzz", &params);
    if (worker == NULL) {
        abort();
    }
    for (size_t i = 0U; i < size && i < 128U;) {
        struct pkt_meta meta[DP_MAX_BURST] = {0};
        struct pkt_meta *q[DP_MAX_BURST];
        uint32_t lengths[DP_MAX_BURST];
        uint16_t count = 0U;
        uint8_t command = data[i++];

        second += command >> 4;
        for (uint16_t j = 0U; j <= (command & 7U) && i < size; j++, i++) {
            uint8_t tuple = data[i];

            flow_test_meta(&meta[j], tuple & 15U, second, (tuple & 16U) != 0U);
            if ((tuple & 32U) != 0U) {
                meta[j].key.ip_version = (tuple & 128U) != 0U ? 0U : 6U;
            }
            meta[j].key.l4_proto = (tuple & 64U) != 0U ? 17U : 6U;
            lengths[j] = tuple;
            q[j] = &meta[j];
            count++;
        }
        flow_worker_process(worker, q, lengths, count);
        for (uint16_t j = 0U; j < count; j++) {
            struct pkt_flow_key canonical;
            uint8_t direction;

            if (q[j]->flow != NULL && (!flow_key_normalize(&q[j]->key, &canonical, &direction) ||
                                       q[j]->flow->cl0.state != DP_FLOW_STATE_ACTIVE)) {
                abort();
            }
        }
        flow_worker_tick(worker, second, command & 15U);
    }
    flow_worker_flush(worker);
    const struct flow_worker_stats *stats = flow_worker_stats(worker);
    if (stats->active != 0U || stats->created != stats->flushed + stats->expired + stats->evicted ||
        !flow_worker_destroy(worker)) {
        abort();
    }
    return 0;
}
