#define _GNU_SOURCE

#include <inttypes.h>

#include <rte_cycles.h>

#include "test_support.h"

static double measure(struct flow_worker *worker, bool hit, uint32_t bursts)
{
    struct pkt_meta metas[DP_MAX_BURST] = {0};
    struct pkt_meta *q[DP_MAX_BURST];
    uint32_t lengths[DP_MAX_BURST];
    uint64_t start;

    for (uint32_t i = 0U; i < DP_MAX_BURST; i++) {
        q[i] = &metas[i];
        lengths[i] = 64U;
        flow_test_meta(q[i], i + 1U, 1U, false);
    }
    start = rte_get_timer_cycles();
    for (uint32_t i = 0U; i < bursts; i++) {
        if (!hit) {
            for (uint32_t j = 0U; j < DP_MAX_BURST; j++) {
                flow_test_meta(q[j], i * DP_MAX_BURST + j + 1U, 1U, false);
            }
        }
        flow_worker_process(worker, q, lengths, DP_MAX_BURST);
    }
    return (double)(rte_get_timer_cycles() - start) * 1e9 / (double)rte_get_timer_hz() /
           ((double)bursts * DP_MAX_BURST);
}

int main(void)
{
    struct flow_worker_params params = flow_test_params(65536U);
    struct flow_worker *worker;
    double miss_ns;
    double hit_ns;
    uint64_t created;

    if (flow_test_eal("96") < 0) {
        return 1;
    }
    worker = flow_worker_create("flow-bench", &params);
    if (worker == NULL) {
        return 1;
    }
    miss_ns = measure(worker, false, params.capacity / DP_MAX_BURST);
    hit_ns = measure(worker, true, 100000U);
    created = flow_worker_stats(worker)->created;
    printf("flow new: %.2f ns/packet, flow hit: %.2f ns/packet, created=%" PRIu64 "\n", miss_ns,
           hit_ns, created);
    flow_worker_flush(worker);
    return !flow_worker_destroy(worker) || rte_eal_cleanup() != 0 || created != params.capacity;
}
