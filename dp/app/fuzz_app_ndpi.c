#define _GNU_SOURCE

#include <stdlib.h>

#include "../decode/test_mbuf.h"
#include "../flow/reasm_test_eal.h"
#include "app_ndpi.h"
#include "flow.h"

static struct app_ndpi_worker *worker;

static void cleanup(void)
{
    (void)app_ndpi_worker_destroy(worker);
    (void)rte_eal_cleanup();
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (reasm_test_eal_init("fuzz-app-ndpi") < 0 || !app_ndpi_init()) {
        abort();
    }
    worker = app_ndpi_worker_create(2U, 1000000U, SOCKET_ID_ANY);
    if (worker == NULL || atexit(cleanup) != 0) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2U || size > UINT16_MAX) {
        return 0;
    }
    struct dp_flow flow = {0};
    struct decode_test_packet packet = {0};
    struct rte_mbuf *mbuf = &packet.mbuf;
    decode_test_mbuf(mbuf, data + 1U, (uint16_t)(size - 1U));
    if (dp_decode_packet(mbuf, &packet.meta, NULL) != DP_DECODE_OK) {
        return 0;
    }
    if ((data[0] & 0x80U) != 0U) {
        packet.meta.payload_offset += data[0] & 0x0fU;
    }
    packet.meta.flow = &flow;
    struct dp_stage_ctx ctx = {.user_data = worker};
    uint8_t next;
    for (uint8_t i = 0U; i <= (data[0] & 7U); i++) {
        packet.meta.direction = i & 1U;
        packet.meta.timestamp_tsc = UINT64_C(1700000000000000) + i * 1000U;
        (void)app_ndpi_stage.process(&ctx, &mbuf, 1U, &next);
    }
    if (!app_ndpi_flow_close(worker, &flow) || app_ndpi_worker_stats(worker)->active != 0U) {
        abort();
    }
    return 0;
}
