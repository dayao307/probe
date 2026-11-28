#include <stdio.h>
#include <time.h>

#include "xdr_internal.h"

static bool count_record(void *arg, enum dp_xdr_kind kind, const char *json, size_t length)
{
    (void)kind;
    (void)json;
    *(uint64_t *)arg += length;
    return true;
}

int main(void)
{
    char json[] = "{\"record_type\":\"session\",\"src_ip\":\"10.0.0.1\",\"dst_ip\":\"2001:db8::1\","
                  "\"src_port\":43210,\"dst_port\":443,\"app\":\"tls\",\"is_final\":true,"
                  "\"interim_seq\":1,\"up_pkts\":12,\"down_pkts\":18,\"up_bytes\":4400,"
                  "\"down_bytes\":26000,\"counter_mode\":\"cumulative\"}";
    const struct dp_xdr_identity id = {"bench", "00112233445566778899aabbccddeeff"};
    const struct dp_xdr_policy p = {.kinds = DP_XDR_ALL_KINDS,
                                    .sample_per_million = DP_XDR_SAMPLE_SCALE};
    const struct dp_xdr_row rows[] = {
        {.kind = DP_XDR_INTERNAL_NET, .network = {{10}, 4U, 8U}},
        {.kind = DP_XDR_GEOGRAPHY,
         .network = {{0x20, 1}, 6U, 16U},
         .value = "{\"country\":\"test\"}"},
        {.kind = DP_XDR_ACCOUNT,
         .network = {{10, 0, 0, 1}, 4U, 32U},
         .expires_ns = 2U,
         .value = "bench"},
        {.kind = DP_XDR_APPLICATION, .app = "tls", .value = "encrypted"},
    };
    struct dp_xdr_tables *tables = dp_xdr_tables_create(1U);
    uint64_t bytes = 0U;
    struct dp_xdr *xdr = dp_xdr_create(&id, &p, tables, 0U, count_record, &bytes);
    struct timespec start, end;
    struct dp_output_json input = {
        .data = json,
        .length = sizeof(json) - 1U,
        .type = DP_EVENT_SESSION,
        .ts_ns = 1U,
    };
    const uint64_t n = 200000U;
    bool ok = xdr != NULL && dp_xdr_tables_load(tables, rows, RTE_DIM(rows)) == DP_XDR_LOAD_OK &&
              clock_gettime(CLOCK_MONOTONIC, &start) == 0;
    for (uint64_t i = 0; ok && i < n; i++) {
        input.session_id = i + 1U;
        ok = xdr_process(xdr, &input, 0U);
    }
    if (ok && clock_gettime(CLOCK_MONOTONIC, &end) == 0) {
        double sec =
            (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;
        if (sec > 0.0 && bytes > 0U) {
            printf("xdr: %.0f records/s, %.2f ns/record\n", (double)n / sec, sec * 1e9 / (double)n);
        } else {
            ok = false;
        }
    } else {
        ok = false;
    }
    dp_xdr_destroy(xdr);
    dp_xdr_tables_destroy(tables);
    return !ok;
}
