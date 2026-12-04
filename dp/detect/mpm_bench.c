/* author : devin_ai */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mpm_engine.h"

#define BENCH_PATTERNS 1024U
#define BENCH_ITERATIONS 100000U

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void)
{
    struct mpm_backend_info info;
    struct mpm_pattern_spec specs[BENCH_PATTERNS];
    char storage[BENCH_PATTERNS][32];
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *pool = NULL;
    struct mpm_worker_scratch *ws = NULL;
    struct mpm_compile_error err;
    static const uint8_t sample_uri[] =
        "/api/v2/orders/query?user=alice&token=0123456789abcdef&ref=/index.html&sig=pat_00512_uri";
    uint64_t t0;
    uint64_t t1;
    uint64_t i;
    uint64_t total_matches = 0U;
    double elapsed_ns;
    double ns_per_pkt;
    double gbps;

    mpm_backend_get_info(&info);
    if (!info.available) {
        printf("mpm-bench: skipped (libhs unavailable)\n");
        return 0;
    }

    for (i = 0U; i < BENCH_PATTERNS; i++) {
        uint16_t buf_id = (uint16_t)(i % 4U);
        int len = snprintf(storage[i], sizeof(storage[i]), "pat_%05llu_%s", (unsigned long long)i,
                           buf_id == 0U ? "uri" : "hdr");
        specs[i].bytes = (const uint8_t *)storage[i];
        specs[i].length = (uint32_t)len;
        specs[i].id = (uint32_t)(i + 1U);
        specs[i].buffer_id = buf_id;
        specs[i].flags = MPM_PAT_F_CASELESS;
    }

    if (mpm_group_compile(specs, BENCH_PATTERNS, MPM_MODE_BLOCK, &db, &err) != MPM_OK) {
        fprintf(stderr, "mpm-bench: compile failed: %s\n", err.message);
        return 1;
    }
    if (mpm_scratch_pool_create(db, 1U, &pool) != MPM_OK) {
        fprintf(stderr, "mpm-bench: scratch pool create failed\n");
        mpm_group_destroy(db);
        return 1;
    }
    ws = mpm_scratch_pool_get(pool, 0U);

    /* 预热 */
    for (i = 0U; i < 1000U; i++) {
        uint32_t m = 0U;
        (void)mpm_group_scan_block(db, ws, 0U, sample_uri, sizeof(sample_uri) - 1U, NULL, NULL, &m);
    }

    t0 = now_ns();
    for (i = 0U; i < BENCH_ITERATIONS; i++) {
        uint32_t m = 0U;
        if (mpm_group_scan_block(db, ws, 0U, sample_uri, sizeof(sample_uri) - 1U, NULL, NULL, &m) !=
            MPM_OK) {
            fprintf(stderr, "mpm-bench: scan failed\n");
            mpm_scratch_pool_destroy(pool);
            mpm_group_destroy(db);
            return 1;
        }
        total_matches += m;
    }
    t1 = now_ns();

    elapsed_ns = (double)(t1 - t0);
    ns_per_pkt = elapsed_ns / (double)BENCH_ITERATIONS;
    gbps = ((double)(sizeof(sample_uri) - 1U) * 8.0 * (double)BENCH_ITERATIONS) / elapsed_ns;

    printf("mpm-bench (%s/%s %s): patterns=%u buffers=%u db=%zu B scratch=%zu B "
           "%.1f ns/pkt %.2f Gbps matches=%llu\n",
           info.backend_name, info.arch_name, info.hs_version, mpm_group_total_patterns(db),
           mpm_group_buffer_count(db), mpm_group_total_db_bytes(db), mpm_worker_scratch_bytes(ws),
           ns_per_pkt, gbps, (unsigned long long)total_matches);

    mpm_scratch_pool_destroy(pool);
    mpm_group_destroy(db);
    return 0;
}
