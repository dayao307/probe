/* author : devin_ai */

/*
 * 规则编译耗时与内存报告：生成 N 条确定性规则（默认 30000），统计解析、编译、序列化、
 * 反序列化耗时，数据库/scratch/流状态大小与进程 RSS 增量，可设置阈值作为门禁。
 * Compile-time and memory report for N generated rules (default 30000) with optional gates.
 */

#define _POSIX_C_SOURCE 200809L

#include "mpm_engine.h"
#include "mpm_rulegen.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* 当前常驻内存（KiB）/ Current resident set size in KiB */
static uint64_t rss_kib(void)
{
    unsigned long long size = 0ULL;
    unsigned long long resident = 0ULL;
    FILE *f = fopen("/proc/self/statm", "r");
    long page = sysconf(_SC_PAGESIZE);

    if (f == NULL) {
        return 0U;
    }
    if (fscanf(f, "%llu %llu", &size, &resident) != 2) {
        resident = 0ULL;
    }
    (void)fclose(f);
    return (uint64_t)resident * (uint64_t)(page > 0 ? page : 4096) / 1024U;
}

static uint64_t peak_rss_kib(void)
{
    struct rusage ru;

    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0U;
    }
    return (uint64_t)ru.ru_maxrss;
}

static double ms(uint64_t ns) { return (double)ns / 1e6; }
static double mib(uint64_t bytes) { return (double)bytes / (1024.0 * 1024.0); }

int main(int argc, char **argv)
{
    uint32_t count = 30000U;
    double max_seconds = 0.0;
    uint64_t max_rss_mb = 0U;
    uint8_t modes[MPM_GROUP_MAX_BUFFERS];
    struct mpm_backend_info info;
    struct mpm_rules_stats rs;
    struct mpm_rules_stats rs_stream;
    struct mpm_compile_error err;
    struct mpm_group_db *db = NULL;
    struct mpm_group_db *db2 = NULL;
    struct mpm_group_db *db_stream = NULL;
    struct mpm_scratch_pool *sp = NULL;
    struct mpm_stream_pool *stp = NULL;
    struct mpm_stream_pool_config cfg = {1024U, 0U, 0U};
    struct mpm_stream_stats sst;
    uint8_t *ser = NULL;
    size_t ser_len = 0U;
    char *text;
    size_t text_len = 0U;
    uint64_t rss0;
    uint64_t rss_compiled;
    uint64_t t_gen;
    uint64_t t_ser;
    uint64_t t_deser;
    uint64_t t_scratch;
    uint64_t t0;
    double total_s;
    int rc = 1;
    int i;
    uint16_t b;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            count = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-seconds") == 0 && i + 1 < argc) {
            max_seconds = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--max-rss-mb") == 0 && i + 1 < argc) {
            max_rss_mb = strtoull(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "usage: %s [--count N] [--max-seconds S] [--max-rss-mb M]\n", argv[0]);
            return 2;
        }
    }
    if (count == 0U || count > MPM_GROUP_MAX_PATTERNS) {
        fprintf(stderr, "mpm-compile-report: --count must be 1..%u\n", MPM_GROUP_MAX_PATTERNS);
        return 2;
    }
    mpm_backend_get_info(&info);
    if (!info.available) {
        printf("mpm-compile-report: libhs unavailable, skipped\n");
        return 77;
    }

    rss0 = rss_kib();
    t0 = now_ns();
    text = mpm_rulegen_text(count, &text_len);
    t_gen = now_ns() - t0;
    if (text == NULL) {
        fprintf(stderr, "mpm-compile-report: out of memory generating rules\n");
        return 1;
    }

    if (mpm_rules_compile_text((const uint8_t *)text, text_len, NULL, 0U, MPM_MODE_BLOCK, &db, &rs,
                               &err) != MPM_OK) {
        fprintf(stderr, "mpm-compile-report: block compile failed: %s\n", err.message);
        goto out;
    }
    rss_compiled = rss_kib();

    t0 = now_ns();
    if (mpm_group_serialize(db, &ser, &ser_len) != MPM_OK) {
        fprintf(stderr, "mpm-compile-report: serialize failed\n");
        goto out;
    }
    t_ser = now_ns() - t0;
    t0 = now_ns();
    if (mpm_group_deserialize(ser, ser_len, &db2, &err) != MPM_OK) {
        fprintf(stderr, "mpm-compile-report: deserialize failed: %s\n", err.message);
        goto out;
    }
    t_deser = now_ns() - t0;
    t0 = now_ns();
    if (mpm_scratch_pool_create(db2, 1U, &sp) != MPM_OK) {
        fprintf(stderr, "mpm-compile-report: scratch create failed\n");
        goto out;
    }
    t_scratch = now_ns() - t0;

    memset(modes, MPM_MODE_BLOCK, sizeof(modes));
    modes[RULE_BUFFER_PAYLOAD] = MPM_MODE_STREAM;
    modes[RULE_BUFFER_FILE_DATA] = MPM_MODE_STREAM;
    if (mpm_rules_compile_text((const uint8_t *)text, text_len, modes, sizeof(modes),
                               MPM_MODE_BLOCK, &db_stream, &rs_stream, &err) != MPM_OK ||
        mpm_stream_pool_create(db_stream, &cfg, &stp) != MPM_OK) {
        fprintf(stderr, "mpm-compile-report: stream compile failed: %s\n", err.message);
        goto out;
    }
    mpm_stream_pool_get_stats(stp, &sst);

    total_s = (double)(rs.parse_ns + rs.compile_ns) / 1e9;
    printf("## MPM compile report\n\n");
    printf("| item | value |\n|---|---|\n");
    printf("| arch / backend / libhs | %s / %s / %s |\n", info.arch_name, info.backend_name,
           info.hs_version);
    printf("| rules (records / parsed / patterns) | %" PRIu64 " / %" PRIu64 " / %" PRIu64 " |\n",
           rs.records, rs.parsed, rs.patterns);
    printf("| rejected / unsupported / no fast_pattern | %" PRIu64 " / %" PRIu64 " / %" PRIu64
           " |\n",
           rs.rejected, rs.unsupported, rs.no_fast_pattern);
    printf("| buffers | %u |\n", (unsigned)mpm_group_buffer_count(db));
    printf("| rule text | %.2f MiB (generated in %.1f ms) |\n", mib(rs.input_bytes), ms(t_gen));
    printf("| parse + fast_pattern | %.1f ms |\n", ms(rs.parse_ns));
    printf("| hs compile (block, all buffers) | %.1f ms |\n", ms(rs.compile_ns));
    printf("| hs compile (payload/file.data stream) | %.1f ms |\n", ms(rs_stream.compile_ns));
    printf("| serialize / deserialize | %.1f ms / %.1f ms |\n", ms(t_ser), ms(t_deser));
    printf("| scratch alloc (1 worker) | %.1f ms |\n", ms(t_scratch));
    printf("| database (block) | %.2f MiB |\n", mib(mpm_group_total_db_bytes(db)));
    printf("| serialized image | %.2f MiB |\n", mib(ser_len));
    printf("| scratch per worker | %.1f KiB |\n",
           (double)mpm_worker_scratch_bytes(mpm_scratch_pool_get(sp, 0U)) / 1024.0);
    printf("| stream state per session | %zu B |\n", sst.stream_state_bytes);
    printf("| stream pool (%u sessions) | %.2f MiB |\n", sst.session_capacity,
           mib(sst.total_bytes));
    printf("| RSS delta after block compile | %.1f MiB |\n",
           (double)(rss_compiled > rss0 ? rss_compiled - rss0 : 0U) / 1024.0);
    printf("| peak RSS (process) | %.1f MiB |\n", (double)peak_rss_kib() / 1024.0);
    for (b = 0U; b < MPM_GROUP_MAX_BUFFERS; b++) {
        if (mpm_group_has_buffer(db, b)) {
            printf("| buffer %u | %u patterns, %.2f MiB |\n", (unsigned)b,
                   mpm_group_buffer_pattern_count(db, b), mib(mpm_group_buffer_db_bytes(db, b)));
        }
    }

    rc = 0;
    if (rs.patterns != count) {
        fprintf(stderr, "mpm-compile-report: FAIL expected %u patterns, got %" PRIu64 "\n", count,
                rs.patterns);
        rc = 1;
    }
    if (max_seconds > 0.0 && total_s > max_seconds) {
        fprintf(stderr, "mpm-compile-report: FAIL parse+compile %.2fs > %.2fs\n", total_s,
                max_seconds);
        rc = 1;
    }
    if (max_rss_mb > 0U && peak_rss_kib() / 1024U > max_rss_mb) {
        fprintf(stderr, "mpm-compile-report: FAIL peak RSS %" PRIu64 " MiB > %" PRIu64 " MiB\n",
                peak_rss_kib() / 1024U, max_rss_mb);
        rc = 1;
    }
out:
    mpm_stream_pool_destroy(stp);
    mpm_group_destroy(db_stream);
    mpm_scratch_pool_destroy(sp);
    mpm_group_destroy(db2);
    mpm_bytes_free(ser);
    mpm_group_destroy(db);
    free(text);
    return rc;
}
