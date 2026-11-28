#include <dirent.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "file_sink.h"

static void cleanup_dir(const char *dir)
{
    DIR *dp = opendir(dir);
    if (dp != NULL) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            char path[512];
            snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
            (void)unlink(path);
        }
        closedir(dp);
    }
    (void)rmdir(dir);
}

int main(int argc, char **argv)
{
    double min_rps = 100000.0;
    if (argc > 1) {
        min_rps = strtod(argv[1], NULL);
    }

    char dir[] = "/tmp/probe-xdr-bench-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }

    struct dp_xdr_file_sink_config cfg = {
        .dir = dir,
        .device_id = "bench01",
        .format = DP_XDR_FORMAT_JSONL,
        .compression = DP_XDR_COMP_NONE,
        .rotate_sec = 60U,
        .max_file_bytes = 64ULL * 1024ULL * 1024ULL,
        .disable_sync = false,
    };
    struct dp_xdr_file_sink *sink = dp_xdr_file_sink_create(&cfg);
    if (sink == NULL) {
        fprintf(stderr, "dp_xdr_file_sink_create failed\n");
        cleanup_dir(dir);
        return 1;
    }

    static const char rec[] =
        "{\"device_id\":\"bench01\",\"record_id\":\"bench01-boot-0000000000000001-session-0\","
        "\"record_type\":\"session\",\"schema_version\":\"1.0.0\",\"out_seq\":1,"
        "\"src_ip\":\"10.0.0.1\",\"dst_ip\":\"198.51.100.2\",\"src_port\":43210,\"dst_port\":443,"
        "\"proto\":\"tcp\",\"app\":\"tls\",\"is_final\":true,\"up_pkts\":12,\"down_pkts\":18,"
        "\"up_bytes\":4400,\"down_bytes\":26000,\"counter_mode\":\"cumulative\"}";
    const size_t rec_len = sizeof(rec) - 1U;
    const uint64_t total = 200000U;

    struct timespec start, end;
    bool ok = clock_gettime(CLOCK_MONOTONIC, &start) == 0;
    for (uint64_t i = 1U; ok && i <= total; i++) {
        ok = dp_xdr_file_sink_write_seq(sink, DP_XDR_SESSION, i, rec, rec_len);
    }
    ok = ok && dp_xdr_file_sink_flush(sink) && clock_gettime(CLOCK_MONOTONIC, &end) == 0;

    struct dp_xdr_file_sink_stats st;
    dp_xdr_file_sink_stats(sink, &st);
    dp_xdr_file_sink_destroy(sink);
    cleanup_dir(dir);

    if (!ok || st.records_written != total || st.files_completed == 0U) {
        fprintf(stderr, "benchmark write failed\n");
        return 1;
    }
    double sec = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;
    double rps = (double)total / sec;
    double ns_per_rec = sec * 1e9 / (double)total;
    printf("xdr-file-sink: %.0f records/s, %.2f ns/record (%" PRIu64 " records, %" PRIu64
           " bytes, %" PRIu64 " files)\n",
           rps, ns_per_rec, st.records_written, st.bytes_written, st.files_completed);
    if (min_rps > 0.0 && rps < min_rps) {
        fprintf(stderr, "throughput %.0f records/s below minimum %.0f records/s\n", rps, min_rps);
        return 1;
    }
    return 0;
}
