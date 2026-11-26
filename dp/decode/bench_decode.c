#define _DEFAULT_SOURCE

#include <pcap/pcap.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "test_mbuf.h"

#define BENCH_FRAME_BYTES 2048U
#define BENCH_ROUNDS 100000U

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint16_t load_burst(const char *path, struct decode_test_packet pkts[DP_MAX_BURST],
                           uint8_t frames[DP_MAX_BURST][BENCH_FRAME_BYTES])
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, error);
    if (capture == NULL) {
        fprintf(stderr, "Capture open failed: %s\n", error);
        return 0U;
    }
    uint16_t count = 0U;
    const u_char *data;
    struct pcap_pkthdr *header;
    while (count < DP_MAX_BURST && pcap_datalink(capture) == DLT_EN10MB &&
           pcap_next_ex(capture, &header, &data) == 1) {
        if (header->caplen > BENCH_FRAME_BYTES) {
            break;
        }
        memcpy(frames[count], data, header->caplen);
        decode_test_mbuf(&pkts[count].mbuf, frames[count], (uint16_t)header->caplen);
        ++count;
    }
    pcap_close(capture);
    return count;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <ethernet.pcap>\n", argv[0]);
        return 1;
    }
    struct decode_test_packet pkts[DP_MAX_BURST] = {0};
    uint8_t frames[DP_MAX_BURST][BENCH_FRAME_BYTES];
    uint16_t count = load_burst(argv[1], pkts, frames);
    if (count == 0U) {
        fprintf(stderr, "No Ethernet packets available\n");
        return 1;
    }
    struct rte_mbuf *packets[DP_MAX_BURST];
    for (uint16_t i = 0U; i < count; ++i) {
        packets[i] = &pkts[i].mbuf;
    }
    for (uint16_t ms = 0U; ms <= DP_DECODE_DEDUP_DEFAULT_MS; ms += DP_DECODE_DEDUP_DEFAULT_MS) {
        struct dp_decode_worker worker;
        struct dp_decode_dedup_entry entries[4096];
        struct dp_stage_ctx ctx = {.user_data = &worker};
        uint8_t next[DP_MAX_BURST];
        if (!dp_decode_worker_init(&worker, entries, 4096U, ms, 1000U, false)) {
            return 1;
        }
        uint64_t start = now_ns();
        for (uint32_t round = 0U; round < BENCH_ROUNDS; ++round) {
            for (uint16_t i = 0U; i < count; ++i) {
                pkts[i].meta.timestamp_tsc = round;
            }
            (void)dp_decode_stage.process(&ctx, packets, count, next);
        }
        uint64_t end = now_ns();
        if (start == 0U || end <= start) {
            return 1;
        }
        printf("decode dedup_ms=%u: %.2f ns/pkt (%lu packets)\n", ms,
               (double)(end - start) / (BENCH_ROUNDS * count),
               (unsigned long)worker.counters.packets);
    }
    return 0;
}
