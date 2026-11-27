#include <pcap/pcap.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "test_fixture.h"

#define RECORDS 200000U
#define CAPACITY 4096U

static double elapsed(const struct timespec *start, const struct timespec *end)
{
    return (double)(end->tv_sec - start->tv_sec) + (double)(end->tv_nsec - start->tv_nsec) / 1e9;
}

int main(int argc, char **argv)
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = argc == 2 ? pcap_open_offline(argv[1], error) : NULL;
    if (capture == NULL) {
        return 1;
    }
    struct pcap_pkthdr *header;
    const u_char *packet;
    uint8_t event[SAMPLE_SIZE];
    uint32_t len = pcap_next_ex(capture, &header, &packet) == 1
                       ? sample_session(event, 1U, header->caplen)
                       : 0U;
    pcap_close(capture);
    static struct dp_event_slot ready[CAPACITY], recycle[CAPACITY];
    static uint8_t arena[CAPACITY * SAMPLE_SIZE];
    struct dp_output_queue queue;
    if (len == 0U || !dp_output_queue_init(&queue, ready, recycle, arena, sizeof(arena), CAPACITY,
                                           SAMPLE_SIZE)) {
        return 1;
    }
    char path[] = "/tmp/probe-output-bench-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return 1;
    }
    const struct dp_output_config config = {.file_path = path, .file_mask = DP_OUTPUT_ALL_TYPES};
    struct dp_output_queue *queues[] = {&queue};
    struct dp_output *out = dp_output_start(&config, queues, 1U);
    (void)unlink(path);
    (void)close(fd);
    if (out == NULL) {
        return 1;
    }
    struct timespec start, end;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        dp_output_stop(out, NULL);
        return 1;
    }
    for (unsigned i = 0; i < RECORDS; i++) {
        unsigned retry = 0U;
        while (!dp_output_submit(&queue, event, len) && ++retry < 100000U) {
            (void)sched_yield();
        }
        if (retry == 100000U) {
            break;
        }
    }
    struct dp_output_stats stats;
    dp_output_stop(out, &stats);
    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0) {
        return 1;
    }
    double seconds = elapsed(&start, &end);
    if (seconds <= 0.0) {
        return 1;
    }
    double rate = (double)stats.processed / seconds;
    printf("output thread: %.0f records/s, %.2f ns/record (SPSC + JSON + file)\n", rate,
           seconds * 1e9 / RECORDS);
    return stats.processed != RECORDS || stats.invalid != 0U || stats.file_errors != 0U ||
           rate < 50000.0;
}
