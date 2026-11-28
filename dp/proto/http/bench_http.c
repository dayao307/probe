/* HTTP 解析热路径微基准：请求+响应（含 gzip chunked 体），输出 ns/包与 Gbps。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "http.h"
#include "pkt_meta.h"
#include "zcompat_test.h"

#define ITERATIONS 200000U
#define SEGMENT 1460U

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000U + (uint64_t)ts.tv_nsec;
}

static void on_emit(void *arg, const struct http_txn_view *txn)
{
    (*(uint64_t *)arg) += txn->txn_seq;
}

int main(void)
{
    static const char req[] =
        "GET /static/app.js?v=1234 HTTP/1.1\r\nHost: bench.example.test\r\n"
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) bench\r\nAccept: */*\r\n"
        "Cookie: session=0123456789abcdef; theme=dark\r\nReferer: https://bench.example.test/\r\n"
        "Accept-Encoding: gzip\r\n\r\n";
    static uint8_t plain[16384];
    static uint8_t packed[20000];
    static char resp[24000];
    for (uint32_t i = 0; i < sizeof(plain); i++) {
        plain[i] = (uint8_t)("function probe(){return 42;}\n"[i % 29U]);
    }
    const uint32_t clen = test_compress(31, plain, sizeof(plain), packed, sizeof(packed));
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 200 OK\r\nServer: bench\r\nContent-Type: application/javascript\r\n"
                     "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n",
                     clen);
    memcpy(resp + n, packed, clen);
    n += (int)clen;
    n += snprintf(resp + n, sizeof(resp) - (size_t)n, "\r\n0\r\n\r\n");
    uint64_t sink = 0;
    struct http_config cfg = {.tsc_hz = 1000000000U, .emit = on_emit, .arg = &sink};
    struct http_worker *w = calloc(1, sizeof(*w));
    struct http_session *s = calloc(1, sizeof(*s));
    if (w == NULL || s == NULL || clen == 0U || !http_worker_init(w, &cfg)) {
        return 1;
    }
    uint64_t packets = 0;
    uint64_t bytes = 0;
    const uint64_t start = now_ns();
    for (uint32_t it = 0; it < ITERATIONS; it++) {
        http_session_init(s, w, NULL, it);
        (void)http_session_parse(s, (const uint8_t *)req, sizeof(req) - 1U, PKT_DIR_C2S, it);
        packets++;
        for (int off = 0; off < n; off += (int)SEGMENT) {
            const uint32_t part = n - off < (int)SEGMENT ? (uint32_t)(n - off) : SEGMENT;
            (void)http_session_parse(s, (const uint8_t *)resp + off, part, PKT_DIR_S2C, it);
            packets++;
        }
        http_session_end(s);
        bytes += sizeof(req) - 1U + (uint64_t)n;
    }
    const uint64_t elapsed = now_ns() - start;
    printf("proto-http: sessions=%u packets=%llu ns_per_packet=%.1f gbps=%.3f session_bytes=%zu "
           "txns=%llu checksum=%llu\n",
           ITERATIONS, (unsigned long long)packets, (double)elapsed / (double)packets,
           (double)bytes * 8.0 / (double)elapsed, sizeof(struct http_session),
           (unsigned long long)w->stats.txns, (unsigned long long)sink);
    http_worker_fini(w);
    free(w);
    free(s);
    return 0;
}
