/* author : devin_ai */
#define _POSIX_C_SOURCE 200809L
#include "http2_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <time.h>

static uint64_t time_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static void emit(void *ctx, const struct http2_txn *t)
{
    uint64_t *sum = ctx;
    *sum += t->http.status + t->http.field[HTTP_F_HOST].length;
}

int main(void)
{
    static const uint8_t settings[9] = {0U, 0U, 0U, 4U};
    static const uint8_t response[10] = {0U, 0U, 1U, 1U, 5U, 0U, 0U, 0U, 1U, 0x88U};
    static const uint8_t request[] = {0U,   0U,   17U,  1U,   5U,   0U,   0U,   0U,   1U,
                                      0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5,
                                      0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    struct http2_session s;
    uint64_t sum = 0U;
    const struct http2_config cfg = {.emit = emit, .arg = &sum};
    const uint32_t count = 250000U;
    const uint64_t start = time_ns();
    for (uint32_t i = 0U; i < count; ++i) {
        http2_init(&s, &cfg, 1U);
        (void)http2_parse(&s, http2_preface, sizeof(http2_preface), 0U, 0U);
        (void)http2_parse(&s, settings, sizeof(settings), 0U, 1U);
        (void)http2_parse(&s, settings, sizeof(settings), 1U, 1U);
        (void)http2_parse(&s, request, sizeof(request), 0U, 2U);
        (void)http2_parse(&s, response, sizeof(response), 1U, 3U);
    }
    const double ns = (double)(time_ns() - start) / (5.0 * count);
    printf("HTTP/2: context=%zu B, %.1f ns/packet, checksum=%" PRIu64 "\n", sizeof(s), ns, sum);
    return sum == (uint64_t)count * 215U ? 0 : 1;
}
