#include <inttypes.h>
#include <stdio.h>
#include <time.h>

#include "tls.h"
#include "tls_test_input.h"

static uint64_t ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static double bench(bool hello)
{
    static const uint8_t appdata[] = {23, 3, 3, 0, 8, 0, 1, 2, 3, 4, 5, 6, 7};
    const uint32_t packets = 100000U;
    const struct proto_parser *parser = tls_parser_registry[0].parser;
    struct tls_session session;
    struct proto_parse_ctx ctx = {.session_state = &session};
    tls_session_init(&session, NULL, NULL, NULL, NULL);
    const uint64_t start = ns();
    for (uint32_t i = 0; i < packets; ++i) {
        if (hello) {
            tls_session_init(&session, NULL, NULL, NULL, NULL);
        }
        enum proto_parse_status result =
            proto_parser_run(parser, &ctx, hello ? client_hello : appdata,
                             hello ? CLIENT_LENGTH : sizeof(appdata), 0);
        if (result != PROTO_PARSE_OK) {
            return 0.0;
        }
    }
    const uint64_t end = ns();
    return start && end > start ? (double)(end - start) / packets : 0.0;
}

int main(void)
{
    double hello = bench(true), opaque = bench(false);
    printf("TLS: ctx=%zu B, ClientHello=%.2f ns/包, opaque=%.2f ns/包\n",
           sizeof(struct tls_session), hello, opaque);
    return !(hello > 0.0 && opaque > 0.0);
}
