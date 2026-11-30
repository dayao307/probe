/* author : devin_ai */
#include <stdio.h>
#include <time.h>

#include "quic.h"
#include "quic_rfc9001.h"

static uint64_t ns(void)
{
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) == 0
               ? (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec
               : 0;
}

int main(void)
{
    struct quic_worker *worker = quic_worker_create();
    if (!worker) {
        return 1;
    }
    const uint32_t packets = 100000;
    struct quic_session session;
    struct proto_parse_ctx ctx = {.session_state = &session};
    const uint64_t start = ns();
    bool ok = true;
    for (uint32_t i = 0; i < packets && ok; ++i) {
        quic_session_init(&session, worker, NULL, NULL, NULL, NULL);
        ok = proto_parser_run(quic_parser_registry[0].parser, &ctx, rfc9001_client,
                              sizeof(rfc9001_client), PKT_DIR_C2S) == PROTO_PARSE_OK;
    }
    const uint64_t end = ns();
    quic_worker_destroy(worker);
    if (!ok || !start || end <= start) {
        return 1;
    }
    printf("QUIC: session=%zu B, client Initial=%.2f ns/packet\n", sizeof(session),
           (double)(end - start) / packets);
    return 0;
}
