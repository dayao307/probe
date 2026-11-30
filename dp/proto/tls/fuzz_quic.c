/* author : devin_ai */
#include "quic_internal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct quic_session session;
    static struct quic_worker *worker;
    if (!worker) {
        worker = quic_worker_create();
    }
    if (!worker || size > QUIC_DATAGRAM_MAX) {
        return 0;
    }
    const struct quic_parser_entry *entry = &quic_parser_registry[0];
    struct proto_parse_ctx ctx = {.session_state = &session};
    quic_session_init(&session, worker, NULL, NULL, NULL, NULL);
    (void)entry->probe(data, size);
    (void)proto_parser_run(entry->parser, &ctx, data, size, PKT_DIR_C2S);
    quic_session_end(&session, false);

    quic_session_init(&session, worker, NULL, NULL, NULL, NULL);
    (void)quic_frames(&session, (struct tls_bytes){data, size}, true);
    (void)quic_frames(&session, (struct tls_bytes){data, size}, false);
    return 0;
}
