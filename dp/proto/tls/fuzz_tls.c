#include "tls_internal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct tls_session session;
    tls_session_init(&session, NULL, NULL, NULL, NULL);
    struct proto_parse_ctx ctx = {.session_state = &session};
    const struct tls_parser_entry *entry = &tls_parser_registry[0];
    while (size > 3) {
        uint8_t mode = data[0], dir = mode & 1;
        size_t n = tls_be(data + 1, 2);
        data += 3;
        size -= 3;
        n = n > size ? size : n;
        if (mode & 0x80) {
            session.active = true;
            session.have_server = true;
            session.client_dir = dir ^ 1;
        }
        if (mode & 0x20) {
            for (size_t i = 0; i < n && !session.stopped; ++i) {
                (void)proto_parser_run(entry->parser, &ctx, data + i, 1, dir);
            }
        } else {
            (void)proto_parser_run(entry->parser, &ctx, data, n, dir);
        }
        if (mode & 0x40) {
            entry->gap(&session);
        }
        if (session.stopped) {
            tls_session_init(&session, NULL, NULL, NULL, NULL);
        }
        data += n;
        size -= n;
    }
    tls_session_end(&session, false);
    return 0;
}
