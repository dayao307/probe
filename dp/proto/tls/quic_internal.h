/* author : devin_ai */
#ifndef PROBE_QUIC_INTERNAL_H
#define PROBE_QUIC_INTERNAL_H

#include "quic.h"
#include "tls_internal.h"

#define QUIC_V1 1U
#define QUIC_TAG_LEN 16U
#define QUIC_PN_MAX ((UINT64_C(1) << 62) - 1)

void quic_initial_keys(struct tls_bytes dcid, struct quic_keys keys[2]);
bool quic_open(struct quic_worker *worker, const struct quic_keys *keys, struct tls_bytes packet,
               size_t pn_offset, uint64_t expected, uint64_t *pn, struct tls_bytes *plain);
enum proto_parse_status quic_frames(struct quic_session *session, struct tls_bytes plain,
                                    bool client);

#endif
