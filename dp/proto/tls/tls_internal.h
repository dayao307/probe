#ifndef PROBE_TLS_INTERNAL_H
#define PROBE_TLS_INTERNAL_H

#include <stddef.h>
#include <string.h>

#include "tls.h"

struct tls_bytes {
    const uint8_t *p;
    size_t n;
};

static inline bool tls_take(struct tls_bytes *in, size_t n, struct tls_bytes *out)
{
    if (n > in->n) {
        return false;
    }
    if (out != NULL) {
        *out = (struct tls_bytes){in->p, n};
    }
    in->p += n;
    in->n -= n;
    return true;
}

static inline uint32_t tls_be(const uint8_t *p, size_t n)
{
    uint32_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static inline bool tls_vec(struct tls_bytes *in, size_t prefix, struct tls_bytes *out)
{
    struct tls_bytes size;
    return tls_take(in, prefix, &size) && tls_take(in, tls_be(size.p, prefix), out);
}

static inline void tls_stat(_Atomic uint64_t *counter)
{
    atomic_fetch_add_explicit(counter, 1, memory_order_relaxed);
}

static inline char tls_hex(unsigned int n) { return "0123456789abcdef"[n & 15U]; }

static inline void tls_hexstr(char *out, const uint8_t *in, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = tls_hex(in[i] >> 4);
        out[i * 2 + 1] = tls_hex(in[i]);
    }
    out[len * 2] = '\0';
}

void tls_md5_hex(const uint8_t *data, size_t len, char out[33]);
void tls_sha1_hex(const uint8_t *data, size_t len, char out[41]);
void tls_sha256_hex(const uint8_t *data, size_t len, char out[65]);
enum proto_parse_status tls_hello(struct tls_session *s, struct tls_bytes msg, bool client,
                                  bool *retry);
enum proto_parse_status tls_client_hello_metadata(struct tls_bytes msg,
                                                  const struct tls_limits *limits,
                                                  struct tls_text *sni, bool *sni_cut,
                                                  struct tls_text *alpn, uint8_t *alpn_count,
                                                  bool *alpn_cut);
bool tls_certificate(struct tls_session *s, struct tls_bytes msg);

#endif
