/* author : devin_ai */
#ifndef PROBE_HTTP2_INTERNAL_H
#define PROBE_HTTP2_INTERNAL_H

#include "http2.h"

/* HPACK 块的语义状态。 / Semantic state for a decoded HPACK block. */
struct http2_fields {
    struct http2_session *s;
    struct http2_stream *stream;
    uint32_t header_bytes;
    uint8_t dir;
    uint8_t pseudo;
    bool ordinary, trailer, bad, interim, limited, encoding_seen;
};

void http2_field(void *ctx, const uint8_t *name, uint32_t name_len, const uint8_t *value,
                 uint32_t value_len);
void http2_save(struct http2_fields *f, enum http_field id, const uint8_t *p, uint32_t n);
void http2_headers(struct http2_fields *f);
void http2_data(struct http2_session *s, struct http2_stream *stream, uint8_t dir, const uint8_t *p,
                uint32_t n);
void http2_body_end(struct http2_session *s, struct http2_stream *stream, unsigned d);
void http2_emit(struct http2_session *s, struct http2_stream *stream, enum http_txn_state reason);
bool http2_equal(const uint8_t *p, uint32_t n, const char *str);
int http2_b64(uint8_t c, bool url);
bool http2_decimal(const uint8_t *p, uint32_t n, uint64_t *v);
bool http2_setting_read(struct http2_setting *s, const uint8_t *p);
bool http2_upgrade_interim(const uint8_t *p, uint32_t n);
bool http2_upgrade(const uint8_t *p, uint32_t n, struct http2_fields *f,
                   struct http2_setting *settings, uint32_t *body, bool response);
bool http2_probe(const uint8_t *data, uint32_t length);
extern const uint8_t http2_preface[24];

#endif
