#ifndef PROBE_PROTO_HTTP_INTERNAL_H
#define PROBE_PROTO_HTTP_INTERNAL_H

#include <stdint.h>

#include "http.h"

enum http_encoding {
    HTTP_ENC_NONE = 0,
    HTTP_ENC_GZIP,
    HTTP_ENC_DEFLATE,
    HTTP_ENC_UNSUPPORTED,
};

enum http_inflate_rc {
    HTTP_INFLATE_OK = 0,
    HTTP_INFLATE_END,
    HTTP_INFLATE_LIMIT,
    HTTP_INFLATE_ERROR,
};

typedef void (*http_inflate_sink)(void *ctx, const uint8_t *data, uint32_t length);

bool http_inflate_pool_init(struct http_worker *worker);
void http_inflate_pool_fini(struct http_worker *worker);
int http_inflate_acquire(struct http_worker *worker, enum http_encoding encoding);
void http_inflate_release(struct http_worker *worker, int slot);
enum http_inflate_rc http_inflate_feed(struct http_worker *worker, int slot, const uint8_t *data,
                                       uint32_t length, http_inflate_sink sink, void *ctx);

#endif
