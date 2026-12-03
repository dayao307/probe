/* author : devin_ai */
#ifndef PROBE_HTTP2_HPACK_H
#define PROBE_HTTP2_HPACK_H

#include <stdbool.h>
#include <stdint.h>

#define HPACK_TABLE_CAP 4096U
#define HPACK_CAPTURE_CAP 4096U
#define HPACK_DEFAULT_SIZE 4096U
#define HPACK_BLOCK_CAP 16384U

/* 单方向压缩状态。 / Compression state for one direction. */
struct hpack {
    uint32_t allowed;
    uint32_t limit;
    uint32_t required_min;
    uint16_t used;
    uint8_t table[HPACK_TABLE_CAP];
};

/* 长度可大于已保留前缀。 / Lengths can exceed the captured prefix. */
typedef void (*hpack_field_fn)(void *ctx, const uint8_t *name, uint32_t name_len,
                               const uint8_t *value, uint32_t value_len);

void hpack_init(struct hpack *h);
void hpack_allow(struct hpack *h, uint32_t allowed);
bool hpack_decode(struct hpack *h, const uint8_t *data, uint32_t length, hpack_field_fn field,
                  void *ctx);

#endif
