#ifndef PROBE_BER_H
#define PROBE_BER_H

#include <stdbool.h>
#include <stdint.h>

#define BER_MAX_DEPTH 12U

enum ber_status { BER_OK, BER_MORE, BER_INVALID };
struct ber_view {
    const uint8_t *data;
    uint32_t len;
};
struct ber_tlv {
    struct ber_view value;
    uint8_t tag;
};

enum ber_status ber_header(struct ber_view, uint32_t *header, uint32_t *body);
bool ber_next(struct ber_view *, struct ber_tlv *);
bool ber_unwrap(struct ber_view, uint8_t, struct ber_view *);
bool ber_context(struct ber_view, uint8_t, uint8_t, struct ber_view *);
bool ber_uint(struct ber_view, uint32_t *);
bool ber_int32(struct ber_view, int32_t *);
bool ber_validate(struct ber_view);

#endif
