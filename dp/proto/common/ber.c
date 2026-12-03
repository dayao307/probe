#include "ber.h"

enum ber_status ber_header(struct ber_view v, uint32_t *header, uint32_t *body)
{
    if (v.len < 2U) {
        return BER_MORE;
    }
    if ((v.data[0] & 31U) == 31U || v.data[0] == 0U) {
        return BER_INVALID;
    }
    const uint8_t first = v.data[1];
    if (first < 128U) {
        *header = 2U;
        *body = first;
        return BER_OK;
    }
    const unsigned width = first & 127U;
    if (width == 0U || width > 4U) {
        return BER_INVALID;
    }
    if (v.len < 2U + width) {
        return BER_MORE;
    }
    uint32_t n = 0U;
    for (unsigned i = 0U; i < width; ++i) {
        n = (n << 8U) | v.data[2U + i];
    }
    *header = 2U + width;
    *body = n;
    return BER_OK;
}

bool ber_next(struct ber_view *v, struct ber_tlv *t)
{
    uint32_t header, body;
    if (ber_header(*v, &header, &body) != BER_OK || body > v->len - header) {
        return false;
    }
    *t = (struct ber_tlv){{v->data + header, body}, v->data[0]};
    v->data += header + body;
    v->len -= header + body;
    return true;
}

bool ber_unwrap(struct ber_view v, uint8_t tag, struct ber_view *value)
{
    struct ber_tlv t;
    if (!ber_next(&v, &t) || t.tag != tag || v.len != 0U) {
        return false;
    }
    *value = t.value;
    return true;
}

bool ber_context(struct ber_view v, uint8_t index, uint8_t tag, struct ber_view *value)
{
    struct ber_tlv t;
    while (ber_next(&v, &t)) {
        if (t.tag == (uint8_t)(0xa0U + index)) {
            return ber_unwrap(t.value, tag, value);
        }
    }
    return false;
}

bool ber_uint(struct ber_view v, uint32_t *out)
{
    if (v.len == 0U || v.len > 5U || (v.data[0] & 128U) != 0U || (v.len == 5U && v.data[0] != 0U)) {
        return false;
    }
    uint32_t n = 0U;
    for (unsigned i = 0U; i < v.len; ++i) {
        n = (n << 8U) | v.data[i];
    }
    *out = n;
    return true;
}

bool ber_int32(struct ber_view v, int32_t *out)
{
    if (v.len == 0U || v.len > 4U) {
        return false;
    }
    int64_t n = (v.data[0] & 128U) != 0U ? -1 : 0;
    for (unsigned i = 0U; i < v.len; ++i) {
        n = n * 256 + v.data[i];
    }
    *out = (int32_t)n;
    return true;
}

bool ber_validate(struct ber_view v)
{
    struct ber_view stack[BER_MAX_DEPTH] = {v};
    unsigned depth = 1U;
    uint32_t budget = v.len / 2U;
    while (depth != 0U) {
        struct ber_view *const top = &stack[depth - 1U];
        if (top->len == 0U) {
            --depth;
            continue;
        }
        struct ber_tlv t;
        if (budget == 0U || !ber_next(top, &t)) {
            return false;
        }
        --budget;
        if ((t.tag & 0x20U) != 0U && t.value.len != 0U) {
            if (depth == BER_MAX_DEPTH) {
                return false;
            }
            stack[depth++] = t.value;
        }
    }
    return true;
}
