/* author : devin_ai */
#include "hpack.h"

#include <string.h>

#include "huffman_table.h"

#define STATIC(name, value)                                                                        \
    {                                                                                              \
        (const uint8_t *)(name), sizeof(name) - 1U, (const uint8_t *)(value), sizeof(value) - 1U   \
    }

struct header {
    const uint8_t *name;
    uint32_t name_len;
    const uint8_t *value;
    uint32_t value_len;
};

static const struct header static_table[] = {
    STATIC(":authority", ""),
    STATIC(":method", "GET"),
    STATIC(":method", "POST"),
    STATIC(":path", "/"),
    STATIC(":path", "/index.html"),
    STATIC(":scheme", "http"),
    STATIC(":scheme", "https"),
    STATIC(":status", "200"),
    STATIC(":status", "204"),
    STATIC(":status", "206"),
    STATIC(":status", "304"),
    STATIC(":status", "400"),
    STATIC(":status", "404"),
    STATIC(":status", "500"),
    STATIC("accept-charset", ""),
    STATIC("accept-encoding", "gzip, deflate"),
    STATIC("accept-language", ""),
    STATIC("accept-ranges", ""),
    STATIC("accept", ""),
    STATIC("access-control-allow-origin", ""),
    STATIC("age", ""),
    STATIC("allow", ""),
    STATIC("authorization", ""),
    STATIC("cache-control", ""),
    STATIC("content-disposition", ""),
    STATIC("content-encoding", ""),
    STATIC("content-language", ""),
    STATIC("content-length", ""),
    STATIC("content-location", ""),
    STATIC("content-range", ""),
    STATIC("content-type", ""),
    STATIC("cookie", ""),
    STATIC("date", ""),
    STATIC("etag", ""),
    STATIC("expect", ""),
    STATIC("expires", ""),
    STATIC("from", ""),
    STATIC("host", ""),
    STATIC("if-match", ""),
    STATIC("if-modified-since", ""),
    STATIC("if-none-match", ""),
    STATIC("if-range", ""),
    STATIC("if-unmodified-since", ""),
    STATIC("last-modified", ""),
    STATIC("link", ""),
    STATIC("location", ""),
    STATIC("max-forwards", ""),
    STATIC("proxy-authenticate", ""),
    STATIC("proxy-authorization", ""),
    STATIC("range", ""),
    STATIC("referer", ""),
    STATIC("refresh", ""),
    STATIC("retry-after", ""),
    STATIC("server", ""),
    STATIC("set-cookie", ""),
    STATIC("strict-transport-security", ""),
    STATIC("transfer-encoding", ""),
    STATIC("user-agent", ""),
    STATIC("vary", ""),
    STATIC("via", ""),
    STATIC("www-authenticate", ""),
};

struct cursor {
    const uint8_t *p;
    uint32_t left;
};

static bool integer(struct cursor *c, uint8_t mask, uint32_t *value)
{
    if (c->left == 0U) {
        return false;
    }
    *value = *c->p++ & mask;
    --c->left;
    if (*value < mask) {
        return true;
    }
    for (unsigned shift = 0U; shift < 32U && c->left != 0U; shift += 7U) {
        const uint8_t b = *c->p++;
        --c->left;
        const uint32_t digit = b & 0x7fU;
        if (digit > ((UINT32_MAX - *value) >> shift)) {
            return false;
        }
        *value += digit << shift;
        if ((b & 0x80U) == 0U) {
            return true;
        }
    }
    return false;
}

static bool huffman(const uint8_t *data, uint32_t n, uint8_t *out, uint32_t *length)
{
    int16_t branch = 0;
    uint32_t pending = 0U;
    bool ones = true;
    *length = 0U;
    for (uint32_t i = 0U; i < n; ++i) {
        for (unsigned j = 8U; j != 0U; --j) {
            const unsigned bit = (data[i] >> (j - 1U)) & 1U;
            branch = huffman_tree[branch][bit];
            ++pending;
            ones &= bit != 0U;
            if (branch < 0) {
                const unsigned symbol = (unsigned)(-branch - 1);
                if (symbol == 256U) {
                    return false;
                }
                if (*length < HPACK_CAPTURE_CAP) {
                    out[*length] = (uint8_t)symbol;
                }
                ++*length;
                branch = 0;
                pending = 0U;
                ones = true;
            }
        }
    }
    return pending <= 7U && ones;
}

static bool string(struct cursor *c, uint8_t *scratch, const uint8_t **out, uint32_t *length)
{
    if (c->left == 0U) {
        return false;
    }
    const bool coded = (*c->p & 0x80U) != 0U;
    uint32_t n;
    if (!integer(c, 0x7fU, &n) || n > c->left) {
        return false;
    }
    const uint8_t *data = c->p;
    c->p += n;
    c->left -= n;
    if (!coded) {
        *out = data;
        *length = n;
        return true;
    }
    *out = scratch;
    return huffman(data, n, scratch, length);
}

static uint16_t read16(const uint8_t *p) { return (uint16_t)(p[0] | (uint16_t)p[1] << 8U); }

static void write16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8U);
}

static bool indexed(const struct hpack *h, uint32_t i, struct header *out)
{
    const uint32_t count = sizeof(static_table) / sizeof(static_table[0]);
    if (i == 0U) {
        return false;
    }
    if (i <= count) {
        *out = static_table[i - 1U];
        return true;
    }
    for (uint32_t off = h->used, entry = count + 1U; off != 0U; ++entry) {
        const uint32_t size = read16(h->table + off - 2U);
        off -= size;
        if (i == entry) {
            const uint8_t *p = h->table + off;
            const uint16_t name = read16(p);
            *out = (struct header){p + 4U, name, p + 4U + name, read16(p + 2U)};
            return true;
        }
    }
    return false;
}

static void evict(struct hpack *h, uint32_t fit)
{
    uint16_t off = 0U;
    while (h->used - (uint32_t)off > fit) {
        const uint8_t *p = h->table + off;
        off += (uint16_t)(32U + read16(p) + read16(p + 2U));
    }
    h->used -= off;
    if (off != 0U && h->used != 0U) {
        memmove(h->table, h->table + off, h->used);
    }
}

static void insert(struct hpack *h, const struct header *v, uint8_t *name_copy)
{
    const uint32_t size = 32U + v->name_len + v->value_len;
    if (size > h->limit) {
        h->used = 0U;
        return;
    }
    memmove(name_copy, v->name, v->name_len);
    evict(h, h->limit - size);
    uint8_t *p = h->table + h->used;
    write16(p, (uint16_t)v->name_len);
    write16(p + 2U, (uint16_t)v->value_len);
    memcpy(p + 4U, name_copy, v->name_len);
    memcpy(p + 4U + v->name_len, v->value, v->value_len);
    write16(p + size - 2U, (uint16_t)size);
    h->used += (uint16_t)size;
}

void hpack_init(struct hpack *h)
{
    h->allowed = HPACK_DEFAULT_SIZE;
    h->limit = HPACK_DEFAULT_SIZE;
    h->required_min = UINT32_MAX;
    h->used = 0U;
}

void hpack_allow(struct hpack *h, uint32_t allowed)
{
    if (allowed < h->limit && allowed < h->required_min) {
        h->required_min = allowed;
    }
    h->allowed = allowed;
}

bool hpack_decode(struct hpack *h, const uint8_t *data, uint32_t length, hpack_field_fn field,
                  void *ctx)
{
    if (length > HPACK_BLOCK_CAP) {
        return false;
    }
    struct cursor c = {data, length};
    uint8_t name[HPACK_CAPTURE_CAP], value[HPACK_CAPTURE_CAP];
    bool starting = true;
    for (uint32_t updates = 0U; c.left != 0U;) {
        const uint8_t byte = *c.p;
        uint32_t i;
        struct header v;
        if ((byte & 0xe0U) == 0x20U) {
            if (!starting || ++updates > 2U || !integer(&c, 0x1fU, &i) || i > h->allowed ||
                i > HPACK_TABLE_CAP || i > h->required_min) {
                return false;
            }
            h->limit = i;
            h->required_min = UINT32_MAX;
            evict(h, i);
            continue;
        }
        starting = false;
        if (h->required_min != UINT32_MAX) {
            return false;
        }
        if ((byte & 0x80U) != 0U) {
            if (!integer(&c, 0x7fU, &i) || !indexed(h, i, &v)) {
                return false;
            }
            field(ctx, v.name, v.name_len, v.value, v.value_len);
            continue;
        }
        const bool incremental = (byte & 0x40U) != 0U;
        if (!integer(&c, incremental ? 0x3fU : 0x0fU, &i) ||
            (i != 0U ? !indexed(h, i, &v) : !string(&c, name, &v.name, &v.name_len)) ||
            !string(&c, value, &v.value, &v.value_len)) {
            return false;
        }
        field(ctx, v.name, v.name_len, v.value, v.value_len);
        if (incremental) {
            insert(h, &v, name);
        }
    }
    return h->required_min == UINT32_MAX;
}
