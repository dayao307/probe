#include "tls_internal.h"

#define HELLO_ITEMS 256U

struct hello_list {
    uint16_t values[HELLO_ITEMS];
    uint16_t count;
};

struct hello {
    struct hello_list cipher, ext, groups, points, signatures;
    struct tls_bytes session_id, sni, alpn;
    uint16_t legacy, version;
    bool psk, retry, supported_versions;
};

static bool grease(uint16_t value)
{
    return (value & 0x0f0fU) == 0x0a0aU && (value >> 8) == (value & 0xffU);
}

static bool list_read(struct hello_list *list, struct tls_bytes data, size_t width)
{
    if (data.n % width || data.n / width > HELLO_ITEMS) {
        return false;
    }
    for (size_t i = 0; i < data.n; i += width) {
        uint16_t value = tls_be(data.p + i, width);
        if (width == 1 || !grease(value)) {
            list->values[list->count++] = value;
        }
    }
    return true;
}

static bool read_names(struct tls_bytes in, struct hello *h)
{
    struct tls_bytes names, type, name;
    if (!tls_vec(&in, 2, &names) || in.n || !names.n) {
        return false;
    }
    while (names.n) {
        if (!tls_take(&names, 1, &type) || !tls_vec(&names, 2, &name) || !name.n) {
            return false;
        }
        if (type.p[0] == 0) {
            if (h->sni.n) {
                return false;
            }
            for (size_t i = 0; i < name.n; ++i) {
                if (name.p[i] <= 0x20 || name.p[i] >= 0x7f) {
                    return false;
                }
            }
            h->sni = name;
        }
    }
    return true;
}

static bool read_alpn(struct tls_bytes in, struct hello *h, bool client)
{
    struct tls_bytes item;
    if (!tls_vec(&in, 2, &h->alpn) || in.n || !h->alpn.n) {
        return false;
    }
    struct tls_bytes entries = h->alpn;
    size_t count = 0;
    while (entries.n) {
        if (!tls_vec(&entries, 1, &item) || !item.n) {
            return false;
        }
        ++count;
    }
    return client || count == 1;
}

static bool read_extension(uint16_t type, struct tls_bytes in, struct hello *h, bool client)
{
    struct tls_bytes v;
    switch (type) {
    case 0:
        return client ? read_names(in, h) : in.n == 0;
    case 10:
        return !client || (tls_vec(&in, 2, &v) && v.n && !in.n && list_read(&h->groups, v, 2));
    case 11:
        return !client || (tls_vec(&in, 1, &v) && v.n && !in.n && list_read(&h->points, v, 1));
    case 13:
        return !client || (tls_vec(&in, 2, &v) && v.n && !in.n && list_read(&h->signatures, v, 2));
    case 16:
        return read_alpn(in, h, client);
    case 41:
        h->psk = !client && in.n == 2;
        return client || h->psk;
    case 43:
        h->supported_versions = true;
        if (!client) {
            if (in.n != 2) {
                return false;
            }
            h->version = tls_be(in.p, 2);
            return !grease(h->version);
        }
        if (!tls_vec(&in, 1, &v) || !v.n || v.n % 2 || in.n) {
            return false;
        }
        for (size_t i = 0; i < v.n; i += 2) {
            uint16_t candidate = tls_be(v.p + i, 2);
            if (!grease(candidate) && candidate > h->version) {
                h->version = candidate;
            }
        }
        return true;
    default:
        return true;
    }
}

static enum proto_parse_status read_hello(struct tls_bytes msg, bool client, struct hello *h)
{
    static const uint8_t retry_random[] = {
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
        0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
        0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    };
    struct tls_bytes fixed, cipher, comp, extensions, code, ext;
    if (!tls_take(&msg, 34, &fixed) || !tls_vec(&msg, 1, &h->session_id) || h->session_id.n > 32) {
        return PROTO_PARSE_REJECT;
    }
    h->legacy = tls_be(fixed.p, 2);
    if (h->legacy < 0x0300 || h->legacy > 0x0303) {
        return PROTO_PARSE_REJECT;
    }
    h->retry = !client && !memcmp(fixed.p + 2, retry_random, sizeof(retry_random));
    if (client ? (!tls_vec(&msg, 2, &cipher) || !cipher.n || cipher.n % 2 ||
                  !tls_vec(&msg, 1, &comp) || !comp.n)
               : (!tls_take(&msg, 2, &cipher) || !tls_take(&msg, 1, &comp) ||
                  grease(tls_be(cipher.p, 2)))) {
        return PROTO_PARSE_REJECT;
    }
    if (!list_read(&h->cipher, cipher, 2)) {
        return PROTO_PARSE_LIMIT;
    }
    if (msg.n) {
        if (!tls_vec(&msg, 2, &extensions) || msg.n) {
            return PROTO_PARSE_REJECT;
        }
        size_t count = 0;
        while (extensions.n) {
            if (++count > HELLO_ITEMS) {
                return PROTO_PARSE_LIMIT;
            }
            if (!tls_take(&extensions, 2, &code) || !tls_vec(&extensions, 2, &ext)) {
                return PROTO_PARSE_REJECT;
            }
            uint16_t type = tls_be(code.p, 2);
            if (grease(type)) {
                continue;
            }
            for (size_t i = 0; i < h->ext.count; ++i) {
                if (h->ext.values[i] == type) {
                    return PROTO_PARSE_REJECT;
                }
            }
            h->ext.values[h->ext.count++] = type;
            if (!read_extension(type, ext, h, client)) {
                return PROTO_PARSE_REJECT;
            }
        }
    }
    if (!h->version) {
        h->version = h->legacy;
    }
    return PROTO_PARSE_OK;
}

static void decimal(char **out, uint16_t number)
{
    char digits[5];
    size_t n = 0;
    do {
        digits[n++] = (char)('0' + number % 10U);
        number /= 10U;
    } while (number);
    while (n) {
        *(*out)++ = digits[--n];
    }
}

static void ja3_list(char **p, const struct hello_list *list)
{
    *(*p)++ = ',';
    for (size_t i = 0; i < list->count; ++i) {
        if (i) {
            *(*p)++ = '-';
        }
        decimal(p, list->values[i]);
    }
}

static void ja3(struct hello *h, bool client, char out[33])
{
    char buf[5 + 4 * (6 * HELLO_ITEMS + 1)], *p = buf;
    decimal(&p, h->legacy);
    ja3_list(&p, &h->cipher);
    ja3_list(&p, &h->ext);
    if (client) {
        ja3_list(&p, &h->groups);
        ja3_list(&p, &h->points);
    }
    tls_md5_hex((const uint8_t *)buf, (size_t)(p - buf), out);
}

static void sort(struct hello_list *list)
{
    for (size_t i = 1; i < list->count; ++i) {
        uint16_t value = list->values[i];
        size_t j = i;
        while (j && list->values[j - 1] > value) {
            list->values[j] = list->values[j - 1];
            --j;
        }
        list->values[j] = value;
    }
}

static void hex_list(char **p, const struct hello_list *list, bool filter)
{
    bool first = true;
    for (size_t i = 0; i < list->count; ++i) {
        uint16_t value = list->values[i];
        if (filter && (value == 0 || value == 16)) {
            continue;
        }
        if (!first) {
            *(*p)++ = ',';
        }
        first = false;
        for (unsigned int shift = 16; shift > 0; shift -= 4) {
            *(*p)++ = tls_hex(value >> (shift - 4));
        }
    }
}

static void ja4_hash(char out[12], const char *buf, size_t len)
{
    char hash[65];
    if (!len) {
        memset(out, '0', 12);
        return;
    }
    tls_sha256_hex((const uint8_t *)buf, len, hash);
    memcpy(out, hash, 12);
}

static bool alnum(uint8_t ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

static void ja4(struct hello *h, char out[37])
{
    const char *version = "00";
    switch (h->version) {
    case 0x0304:
        version = "13";
        break;
    case 0x0303:
        version = "12";
        break;
    case 0x0302:
        version = "11";
        break;
    case 0x0301:
        version = "10";
        break;
    case 0x0300:
        version = "s3";
        break;
    default:
        break;
    }
    unsigned ciphers = h->cipher.count > 99 ? 99 : h->cipher.count;
    unsigned extensions = h->ext.count > 99 ? 99 : h->ext.count;
    out[0] = 't';
    memcpy(out + 1, version, 2);
    out[3] = h->sni.n ? 'd' : 'i';
    out[4] = (char)('0' + ciphers / 10U);
    out[5] = (char)('0' + ciphers % 10U);
    out[6] = (char)('0' + extensions / 10U);
    out[7] = (char)('0' + extensions % 10U);
    out[8] = out[9] = '0';
    struct tls_bytes alpn;
    if (tls_vec(&h->alpn, 1, &alpn) && alpn.n) {
        uint8_t first = alpn.p[0], last = alpn.p[alpn.n - 1];
        out[8] = alnum(first) && alnum(last) ? (char)first : tls_hex(first >> 4);
        out[9] = alnum(first) && alnum(last) ? (char)last : tls_hex(last);
    }
    char buf[10 * HELLO_ITEMS + 1], *p = buf;
    sort(&h->cipher);
    sort(&h->ext);
    hex_list(&p, &h->cipher, false);
    out[10] = '_';
    ja4_hash(out + 11, buf, (size_t)(p - buf));
    p = buf;
    hex_list(&p, &h->ext, true);
    if (h->signatures.count) {
        *p++ = '_';
        hex_list(&p, &h->signatures, false);
    }
    out[23] = '_';
    ja4_hash(out + 24, buf, (size_t)(p - buf));
    out[36] = '\0';
}

static void copy_text(struct tls_text *out, struct tls_bytes value, size_t max, bool *cut)
{
    out->len = value.n > max ? max : value.n;
    memcpy(out->data, value.p, out->len);
    *cut |= value.n > max;
}

static void save_alpn(struct tls_text *alpn, uint8_t *count, bool *cut,
                      const struct tls_limits *limits, struct tls_bytes values)
{
    struct tls_bytes item;
    *count = 0;
    *cut = false;
    while (values.n && tls_vec(&values, 1, &item)) {
        if (*count == limits->alpn_entries) {
            *cut = true;
            break;
        }
        copy_text(&alpn[(*count)++], item, limits->alpn_bytes, cut);
    }
}

static void save_sni(struct tls_text *sni, bool *cut, uint16_t limit, struct tls_bytes value)
{
    sni->len = 0;
    *cut = false;
    if (value.n) {
        copy_text(sni, value, limit, cut);
    }
}

enum proto_parse_status tls_client_hello_metadata(struct tls_bytes msg,
                                                  const struct tls_limits *limits,
                                                  struct tls_text *sni, bool *sni_cut,
                                                  struct tls_text *alpn, uint8_t *alpn_count,
                                                  bool *alpn_cut)
{
    struct hello h = {0};
    enum proto_parse_status status = read_hello(msg, true, &h);
    if (status == PROTO_PARSE_OK) {
        save_sni(sni, sni_cut, limits->sni, h.sni);
        save_alpn(alpn, alpn_count, alpn_cut, limits, h.alpn);
    }
    return status;
}

enum proto_parse_status tls_hello(struct tls_session *s, struct tls_bytes msg, bool client,
                                  bool *retry)
{
    struct hello h = {0};
    enum proto_parse_status status = read_hello(msg, client, &h);
    if (status != PROTO_PARSE_OK) {
        return status;
    }
    struct tls_record *r = &s->record;
    *retry = h.retry;
    if (client) {
        save_sni(&r->sni, &r->sni_cut, s->limits.sni, h.sni);
        save_alpn(r->alpn, &r->alpn_count, &r->alpn_cut, &s->limits, h.alpn);
        ja3(&h, true, r->ja3);
        ja4(&h, r->ja4);
        s->session_id_len = h.session_id.n;
        memcpy(s->session_id, h.session_id.p, h.session_id.n);
    } else if (!h.retry) {
        r->version = h.version;
        r->cipher = h.cipher.values[0];
        r->resumed = h.version >= 0x0304
                         ? h.psk
                         : h.session_id.n && h.session_id.n == s->session_id_len &&
                               !memcmp(h.session_id.p, s->session_id, h.session_id.n);
        if (h.alpn.n) {
            save_alpn(r->alpn, &r->alpn_count, &r->alpn_cut, &s->limits, h.alpn);
        }
        ja3(&h, false, r->ja3s);
    }
    return PROTO_PARSE_OK;
}
