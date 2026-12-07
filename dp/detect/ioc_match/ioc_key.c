/* author : devin_ai */
#include <string.h>

#include <rte_byteorder.h>

#include "http.h"
#include "ioc_key.h"

static uint8_t ascii_lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
}

static bool domain_label(const uint8_t *data, uint32_t len, uint8_t *out)
{
    if (len == 0U || len > 63U || data[0] == '-' || data[len - 1U] == '-') {
        return false;
    }
    for (uint32_t i = 0U; i < len; i++) {
        const uint8_t c = ascii_lower(data[i]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
            return false;
        }
        out[i] = c;
    }
    return true;
}

static bool normalize_domain(const uint8_t *data, uint32_t len, struct ioc_normalized *out)
{
    if (len > IOC_DOMAIN_MAX + 1U) {
        return false;
    }
    if (data[len - 1U] == '.') {
        len--;
    }
    if (len == 0U || len > IOC_DOMAIN_MAX || data[0] == '.') {
        return false;
    }
    uint32_t size = 0U;
    uint8_t labels = 0U;
    for (uint32_t end = len; end > 0U;) {
        if (labels == RTE_DIM(out->label_end)) {
            return false;
        }
        uint32_t start = end;
        while (start > 0U && data[start - 1U] != '.') {
            start--;
        }
        if (labels != 0U) {
            out->data[size++] = '.';
        }
        if (!domain_label(data + start, end - start, out->data + size)) {
            return false;
        }
        size += end - start;
        out->label_end[labels++] = (uint8_t)size;
        end = start == 0U ? 0U : start - 1U;
    }
    out->length = (uint16_t)size;
    out->labels = labels;
    return true;
}

static bool ascii_equal(const uint8_t *input, const char *literal, uint32_t len)
{
    for (uint32_t i = 0U; i < len; i++) {
        if (ascii_lower(input[i]) != (uint8_t)literal[i]) {
            return false;
        }
    }
    return true;
}

static bool normalize_authority(const uint8_t *data, uint32_t len, bool tls, uint8_t *out,
                                uint32_t *written)
{
    uint32_t host_end = 0U;
    uint32_t size = 0U;
    while (host_end < len && data[host_end] != ':') {
        host_end++;
    }
    uint32_t host_len = host_end;
    if (host_len != 0U && data[host_len - 1U] == '.') {
        host_len--;
    }
    if (host_len == 0U || host_len > IOC_DOMAIN_MAX || data[host_len - 1U] == '.') {
        return false;
    }
    for (uint32_t start = 0U; start < host_len;) {
        uint32_t end = start;
        while (end < host_len && data[end] != '.') {
            end++;
        }
        if (!domain_label(data + start, end - start, out + start)) {
            return false;
        }
        if (end < host_len) {
            out[end] = '.';
        }
        start = end + 1U;
    }
    size = host_len;
    if (host_end < len) {
        const uint32_t digits = len - host_end - 1U;
        if (digits == 0U || digits > 5U) {
            return false;
        }
        uint32_t port = 0U;
        for (uint32_t i = host_end + 1U; i < len; i++) {
            if (data[i] < '0' || data[i] > '9') {
                return false;
            }
            port = port * 10U + (uint32_t)(data[i] - '0');
        }
        if (port == 0U || port > UINT16_MAX) {
            return false;
        }
        if (port != (tls ? 443U : 80U)) {
            uint32_t start = host_end + 1U;
            while (start < len && data[start] == '0') {
                start++;
            }
            out[size++] = ':';
            memcpy(out + size, data + start, len - start);
            size += len - start;
        }
    }
    *written = size;
    return true;
}

static bool normalize_url(const uint8_t *data, uint32_t len, struct ioc_normalized *out)
{
    const bool tls = len >= 8U && ascii_equal(data, "https://", 8U);
    if (len > IOC_URL_MAX || (!tls && (len < 7U || !ascii_equal(data, "http://", 7U)))) {
        return false;
    }
    const uint32_t scheme = tls ? 8U : 7U;
    uint32_t end = scheme;
    for (uint32_t i = scheme; i < len; i++) {
        if (data[i] <= ' ' || data[i] == 0x7fU) {
            return false;
        }
    }
    while (end < len && data[end] != '/' && data[end] != '?' && data[end] != '#') {
        end++;
    }
    uint32_t authority;
    if (!normalize_authority(data + scheme, end - scheme, tls, out->data + scheme, &authority)) {
        return false;
    }
    memcpy(out->data, tls ? "https://" : "http://", scheme);
    const uint32_t start = scheme + authority;
    struct http_uri_norm norm;
    if (!http_uri_normalize(data, len, out->data + start, IOC_URL_MAX - start, &norm) ||
        (norm.flags & HTTP_URI_F_TRUNCATED) != 0U) {
        return false;
    }
    out->length = (uint16_t)(start + norm.length);
    return true;
}

static int hex_value(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = ascii_lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

bool ioc_normalize(const struct ioc_key *key, struct ioc_normalized *out)
{
    if (key == NULL || key->data == NULL || key->length == 0U) {
        return false;
    }
    uint16_t size;
    switch (key->kind) {
    case IOC_DOMAIN:
    case IOC_DOMAIN_SUFFIX:
        return normalize_domain(key->data, key->length, out);
    case IOC_URL:
        return normalize_url(key->data, key->length, out);
    case IOC_FILE_MD5:
    case IOC_TLS_JA3:
        size = 16U;
        break;
    case IOC_FILE_SHA1:
    case IOC_CERT_SHA1:
        size = 20U;
        break;
    case IOC_FILE_SHA256:
    case IOC_CERT_SHA256:
        size = 32U;
        break;
    default:
        return false;
    }
    if (key->length != 2U * size) {
        return false;
    }
    for (uint16_t i = 0U; i < size; i++) {
        const int hi = hex_value(key->data[2U * i]);
        const int lo = hex_value(key->data[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out->data[i] = (uint8_t)((hi << 4) | lo);
    }
    out->length = size;
    return true;
}

/* XXH64（seed=0），按公开格式规格实现。 XXH64 per the public format specification. */
#define PRIME1 UINT64_C(11400714785074694791)
#define PRIME2 UINT64_C(14029467366897019727)
#define PRIME3 UINT64_C(1609587929392839161)
#define PRIME4 UINT64_C(9650029242287828579)
#define PRIME5 UINT64_C(2870177450012600261)

static uint64_t rotate(uint64_t value, unsigned int shift)
{
    return (value << shift) | (value >> (64U - shift));
}

static uint64_t load64(const uint8_t *data)
{
    rte_le64_t word;
    memcpy(&word, data, sizeof(word));
    return rte_le_to_cpu_64(word);
}

static uint64_t xxh_round(uint64_t acc, uint64_t word)
{
    return rotate(acc + word * PRIME2, 31U) * PRIME1;
}

uint64_t ioc_xxh64(const uint8_t *data, uint16_t length)
{
    uint64_t acc = PRIME5;
    uint32_t i = 0U;
    if (length >= 32U) {
        uint64_t v[] = {PRIME1 + PRIME2, PRIME2, 0U, 0U - PRIME1};
        for (; i + 32U <= length; i += 32U) {
            for (uint32_t lane = 0U; lane < 4U; lane++) {
                v[lane] = xxh_round(v[lane], load64(data + i + 8U * lane));
            }
        }
        acc = rotate(v[0], 1U) + rotate(v[1], 7U) + rotate(v[2], 12U) + rotate(v[3], 18U);
        for (uint32_t lane = 0U; lane < 4U; lane++) {
            acc = (acc ^ xxh_round(0U, v[lane])) * PRIME1 + PRIME4;
        }
    }
    acc += length;
    for (; i + 8U <= length; i += 8U) {
        acc = rotate(acc ^ xxh_round(0U, load64(data + i)), 27U) * PRIME1 + PRIME4;
    }
    if (i + 4U <= length) {
        rte_le32_t word;
        memcpy(&word, data + i, sizeof(word));
        acc = rotate(acc ^ (rte_le_to_cpu_32(word) * PRIME1), 23U) * PRIME2 + PRIME3;
        i += 4U;
    }
    for (; i < length; i++) {
        acc = rotate(acc ^ (data[i] * PRIME5), 11U) * PRIME1;
    }
    acc = (acc ^ (acc >> 33U)) * PRIME2;
    acc = (acc ^ (acc >> 29U)) * PRIME3;
    return acc ^ (acc >> 32U);
}
