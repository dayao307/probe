/* author : devin_ai */
#include "http2_internal.h"

#include <string.h>

const uint8_t http2_preface[24] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 'a' - 'A') : c; }

static bool iequal(const uint8_t *p, uint32_t n, const char *str)
{
    if (n != strlen(str)) {
        return false;
    }
    for (uint32_t i = 0U; i < n; ++i) {
        if (lower(p[i]) != (uint8_t)str[i]) {
            return false;
        }
    }
    return true;
}

static void trim(const uint8_t **p, uint32_t *n)
{
    while (*n != 0U && (**p == ' ' || **p == '\t')) {
        ++*p;
        --*n;
    }
    while (*n != 0U && ((*p)[*n - 1U] == ' ' || (*p)[*n - 1U] == '\t')) {
        --*n;
    }
}

static bool token(const uint8_t *p, uint32_t n, const char *wanted)
{
    while (n != 0U) {
        const uint8_t *comma = memchr(p, ',', n);
        const uint32_t span = comma == NULL ? n : (uint32_t)(comma - p);
        const uint8_t *name = p;
        uint32_t len = span;
        trim(&name, &len);
        if (iequal(name, len, wanted)) {
            return true;
        }
        if (span == n) {
            break;
        }
        p += span + 1U;
        n -= span + 1U;
    }
    return false;
}

static bool settings_value(struct http2_setting *out, const uint8_t *p, uint32_t n)
{
    uint8_t tuple[6];
    uint32_t bytes = 0U, bits = 0U, acc = 0U;
    for (uint32_t i = 0U; i < n; ++i) {
        const int v = http2_b64(p[i], true);
        if (v < 0) {
            return false;
        }
        acc = (acc << 6U) | (uint32_t)v;
        bits += 6U;
        if (bits >= 8U) {
            bits -= 8U;
            tuple[bytes++] = (uint8_t)(acc >> bits);
            if (bytes == sizeof(tuple)) {
                if (!http2_setting_read(out, tuple)) {
                    return false;
                }
                bytes = 0U;
            }
        }
    }
    return bytes == 0U && bits == 0U;
}

static uint32_t line_len(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 1U; i < n; ++i) {
        if (p[i - 1U] == '\r' && p[i] == '\n') {
            return i - 1U;
        }
    }
    return UINT32_MAX;
}

static bool response_line(const uint8_t *p, uint32_t n)
{
    return n >= 12U && memcmp(p, "HTTP/1.1 ", 9U) == 0 && (n == 12U || p[12] == ' ');
}

bool http2_upgrade_interim(const uint8_t *p, uint32_t n)
{
    const uint32_t first = line_len(p, n);
    return first != UINT32_MAX && response_line(p, first) && p[9] == '1' && p[10] >= '0' &&
           p[10] <= '9' && p[11] >= '0' && p[11] <= '9' && (p[10] != '0' || p[11] != '1');
}

static bool start_line(const uint8_t *p, uint32_t n, struct http2_fields *f, bool response)
{
    if (response) {
        return response_line(p, n) && memcmp(p + 9U, "101", 3U) == 0;
    }
    const uint8_t *sp = memchr(p, ' ', n);
    if (sp == NULL || sp == p) {
        return false;
    }
    const uint32_t method = (uint32_t)(sp - p);
    const uint8_t *uri = sp + 1U;
    const uint8_t *end = memchr(uri, ' ', n - method - 1U);
    if (end == NULL || end == uri || (uint32_t)(p + n - end) != 9U ||
        memcmp(end, " HTTP/1.1", 9U) != 0) {
        return false;
    }
    if (f != NULL) {
        http2_save(f, HTTP_F_METHOD, p, method);
        http2_save(f, HTTP_F_URI, uri, (uint32_t)(end - uri));
    }
    return true;
}

bool http2_upgrade(const uint8_t *p, uint32_t n, struct http2_fields *f,
                   struct http2_setting *settings, uint32_t *body, bool response)
{
    const uint32_t first = line_len(p, n);
    if (first == UINT32_MAX || !start_line(p, first, f, response)) {
        return false;
    }
    p += first + 2U;
    n -= first + 2U;
    bool up = false, conn_up = false, conn_settings = false, has_settings = false, has_len = false;
    uint64_t content = 0U;
    *settings = (struct http2_setting){0};
    for (uint32_t i = 0U; i <= HTTP_MAX_HEADERS; ++i) {
        const uint32_t len = line_len(p, n);
        if (len == UINT32_MAX) {
            return false;
        }
        if (len == 0U) {
            *body = (uint32_t)content;
            return up && conn_up && (response || (conn_settings && has_settings)) &&
                   (f == NULL || !f->bad);
        }
        const uint8_t *sep = memchr(p, ':', len);
        if (sep == NULL || sep == p || (uint32_t)(sep - p) > 256U) {
            return false;
        }
        const uint32_t nn = (uint32_t)(sep - p);
        const uint8_t *value = sep + 1U;
        uint32_t nv = len - nn - 1U;
        trim(&value, &nv);
        if (iequal(p, nn, "upgrade")) {
            up |= token(value, nv, "h2c");
        } else if (iequal(p, nn, "connection")) {
            conn_up |= token(value, nv, "upgrade");
            conn_settings |= token(value, nv, "http2-settings");
        } else if (!response && iequal(p, nn, "http2-settings")) {
            if (has_settings || !settings_value(settings, value, nv)) {
                return false;
            }
            has_settings = true;
        } else if (iequal(p, nn, "transfer-encoding")) {
            return false;
        } else {
            if (iequal(p, nn, "content-length")) {
                uint64_t count;
                if (!http2_decimal(value, nv, &count) || count > PROTO_PARSER_MAX_INPUT ||
                    (has_len && count != content) || (response && count != 0U)) {
                    return false;
                }
                content = count;
                has_len = true;
            }
            if (f != NULL) {
                uint8_t name[256];
                for (uint32_t k = 0U; k < nn; ++k) {
                    name[k] = lower(p[k]);
                }
                http2_field(f, name, nn, value, nv);
            }
        }
        p += len + 2U;
        n -= len + 2U;
    }
    return false;
}

bool http2_probe(const uint8_t *p, uint32_t n)
{
    struct http2_setting unused;
    uint32_t body;
    return p != NULL &&
           ((n >= sizeof(http2_preface) && memcmp(p, http2_preface, sizeof(http2_preface)) == 0) ||
            http2_upgrade(p, RTE_MIN(n, 8192U), NULL, &unused, &body, false));
}
