#include <arpa/inet.h>

#include "tls_internal.h"

static bool der(struct tls_bytes *in, uint8_t *tag, struct tls_bytes *out)
{
    struct tls_bytes h, length;
    if (!tls_take(in, 2, &h) || (h.p[0] & 31U) == 31U) {
        return false;
    }
    *tag = h.p[0];
    size_t n = h.p[1];
    if (n & 128U) {
        n &= 127U;
        if (n == 0 || n > 3 || !tls_take(in, n, &length) || length.p[0] == 0) {
            return false;
        }
        n = tls_be(length.p, n);
        if (n < 128) {
            return false;
        }
    }
    return tls_take(in, n, out);
}

static bool expect(struct tls_bytes *in, uint8_t tag, struct tls_bytes *out)
{
    uint8_t actual;
    return der(in, &actual, out) && actual == tag;
}

static uint32_t number(const uint8_t *p, size_t n)
{
    uint32_t value = 0;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] < '0' || p[i] > '9') {
            return UINT32_MAX;
        }
        value = value * 10 + p[i] - '0';
    }
    return value;
}

static bool leap(uint32_t y) { return y % 4 == 0 && (y % 100 != 0 || y % 400 == 0); }

static uint32_t leap_days(uint32_t year) { return year / 4 - year / 100 + year / 400; }

static bool date(struct tls_bytes *in, uint64_t *ns)
{
    struct tls_bytes v;
    uint8_t tag;
    if (!der(in, &tag, &v) || !((tag == 0x17 && v.n == 13) || (tag == 0x18 && v.n == 15)) ||
        v.p[v.n - 1] != 'Z') {
        return false;
    }
    size_t width = tag == 0x17 ? 2 : 4;
    uint32_t y = number(v.p, width);
    if (y == UINT32_MAX || (y == 0U && width == 4)) {
        return false;
    }
    if (width == 2) {
        y += y >= 50 ? 1900 : 2000;
    }
    const uint8_t *p = v.p + width;
    uint32_t m = number(p, 2), d = number(p + 2, 2), h = number(p + 4, 2);
    uint32_t min = number(p + 6, 2), sec = number(p + 8, 2);
    static const uint8_t months[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12 || d < 1 || d > months[m - 1] + (unsigned)(m == 2 && leap(y)) || h > 23 ||
        min > 59 || sec > 59) {
        return false;
    }
    uint64_t days = d - 1;
    for (uint32_t i = 1; i < m; ++i) {
        days += months[i - 1] + (unsigned)(i == 2 && leap(y));
    }
    *ns = 0;
    if (y >= 1970) {
        days += (uint64_t)(y - 1970) * 365 + leap_days(y - 1) - leap_days(1969);
        uint64_t seconds = days * 86400 + h * 3600 + min * 60 + sec;
        *ns = seconds > UINT64_MAX / 1000000000U ? UINT64_MAX : seconds * 1000000000U;
    }
    return true;
}

struct text_writer {
    char *out;
    size_t used, max;
    bool cut;
};

static void append(struct text_writer *w, const char *p, size_t n)
{
    if (w->cut || n > w->max - w->used) {
        w->cut = true;
        return;
    }
    memcpy(w->out + w->used, p, n);
    w->used += n;
}

static const char *attribute_name(struct tls_bytes oid)
{
    if (oid.n == 3 && oid.p[0] == 0x55 && oid.p[1] == 4) {
        switch (oid.p[2]) {
        case 3:
            return "CN";
        case 4:
            return "SN";
        case 5:
            return "serialNumber";
        case 6:
            return "C";
        case 7:
            return "L";
        case 8:
            return "ST";
        case 9:
            return "street";
        case 10:
            return "O";
        case 11:
            return "OU";
        case 12:
            return "title";
        case 42:
            return "GN";
        default:
            break;
        }
    }
    static const uint8_t email[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1};
    if (oid.n == sizeof(email) && !memcmp(oid.p, email, sizeof(email))) {
        return "emailAddress";
    }
    return NULL;
}

static bool name(struct tls_bytes in, char *out, size_t max, bool *cut)
{
    struct text_writer w = {.out = out, .max = max};
    while (in.n) {
        struct tls_bytes set, pair, oid, val;
        if (!expect(&in, 0x31, &set) || !set.n) {
            return false;
        }
        if (w.used) {
            append(&w, ",", 1);
        }
        bool multi = false;
        while (set.n) {
            uint8_t tag;
            if (!expect(&set, 0x30, &pair) || !expect(&pair, 0x06, &oid) || !oid.n ||
                !der(&pair, &tag, &val) || pair.n) {
                return false;
            }
            if (multi) {
                append(&w, "+", 1);
            }
            multi = true;
            const char *label = attribute_name(oid);
            if (label) {
                append(&w, label, strlen(label));
            } else {
                append(&w, "OID:", 4);
                for (size_t i = 0; i < oid.n; ++i) {
                    const char hex[] = {tls_hex(oid.p[i] >> 4), tls_hex(oid.p[i])};
                    append(&w, hex, sizeof(hex));
                }
            }
            append(&w, "=", 1);
            for (size_t i = 0; i < val.n; ++i) {
                uint8_t ch = val.p[i];
                if (ch < 0x20 || ch >= 0x7f) {
                    const char escaped[] = {'\\', tls_hex(ch >> 4), tls_hex(ch)};
                    append(&w, escaped, sizeof(escaped));
                } else {
                    if (strchr(",+\"\\<>;=", ch) || (!i && ch == '#') ||
                        (ch == ' ' && (!i || i + 1 == val.n))) {
                        const char escaped[] = {'\\', (char)ch};
                        append(&w, escaped, sizeof(escaped));
                    } else {
                        const char byte = (char)ch;
                        append(&w, &byte, 1);
                    }
                }
            }
        }
    }
    out[w.used] = '\0';
    *cut = w.cut;
    return true;
}

static bool alt_names(struct tls_session *s, struct tls_bytes in)
{
    struct tls_bytes names, val;
    struct tls_cert *cert = &s->record.cert;
    if (!expect(&in, 0x30, &names) || in.n || !names.n) {
        return false;
    }
    while (names.n) {
        uint8_t tag;
        char ip[INET6_ADDRSTRLEN];
        if (!der(&names, &tag, &val)) {
            return false;
        }
        if (tag == 0x87) {
            if ((val.n != 4 && val.n != 16) ||
                inet_ntop(val.n == 4 ? AF_INET : AF_INET6, val.p, ip, sizeof(ip)) == NULL) {
                return false;
            }
            val = (struct tls_bytes){(const uint8_t *)ip, strlen(ip)};
        } else if (tag != 0x81 && tag != 0x82 && tag != 0x86) {
            continue;
        }
        if (cert->san_count == s->limits.san_entries) {
            cert->san_cut = true;
            continue;
        }
        struct tls_text *entry = &cert->san[cert->san_count++];
        entry->len = val.n > s->limits.san_bytes ? s->limits.san_bytes : val.n;
        cert->san_cut |= entry->len < val.n;
        for (size_t i = 0; i < val.n; ++i) {
            if (val.p[i] < 0x20 || val.p[i] >= 0x7f) {
                return false;
            }
        }
        memcpy(entry->data, val.p, entry->len);
    }
    return true;
}

static bool extensions(struct tls_session *s, struct tls_bytes in)
{
    struct tls_bytes all, ext, oid, data;
    bool seen_san = false;
    if (!expect(&in, 0x30, &all) || in.n) {
        return false;
    }
    while (all.n) {
        if (!expect(&all, 0x30, &ext) || !expect(&ext, 0x06, &oid) || !oid.n) {
            return false;
        }
        if (ext.n && ext.p[0] == 0x01 &&
            (!expect(&ext, 0x01, &data) || data.n != 1 || data.p[0] != 0xff)) {
            return false;
        }
        if (!expect(&ext, 0x04, &data) || ext.n) {
            return false;
        }
        static const uint8_t san[] = {0x55, 0x1d, 0x11};
        if (oid.n == sizeof(san) && !memcmp(oid.p, san, sizeof(san))) {
            if (seen_san || !alt_names(s, data)) {
                return false;
            }
            seen_san = true;
        }
    }
    return true;
}

static bool leaf(struct tls_session *s, struct tls_bytes raw)
{
    struct tls_bytes in = raw, outer, tbs, field, issuer, subject, validity, serial;
    struct tls_cert *c = &s->record.cert;
    if (!expect(&in, 0x30, &outer) || in.n || !expect(&outer, 0x30, &tbs) ||
        !expect(&outer, 0x30, NULL) || !expect(&outer, 0x03, &field) || outer.n || field.n < 2 ||
        field.p[0] > 7) {
        return false;
    }
    if (tbs.n && tbs.p[0] == 0xa0 &&
        (!expect(&tbs, 0xa0, &field) || !expect(&field, 0x02, &in) || field.n || in.n != 1 ||
         in.p[0] > 2)) {
        return false;
    }
    if (!expect(&tbs, 0x02, &serial) || !serial.n || serial.p[0] >= 128 ||
        (serial.n > 1 && serial.p[0] == 0 && serial.p[1] < 128) || !expect(&tbs, 0x30, NULL) ||
        !expect(&tbs, 0x30, &issuer) || !expect(&tbs, 0x30, &validity) ||
        !expect(&tbs, 0x30, &subject) || !expect(&tbs, 0x30, NULL)) {
        return false;
    }
    if (!date(&validity, &c->not_before) || !date(&validity, &c->not_after) || validity.n ||
        c->not_before > c->not_after || !name(issuer, c->issuer, s->limits.name, &c->issuer_cut) ||
        !name(subject, c->subject, s->limits.name, &c->subject_cut)) {
        return false;
    }
    if (tbs.n && tbs.p[0] == 0x81 && !expect(&tbs, 0x81, NULL)) {
        return false;
    }
    if (tbs.n && tbs.p[0] == 0x82 && !expect(&tbs, 0x82, NULL)) {
        return false;
    }
    if (tbs.n && (!expect(&tbs, 0xa3, &field) || tbs.n || !extensions(s, field))) {
        return false;
    }
    if (serial.n > 1 && serial.p[0] == 0) {
        (void)tls_take(&serial, 1, NULL);
    }
    const size_t max = s->limits.serial / 2;
    c->serial_cut = serial.n > max;
    tls_hexstr(c->serial, serial.p, c->serial_cut ? max : serial.n);
    tls_sha1_hex(raw.p, raw.n, c->sha1);
    tls_sha256_hex(raw.p, raw.n, c->sha256);
    c->der = raw.p;
    c->der_len = raw.n;
    c->expiry_known = s->now_ns != 0;
    c->expired = c->expiry_known && s->now_ns > c->not_after;
    return true;
}

bool tls_certificate(struct tls_session *s, struct tls_bytes msg)
{
    struct tls_bytes chain, entry, first = {0};
    if (!tls_vec(&msg, 3, &chain) || msg.n) {
        return false;
    }
    unsigned count = 0;
    while (chain.n) {
        if (!tls_vec(&chain, 3, &entry) || !entry.n || ++count > UINT8_MAX) {
            return false;
        }
        if (count == 1) {
            first = entry;
        }
    }
    if (count && !leaf(s, first)) {
        return false;
    }
    s->record.resumed = false;
    s->record.cert.chain_len = (uint8_t)count;
    s->record.cert.present = count != 0;
    return true;
}
