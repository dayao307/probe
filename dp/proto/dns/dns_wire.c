#include "dns_wire.h"

#include <arpa/inet.h>
#include <string.h>

#define DNS_POINTER_LIMIT 32U
#define DNS_ELEMENT_LIMIT 4096U

struct text {
    char *out;
    uint16_t length, limit;
    bool truncated;
};

static void append(struct text *text, const char *data, unsigned n)
{
    if (text->truncated || n > (unsigned)(text->limit - text->length)) {
        text->truncated = true;
        return;
    }
    memcpy(text->out + text->length, data, n);
    text->length += n;
    text->out[text->length] = '\0';
}

static void byte_text(struct text *text, uint8_t c, bool name)
{
    if (c >= (name ? 33U : 32U) && c <= 126U && c != '\\' && c != '"' && (!name || c != '.')) {
        char value = (char)c;
        append(text, &value, 1U);
    } else {
        char escape[] = {'\\', (char)('0' + c / 100U), (char)('0' + c / 10U % 10U),
                         (char)('0' + c % 10U)};
        append(text, escape, sizeof(escape));
    }
}

static void number(struct text *text, uint32_t value)
{
    char digits[10];
    unsigned pos = sizeof(digits);
    do {
        digits[--pos] = (char)('0' + value % 10U);
        value /= 10U;
    } while (value != 0U);
    append(text, digits + pos, sizeof(digits) - pos);
}

static uint32_t u32(const uint8_t *p) { return (uint32_t)dns_u16(p) << 16U | dns_u16(p + 2); }

static bool read_name(const uint8_t *data, uint32_t *offset, uint32_t end,
                      struct dns_question *name, bool compression)
{
    uint32_t cursor = *offset;
    unsigned jumps = 0U;
    bool jumped = false;
    name->length = 0U;
    for (unsigned step = 0U; step < DNS_NAME_WIRE_MAX + DNS_POINTER_LIMIT; step++) {
        if (cursor >= end) {
            return false;
        }
        uint8_t n = data[cursor++];
        if ((n & 0xc0U) == 0xc0U) {
            if (!compression || cursor >= end || jumps == DNS_POINTER_LIMIT) {
                return false;
            }
            uint32_t target = (uint32_t)(n & 0x3fU) << 8U | data[cursor];
            if (target < DNS_HEADER_SIZE || target >= cursor - 1U) {
                return false;
            }
            if (!jumped) {
                *offset = cursor + 1U;
                jumped = true;
            }
            end = cursor - 1U;
            cursor = target;
            jumps++;
            continue;
        }
        if (n > 63U || n > end - cursor || (unsigned)name->length + n + 1U > DNS_NAME_WIRE_MAX) {
            return false;
        }
        name->name[name->length++] = n;
        if (n == 0U) {
            if (!jumped) {
                *offset = cursor;
            }
            return true;
        }
        memcpy(name->name + name->length, data + cursor, n);
        name->length += n;
        cursor += n;
    }
    return false;
}

static void name_text(const struct dns_question *name, struct text *text)
{
    for (unsigned i = 0U; i < name->length;) {
        uint8_t n = name->name[i++];
        if (n == 0U) {
            if (i == 1U) {
                append(text, ".", 1U);
            }
            return;
        }
        if (i > 1U) {
            append(text, ".", 1U);
        }
        for (unsigned j = 0U; j < n; j++) {
            byte_text(text, name->name[i++], true);
        }
    }
}

bool dns_name_text(const struct dns_question *name, char *out, uint16_t limit)
{
    struct text text = {.out = out, .limit = limit};
    *out = '\0';
    name_text(name, &text);
    return text.truncated;
}

static void hex_text(struct text *text, const uint8_t *p, uint32_t n)
{
    static const char hex[] = "0123456789abcdef";
    for (uint32_t i = 0U; i < n && !text->truncated; i++) {
        char pair[] = {hex[p[i] >> 4U], hex[p[i] & 15U]};
        append(text, pair, sizeof(pair));
    }
}

static bool domain(struct text *text, const uint8_t *data, uint32_t *pos, uint32_t end,
                   bool compression)
{
    struct dns_question name;
    if (!read_name(data, pos, end, &name, compression)) {
        return false;
    }
    name_text(&name, text);
    return true;
}

static bool char_string(struct text *text, const uint8_t *data, uint32_t *pos, uint32_t end,
                        bool quote)
{
    if (*pos == end) {
        return false;
    }
    uint8_t n = data[(*pos)++];
    if (n > end - *pos) {
        return false;
    }
    if (quote) {
        append(text, "\"", 1U);
    }
    for (unsigned i = 0U; i < n; i++) {
        byte_text(text, data[(*pos)++], false);
    }
    if (quote) {
        append(text, "\"", 1U);
    }
    return true;
}

static bool prefixed_domain(struct text *text, const uint8_t *data, uint32_t pos, uint32_t end,
                            unsigned fields, bool compression)
{
    if (end - pos < 2U * fields) {
        return false;
    }
    for (unsigned i = 0; i < fields; i++, pos += 2U) {
        number(text, dns_u16(data + pos));
        append(text, " ", 1U);
    }
    return domain(text, data, &pos, end, compression) && pos == end;
}

static bool record_data(struct text *text, const uint8_t *data, uint32_t pos, uint32_t end,
                        uint16_t type, char ip[46])
{
    const uint8_t *p = data + pos;
    uint32_t n = end - pos;
    uint16_t previous = 0U;

    switch (type) {
    case 1:
    case 28:
        if (n != (type == 1U ? 4U : 16U) ||
            inet_ntop(type == 1U ? AF_INET : AF_INET6, p, ip, 46U) == NULL) {
            return false;
        }
        append(text, ip, strlen(ip));
        return true;
    case 2:
    case 5:
    case 12:
        return prefixed_domain(text, data, pos, end, 0U, true);
    case 39:
        return prefixed_domain(text, data, pos, end, 0U, false);
    case 15:
    case 18:
    case 21:
    case 36:
        return prefixed_domain(text, data, pos, end, 1U, type == 15U || type == 18U);
    case 33:
        return prefixed_domain(text, data, pos, end, 3U, false);
    case 6:
        if (!domain(text, data, &pos, end, true)) {
            return false;
        }
        append(text, " ", 1U);
        if (!domain(text, data, &pos, end, true) || end - pos != 20U) {
            return false;
        }
        for (unsigned i = 0U; i < 5U; i++, pos += 4U) {
            append(text, " ", 1U);
            number(text, u32(data + pos));
        }
        return true;
    case 13:
        if (!char_string(text, data, &pos, end, true)) {
            return false;
        }
        append(text, " ", 1U);
        return char_string(text, data, &pos, end, true) && pos == end;
    case 16:
    case 99:
        if (n == 0U) {
            return false;
        }
        for (unsigned i = 0U; pos < end && i < UINT16_MAX; i++) {
            if (i != 0U) {
                append(text, " ", 1U);
            }
            if (!char_string(text, data, &pos, end, true)) {
                return false;
            }
        }
        return pos == end;
    case 35:
        if (n < 4U) {
            return false;
        }
        number(text, dns_u16(p));
        append(text, " ", 1U);
        number(text, dns_u16(p + 2));
        pos += 4U;
        for (unsigned i = 0U; i < 3U; i++) {
            append(text, " ", 1U);
            if (!char_string(text, data, &pos, end, true)) {
                return false;
            }
        }
        append(text, " ", 1U);
        return domain(text, data, &pos, end, false) && pos == end;
    case 64:
    case 65:
        if (n < 3U) {
            return false;
        }
        number(text, dns_u16(p));
        append(text, " ", 1U);
        pos += 2U;
        if (!domain(text, data, &pos, end, false)) {
            return false;
        }
        for (unsigned i = 0U; end - pos >= 4U && i < UINT16_MAX / 4U; i++) {
            uint16_t key = dns_u16(data + pos), size = dns_u16(data + pos + 2U);
            pos += 4U;
            if (size > end - pos || (i != 0U && key <= previous)) {
                return false;
            }
            previous = key;
            append(text, " key", 4U);
            number(text, key);
            append(text, "=", 1U);
            hex_text(text, data + pos, size);
            pos += size;
        }
        return pos == end;
    case 43:
    case 59:
        if (n < 5U) {
            return false;
        }
        number(text, dns_u16(p));
        append(text, " ", 1U);
        number(text, p[2]);
        append(text, " ", 1U);
        number(text, p[3]);
        append(text, " ", 1U);
        hex_text(text, p + 4U, n - 4U);
        return true;
    case 44:
    case 52:
    case 53: {
        unsigned fields = type == 44U ? 2U : 3U;
        if (n <= fields) {
            return false;
        }
        for (unsigned i = 0U; i < fields; i++) {
            number(text, p[i]);
            append(text, " ", 1U);
        }
        hex_text(text, p + fields, n - fields);
        return true;
    }
    case 48:
    case 60:
        if (n < 4U) {
            return false;
        }
        number(text, dns_u16(p));
        append(text, " ", 1U);
        number(text, p[2]);
        append(text, " ", 1U);
        number(text, p[3]);
        append(text, " ", 1U);
        hex_text(text, p + 4U, n - 4U);
        return true;
    case 46:
        if (n < 20U) {
            return false;
        }
        number(text, dns_u16(p));
        for (unsigned i = 2U; i < 4U; i++) {
            append(text, " ", 1U);
            number(text, p[i]);
        }
        for (unsigned i = 4U; i < 16U; i += 4U) {
            append(text, " ", 1U);
            number(text, u32(p + i));
        }
        append(text, " ", 1U);
        number(text, dns_u16(p + 16U));
        append(text, " ", 1U);
        pos += 18U;
        if (!domain(text, data, &pos, end, false) || pos == end) {
            return false;
        }
        append(text, " ", 1U);
        hex_text(text, data + pos, end - pos);
        return true;
    case 256:
        if (n < 5U) {
            return false;
        }
        number(text, dns_u16(p));
        append(text, " ", 1U);
        number(text, dns_u16(p + 2));
        append(text, " ", 1U);
        for (uint32_t i = 4U; i < n && !text->truncated; i++) {
            byte_text(text, p[i], false);
        }
        return true;
    case 257:
        if (n < 2U || p[1] == 0U || p[1] > n - 2U) {
            return false;
        }
        number(text, p[0]);
        append(text, " ", 1U);
        for (uint32_t i = 2U; i < n && !text->truncated; i++) {
            if (i == (uint32_t)p[1] + 2U) {
                append(text, " ", 1U);
            }
            byte_text(text, p[i], false);
        }
        return true;
    default:
        append(text, "\\# ", 3U);
        number(text, n);
        append(text, " ", 1U);
        hex_text(text, p, n);
        return true;
    }
}

bool dns_message_read(const uint8_t *data, uint32_t length, const struct dns_config *config,
                      struct dns_message *msg)
{
    if (length < DNS_HEADER_SIZE || length > DNS_MESSAGE_MAX) {
        return false;
    }
    msg->id = dns_u16(data);
    msg->flags = dns_u16(data + 2U);
    msg->rcode = msg->flags & 15U;
    uint16_t qd = dns_u16(data + 4U), an = dns_u16(data + 6U), ns = dns_u16(data + 8U);
    uint16_t ar = dns_u16(data + 10U);
    uint32_t additional_start = (uint32_t)an + ns;
    uint32_t total = additional_start + ar;
    if ((uint32_t)qd + total > DNS_ELEMENT_LIMIT || (msg->flags & 0x0040U) != 0U) {
        return false;
    }
    msg->question.length = 0U;
    msg->question.type = msg->question.class = 0U;
    msg->answer_count = msg->ip_count = 0U;
    msg->answers_truncated = msg->ips_truncated = false;
    uint32_t pos = DNS_HEADER_SIZE;
    for (unsigned i = 0U; i < qd; i++) {
        struct dns_question ignored;
        struct dns_question *q = i == 0U ? &msg->question : &ignored;
        if (!read_name(data, &pos, length, q, true) || length - pos < 4U) {
            return false;
        }
        q->type = dns_u16(data + pos);
        q->class = dns_u16(data + pos + 2U);
        pos += 4U;
    }
    bool edns = false;
    bool update = (msg->flags & 0x7800U) == 0x2800U;
    for (uint32_t i = 0U; i < total; i++) {
        struct dns_question owner;
        if (!read_name(data, &pos, length, &owner, true) || length - pos < 10U) {
            return false;
        }
        uint16_t type = dns_u16(data + pos);
        uint16_t rrclass = dns_u16(data + pos + 2U);
        uint32_t ttl = u32(data + pos + 4U);
        uint16_t rdlength = dns_u16(data + pos + 8U);
        pos += 10U;
        if (rdlength > length - pos) {
            return false;
        }
        uint32_t end = pos + rdlength;
        if (type == 41U) {
            if (edns || i < additional_start || owner.length != 1U) {
                return false;
            }
            edns = true;
            msg->rcode |= (uint16_t)(ttl >> 24U) << 4U;
            for (unsigned j = 0U; end - pos >= 4U && j < UINT16_MAX / 4U; j++) {
                uint16_t size = dns_u16(data + pos + 2U);
                pos += 4U;
                if (size > end - pos) {
                    return false;
                }
                pos += size;
            }
            if (pos != end) {
                return false;
            }
        } else {
            char ignored, ip[46] = {0};
            bool is_answer = i < an && (msg->flags & 0x8000U) != 0U;
            bool keep = is_answer && msg->answer_count < config->answer_limit;
            struct dns_answer *answer = keep ? &msg->answers[msg->answer_count] : NULL;
            struct text text = {.out = keep ? answer->data : &ignored,
                                .limit = keep ? config->rdata_limit : 0U};
            *text.out = '\0';
            bool empty_update = update && i < additional_start && rdlength == 0U &&
                                (rrclass == 254U || rrclass == 255U);
            if (!empty_update && !record_data(&text, data, pos, end, type, ip)) {
                return false;
            }
            if (keep) {
                answer->type = type;
                answer->ttl = ttl;
                msg->answer_count++;
            }
            msg->answers_truncated |= is_answer && (!keep || text.truncated);
            if (is_answer && ip[0] != '\0') {
                if (msg->ip_count < config->ip_limit) {
                    memcpy(msg->ips[msg->ip_count++], ip, sizeof(ip));
                } else {
                    msg->ips_truncated = true;
                }
            }
        }
        pos = end;
    }
    return pos == length;
}

const char *dns_type_text(uint16_t type)
{
    static const char *const names[] = {
        [1] = "A",      [2] = "NS",      [5] = "CNAME",   [6] = "SOA",      [12] = "PTR",
        [13] = "HINFO", [15] = "MX",     [16] = "TXT",    [18] = "AFSDB",   [21] = "RT",
        [28] = "AAAA",  [29] = "LOC",    [33] = "SRV",    [35] = "NAPTR",   [36] = "KX",
        [37] = "CERT",  [39] = "DNAME",  [41] = "OPT",    [43] = "DS",      [44] = "SSHFP",
        [46] = "RRSIG", [47] = "NSEC",   [48] = "DNSKEY", [50] = "NSEC3",   [51] = "NSEC3PARAM",
        [52] = "TLSA",  [53] = "SMIMEA", [59] = "CDS",    [60] = "CDNSKEY", [61] = "OPENPGPKEY",
        [62] = "CSYNC", [63] = "ZONEMD", [64] = "SVCB",   [65] = "HTTPS",   [99] = "SPF",
        [249] = "TKEY", [250] = "TSIG",  [251] = "IXFR",  [252] = "AXFR",   [255] = "ANY",
        [256] = "URI",  [257] = "CAA",
    };
    return type < RTE_DIM(names) ? names[type] : NULL;
}

const char *dns_class_text(uint16_t class)
{
    switch (class) {
    case 1:
        return "IN";
    case 3:
        return "CH";
    case 4:
        return "HS";
    case 254:
        return "NONE";
    case 255:
        return "ANY";
    default:
        return NULL;
    }
}

const char *dns_rcode_text(uint16_t rcode)
{
    static const char *const names[] = {
        "NOERROR",        "FORMERR",        "SERVFAIL",       "NXDOMAIN",        "NOTIMP",
        "REFUSED",        "YXDOMAIN",       "YXRRSET",        "NXRRSET",         "NOTAUTH",
        "NOTZONE",        "DSOTYPENI",      [16] = "BADVERS", [17] = "BADKEY",   [18] = "BADTIME",
        [19] = "BADMODE", [20] = "BADNAME", [21] = "BADALG",  [22] = "BADTRUNC", [23] = "BADCOOKIE",
    };
    return rcode < RTE_DIM(names) ? names[rcode] : NULL;
}
