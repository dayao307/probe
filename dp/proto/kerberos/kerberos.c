#include "../auth/auth_internal.h"

enum { KRB_AS_REQ = 10, KRB_AS_REP, KRB_TGS_REQ, KRB_TGS_REP, KRB_ERROR = 30 };

static bool integer(struct ber_view seq, uint8_t field, uint32_t *number)
{
    struct ber_view v;
    return ber_context(seq, field, 2U, &v) && ber_uint(v, number);
}

static bool message_type(uint8_t type, uint8_t dir)
{
    return dir == 0U ? type == KRB_AS_REQ || type == KRB_TGS_REQ
                     : type == KRB_AS_REP || type == KRB_TGS_REP || type == KRB_ERROR;
}

bool kerberos_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || n == 0U || dir > 1U) {
        return false;
    }
    if (p[0] == 0U) {
        if (n < 5U || auth_be(p, 4U) == 0U || auth_be(p, 4U) > AUTH_FRAME_MAX - 4U) {
            return false;
        }
        p += 4U;
    }
    return (*p & 0xe0U) == 0x60U && message_type(*p & 31U, dir);
}

struct principal {
    uint8_t bytes[512];
    uint16_t len;
    bool cut;
};

static bool principal(struct ber_view seq, uint8_t index, struct principal *out)
{
    struct principal value = {0};
    struct ber_view pr, names, encoded_type;
    int32_t type;
    if (!ber_context(seq, index, 0x30U, &pr) || !ber_context(pr, 0U, 2U, &encoded_type) ||
        !ber_int32(encoded_type, &type) || !ber_context(pr, 1U, 0x30U, &names) || names.len == 0U) {
        return false;
    }
    struct ber_tlv component;
    bool first = true;
    while (names.len != 0U) {
        if (!ber_next(&names, &component) || component.tag != 0x1bU || component.value.len == 0U) {
            return false;
        }
        if (!first && value.len < sizeof(value.bytes)) {
            value.bytes[value.len++] = '/';
        }
        first = false;
        const uint32_t copied = RTE_MIN(component.value.len, sizeof(value.bytes) - value.len);
        memcpy(value.bytes + value.len, component.value.data, copied);
        value.len += (uint16_t)copied;
        value.cut |= copied != component.value.len;
    }
    *out = value;
    return true;
}

static void name(struct auth_session *s, struct auth_txn *t, enum auth_field field,
                 const struct principal *p)
{
    if (p->len != 0U) {
        auth_set(s, t, field, (struct ber_view){p->bytes, p->len}, false);
        t->cut[field] |= p->cut;
    }
}

static const char *etype(int32_t type)
{
    switch (type) {
    case 1U:
        return "des-cbc-crc";
    case 3U:
        return "des-cbc-md5";
    case 16U:
        return "des3-cbc-sha1-kd";
    case 17U:
        return "aes128-cts-hmac-sha1-96";
    case 18U:
        return "aes256-cts-hmac-sha1-96";
    case 19U:
        return "aes128-cts-hmac-sha256-128";
    case 20U:
        return "aes256-cts-hmac-sha384-192";
    case 23U:
        return "rc4-hmac";
    case 24U:
        return "rc4-hmac-exp";
    case 25U:
        return "camellia128-cts-cmac";
    case 26U:
        return "camellia256-cts-cmac";
    default:
        return NULL;
    }
}

static void encryption(struct auth_session *s, struct auth_txn *t, int32_t type)
{
    const char *text = etype(type);
    uint8_t digits[11];
    unsigned at = sizeof(digits);
    if (text != NULL) {
        auth_set(s, t, AUTH_ETYPE, (struct ber_view){(const uint8_t *)text, strlen(text)}, false);
        return;
    }
    uint32_t magnitude = (uint32_t)(type < 0 ? -(int64_t)type : type);
    do {
        digits[--at] = (uint8_t)('0' + magnitude % 10U);
        magnitude /= 10U;
    } while (magnitude != 0U);
    if (type < 0) {
        digits[--at] = '-';
    }
    auth_set(s, t, AUTH_ETYPE, (struct ber_view){digits + at, sizeof(digits) - at}, false);
}

static const char *krb_error(uint32_t error)
{
    switch (error) {
    case 6U:
        return "client_principal_unknown";
    case 7U:
        return "server_principal_unknown";
    case 12U:
        return "policy";
    case 14U:
        return "etype_not_supported";
    case 18U:
        return "client_revoked";
    case 23U:
        return "key_expired";
    case 24U:
        return "preauth_failed";
    case 25U:
        return "preauth_required";
    case 37U:
        return "clock_skew";
    default:
        return "kerberos_error";
    }
}

static struct auth_txn *match(struct auth_session *s, uint8_t type, const struct principal *client)
{
    struct auth_txn *first = NULL, *same = NULL;
    for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
        struct auth_txn *t = &s->tx[i];
        if (!t->active || (type != KRB_ERROR && t->id != (uint64_t)(type - 1U))) {
            continue;
        }
        if (first == NULL || first->order > t->order) {
            first = t;
        }
        if (client->len != 0U && client->len >= t->len[AUTH_USER] && t->len[AUTH_USER] != 0U &&
            (t->cut[AUTH_USER] || client->len == t->len[AUTH_USER]) &&
            memcmp(client->bytes, t->user, t->len[AUTH_USER]) == 0 &&
            (same == NULL || same->order > t->order)) {
            same = t;
        }
    }
    return same != NULL ? same : first;
}

void kerberos_skip_reply(struct auth_session *s, uint8_t tag)
{
    const uint8_t type = tag & 31U;
    if ((tag & 0xe0U) == 0x60U && message_type(type, 1U)) {
        const struct principal unknown = {0};
        struct auth_txn *t = match(s, type, &unknown);
        if (t != NULL) {
            auth_abandon(s, t);
        }
    }
}

bool kerberos_message(struct auth_session *s, struct ber_view wire, uint8_t dir)
{
    if (wire.len == 0U || (wire.data[0] & 0xe0U) != 0x60U) {
        return false;
    }
    const uint8_t type = wire.data[0] & 31U;
    if (!message_type(type, dir)) {
        return true;
    }
    struct ber_view outer, seq, realm;
    uint32_t pv, mt;
    if (!ber_validate(wire) || !ber_unwrap(wire, wire.data[0], &outer) ||
        !ber_unwrap(outer, 0x30U, &seq) || !integer(seq, dir == 0U ? 1U : 0U, &pv) || pv != 5U ||
        !integer(seq, dir == 0U ? 2U : 1U, &mt) || mt != type) {
        return false;
    }
    struct principal client = {0}, service = {0};
    int32_t et = 0;
    if (dir == 0U) {
        struct ber_view body, list;
        struct ber_tlv first;
        uint32_t nonce;
        if (!ber_context(seq, 4U, 0x30U, &body) || !ber_context(body, 2U, 0x1bU, &realm) ||
            !integer(body, 7U, &nonce) || !ber_context(body, 8U, 0x30U, &list) ||
            !ber_next(&list, &first) || first.tag != 2U || !ber_int32(first.value, &et)) {
            return false;
        }
        if (!principal(body, 1U, &client) && type == KRB_AS_REQ) {
            return false;
        }
        (void)principal(body, 3U, &service);
        if (!s->tcp) {
            for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
                const struct auth_txn *t = &s->tx[i];
                if (t->active && t->id == type && t->nonce == nonce) {
                    return true;
                }
            }
        }
        struct auth_txn *t = auth_begin(s, type);
        t->nonce = nonce;
        name(s, t, AUTH_USER, &client);
        name(s, t, AUTH_SERVICE, &service);
        auth_set(s, t, AUTH_DOMAIN, realm, false);
        encryption(s, t, et);
        auth_inspect(s, t, dir);
        return true;
    }
    uint32_t error = 0U;
    if (type == KRB_ERROR) {
        if (!integer(seq, 6U, &error)) {
            return false;
        }
        (void)principal(seq, 8U, &client);
        (void)principal(seq, 10U, &service);
        if (!ber_context(seq, 7U, 0x1bU, &realm)) {
            realm = (struct ber_view){0};
        }
    } else {
        struct ber_view ticket, encrypted, encoded_type;
        uint32_t version;
        if (!ber_context(seq, 3U, 0x1bU, &realm) || !principal(seq, 4U, &client) ||
            !ber_context(seq, 5U, 0x61U, &ticket) || !ber_unwrap(ticket, 0x30U, &ticket) ||
            !integer(ticket, 0U, &version) || version != 5U || !principal(ticket, 2U, &service) ||
            !ber_context(ticket, 3U, 0x30U, &encrypted) ||
            !ber_context(encrypted, 0U, 2U, &encoded_type) || !ber_int32(encoded_type, &et)) {
            return false;
        }
    }
    struct auth_txn *t = match(s, type, &client);
    if (t != NULL) {
        name(s, t, AUTH_USER, &client);
        name(s, t, AUTH_SERVICE, &service);
        if (realm.len != 0U) {
            auth_set(s, t, AUTH_DOMAIN, realm, false);
        }
        if (type != KRB_ERROR) {
            encryption(s, t, et);
        }
        auth_inspect(s, t, dir);
        auth_finish(s, t, type == KRB_ERROR ? AUTH_FAILED : AUTH_SUCCESS,
                    type == KRB_ERROR ? krb_error(error) : NULL);
    }
    return true;
}
