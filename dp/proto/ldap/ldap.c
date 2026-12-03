#include "../auth/auth_internal.h"

#define LDAP_SASL_MECHANISM_MAX 20U

static bool next_tag(struct ber_view *v, uint8_t tag, struct ber_view *value)
{
    struct ber_tlv t;
    if (!ber_next(v, &t) || t.tag != tag) {
        return false;
    }
    *value = t.value;
    return true;
}

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c; }

static unsigned hex(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = lower(c);
    return c >= 'a' && c <= 'f' ? (unsigned)(c - 'a') + 10U : 16U;
}

static void identity(struct auth_session *s, struct auth_txn *t, struct ber_view dn)
{
    uint8_t domain[256], user[256];
    uint32_t dlen = 0U, ulen = 0U, i = 0U;
    bool user_found = false;
    auth_set(s, t, AUTH_SERVICE, dn, false);
    if (memchr(dn.data, '=', dn.len) == NULL) {
        auth_qualified(s, t, dn);
        return;
    }
    while (i < dn.len) {
        while (i < dn.len && dn.data[i] == ' ') {
            ++i;
        }
        const uint32_t start = i;
        while (i < dn.len && dn.data[i] != '=' && dn.data[i] != ',' && dn.data[i] != '+') {
            ++i;
        }
        if (i == dn.len || dn.data[i] != '=') {
            break;
        }
        const uint32_t width = i - start;
        const uint8_t *key = dn.data + start;
        const bool dc = width == 2U && lower(key[0]) == 'd' && lower(key[1]) == 'c';
        const bool account =
            !user_found &&
            ((width == 2U && lower(key[0]) == 'c' && lower(key[1]) == 'n') ||
             (width == 3U && lower(key[0]) == 'u' && lower(key[1]) == 'i' && lower(key[2]) == 'd'));
        ++i;
        if (dc && dlen != 0U) {
            if (dlen < sizeof(domain)) {
                domain[dlen] = '.';
            }
            ++dlen;
        }
        while (i < dn.len && dn.data[i] != ',' && dn.data[i] != '+') {
            uint8_t c = dn.data[i++];
            if (c == '\\' && i < dn.len) {
                c = dn.data[i++];
                if (i < dn.len && hex(c) < 16U && hex(dn.data[i]) < 16U) {
                    c = (uint8_t)(hex(c) * 16U + hex(dn.data[i++]));
                }
            }
            if (dc) {
                if (dlen < sizeof(domain)) {
                    domain[dlen] = c;
                }
                ++dlen;
            }
            if (account) {
                if (ulen < sizeof(user)) {
                    user[ulen] = c;
                }
                ++ulen;
            }
        }
        user_found |= account;
        if (i < dn.len) {
            ++i;
        }
    }
    auth_set(s, t, AUTH_USER, (struct ber_view){user, RTE_MIN(ulen, sizeof(user))}, false);
    auth_set(s, t, AUTH_DOMAIN, (struct ber_view){domain, RTE_MIN(dlen, sizeof(domain))}, false);
    t->cut[AUTH_USER] |= ulen > sizeof(user);
    t->cut[AUTH_DOMAIN] |= dlen > sizeof(domain);
}

bool ldap_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    uint32_t hdr, body;
    if (p == NULL || dir > 1U || ber_header((struct ber_view){p, n}, &hdr, &body) != BER_OK ||
        p[0] != 0x30U) {
        return false;
    }
    struct ber_view v = {p + hdr, RTE_MIN(n - hdr, body)}, id;
    uint32_t mid;
    return next_tag(&v, 2U, &id) && ber_uint(id, &mid) && mid != 0U && v.len > 0U &&
           v.data[0] == (dir == 0U ? 0x60U : 0x61U);
}

bool ldap_message(struct auth_session *s, struct ber_view v, uint8_t dir)
{
    struct ber_view seq, x;
    struct ber_tlv op;
    uint32_t id, number;
    if (!ber_validate(v) || !ber_unwrap(v, 0x30U, &seq) || !next_tag(&seq, 2U, &x) ||
        !ber_uint(x, &id) || !ber_next(&seq, &op)) {
        return false;
    }
    if (op.tag != (dir == 0U ? 0x60U : 0x61U)) {
        return true;
    }
    seq = op.value;
    if (dir == 0U) {
        struct ber_view dn;
        struct ber_tlv method;
        if (id == 0U || !next_tag(&seq, 2U, &x) || !ber_uint(x, &number) ||
            (number != 2U && number != 3U) || !next_tag(&seq, 4U, &dn) ||
            !ber_next(&seq, &method) || seq.len != 0U ||
            (method.tag != 0x80U && method.tag != 0xa3U)) {
            return false;
        }
        struct ber_view mechanism = {0};
        if (method.tag == 0xa3U &&
            (!next_tag(&method.value, 4U, &mechanism) || mechanism.len == 0U ||
             mechanism.len > LDAP_SASL_MECHANISM_MAX ||
             (method.value.len != 0U && !ber_unwrap(method.value, 4U, &x)))) {
            return false;
        }
        for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
            struct auth_txn *t = &s->tx[i];
            if (t->active && t->continuation) {
                if (mechanism.len != 0U && t->state_len == mechanism.len &&
                    memcmp(t->state_token, mechanism.data, mechanism.len) == 0) {
                    t->id = id;
                    t->continuation = false;
                    if (dn.len != 0U) {
                        identity(s, t, dn);
                    }
                    auth_inspect(s, t, dir);
                    return true;
                }
                auth_abandon(s, t);
            }
        }
        struct auth_txn *t = auth_begin(s, id);
        if (mechanism.len != 0U) {
            memcpy(t->state_token, mechanism.data, mechanism.len);
            t->state_len = (uint8_t)mechanism.len;
        }
        identity(s, t, dn);
        auth_inspect(s, t, dir);
        return true;
    }
    if (!next_tag(&seq, 0x0aU, &x) || !ber_uint(x, &number) || !next_tag(&seq, 4U, &x) ||
        !next_tag(&seq, 4U, &x)) {
        return false;
    }
    struct auth_txn *t = auth_find(s, id);
    if (t == NULL) {
        return true;
    }
    if (number == 14U && t->state_len != 0U) {
        t->continuation = true;
        return true;
    }
    const char *reason = "ldap_error";
    switch (number) {
    case 7U:
        reason = "auth_method_not_supported";
        break;
    case 8U:
        reason = "stronger_auth_required";
        break;
    case 13U:
        reason = "confidentiality_required";
        break;
    case 34U:
        reason = "invalid_dn_syntax";
        break;
    case 48U:
        reason = "inappropriate_authentication";
        break;
    case 49U:
        reason = "invalid_credentials";
        break;
    default:
        break;
    }
    auth_finish(s, t, number == 0U ? AUTH_SUCCESS : AUTH_FAILED, number == 0U ? NULL : reason);
    return true;
}
