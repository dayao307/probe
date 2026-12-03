#include "../auth/auth_internal.h"

#define SMB_HDR 64U
#define SMB_SESSION_SETUP 1U
#define SMB_SESSION_FLAG_IS_GUEST 1U
#define SMB_MORE_PROCESSING UINT32_C(0xc0000016)

static bool signature(struct ber_view v)
{
    return v.len >= 12U && memcmp(v.data, "NTLMSSP\0", 8U) == 0;
}

static bool session_setup(struct ber_view v, uint8_t dir)
{
    return v.len >= SMB_HDR && memcmp(v.data, "\xfeSMB", 4U) == 0 &&
           auth_le(v.data + 4U, 2U) == SMB_HDR && auth_le(v.data + 12U, 2U) == SMB_SESSION_SETUP &&
           (v.data[16] & 1U) == dir;
}

static struct ber_view ntlm_token(struct ber_view v)
{
    if (signature(v)) {
        return v;
    }
    if (ber_validate(v)) {
        struct ber_view stack[BER_MAX_DEPTH] = {v};
        unsigned depth = 1U;
        uint32_t budget = v.len / 2U;
        while (depth != 0U) {
            struct ber_view *top = &stack[depth - 1U];
            if (top->len == 0U) {
                --depth;
                continue;
            }
            struct ber_tlv t;
            if (budget == 0U || !ber_next(top, &t)) {
                break;
            }
            --budget;
            if (t.tag == 4U && signature(t.value)) {
                return t.value;
            }
            if ((t.tag & 0x20U) != 0U && depth < BER_MAX_DEPTH) {
                stack[depth++] = t.value;
            }
        }
    }
    return (struct ber_view){0};
}

static bool identity_buffer(struct ber_view v, unsigned field, struct ber_view *out)
{
    const uint32_t len = (uint32_t)auth_le(v.data + field, 2U);
    const uint32_t off = (uint32_t)auth_le(v.data + field + 4U, 4U);
    if (len == 0U) {
        *out = (struct ber_view){0};
        return true;
    }
    if (off < 64U || off > v.len || len > v.len - off) {
        return false;
    }
    *out = (struct ber_view){v.data + off, len};
    return true;
}

static struct ber_view security_buffer(struct ber_view v)
{
    if (v.len < SMB_HDR + 24U || auth_le(v.data + SMB_HDR, 2U) != 25U) {
        return (struct ber_view){0};
    }
    const uint32_t off = (uint32_t)auth_le(v.data + SMB_HDR + 12U, 2U);
    const uint32_t len = (uint32_t)auth_le(v.data + SMB_HDR + 14U, 2U);
    if (off < SMB_HDR + 24U || off > v.len || len > v.len - off) {
        return (struct ber_view){0};
    }
    return (struct ber_view){v.data + off, len};
}

bool ntlm_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || n < 4U || dir != 0U || p[0] != 0U || auth_be(p + 1U, 3U) != n - 4U ||
        n > AUTH_FRAME_MAX) {
        return false;
    }
    const struct ber_view v = {p + 4U, n - 4U};
    return session_setup(v, dir) && ntlm_token(security_buffer(v)).len != 0U;
}

bool ntlm_message(struct auth_session *s, struct ber_view v, uint8_t dir)
{
    if (!session_setup(v, dir)) {
        return true;
    }
    const uint32_t next = (uint32_t)auth_le(v.data + 20U, 4U);
    if (next != 0U) {
        if (next < SMB_HDR || next > v.len || (next & 7U) != 0U) {
            return false;
        }
        v.len = next;
    }
    const uint64_t mid = auth_le(v.data + 24U, 8U);
    if (dir != 0U) {
        struct auth_txn *t = auth_find(s, mid);
        const uint32_t status = (uint32_t)auth_le(v.data + 8U, 4U);
        if (t != NULL && status != SMB_MORE_PROCESSING && status != 0x103U) {
            if (status == 0U) {
                if (v.len < SMB_HDR + 8U || auth_le(v.data + SMB_HDR, 2U) != 9U) {
                    return false;
                }
                const bool guest =
                    (auth_le(v.data + SMB_HDR + 2U, 2U) & SMB_SESSION_FLAG_IS_GUEST) != 0U;
                auth_finish(s, t, guest ? AUTH_FAILED : AUTH_SUCCESS,
                            guest ? "guest_fallback" : NULL);
                return true;
            }
            const char *reason = status == 0xc000006dU   ? "logon_failure"
                                 : status == 0xc0000072U ? "account_disabled"
                                 : status == 0xc0000234U ? "account_locked_out"
                                 : status == 0xc0000022U ? "access_denied"
                                                         : "smb_session_setup_error";
            auth_finish(s, t, AUTH_FAILED, reason);
        }
        return true;
    }
    const struct ber_view sec = security_buffer(v);
    if (sec.data == NULL) {
        return false;
    }
    const struct ber_view tok = ntlm_token(sec);
    if (tok.len == 0U || auth_le(tok.data + 8U, 4U) != 3U) {
        return true;
    }
    struct ber_view user, domain;
    if (tok.len < 64U || !identity_buffer(tok, 36U, &user) || !identity_buffer(tok, 28U, &domain)) {
        return false;
    }
    const bool wide = (tok.data[60U] & 1U) != 0U;
    if (wide && ((user.len | domain.len) & 1U) != 0U) {
        return false;
    }
    struct auth_txn *t = auth_begin(s, mid);
    auth_set(s, t, AUTH_USER, user, wide);
    auth_set(s, t, AUTH_DOMAIN, domain, wide);
    auth_inspect(s, t, dir);
    return true;
}
