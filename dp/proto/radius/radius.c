#include "../auth/auth_internal.h"

#define RADIUS_HEADER 20U
#define RADIUS_MAX 4096U

static bool valid_code(uint8_t code, uint8_t dir)
{
    return dir == 0U ? code == 1U : code == 2U || code == 3U || code == 11U;
}

bool radius_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || n < 4U || dir > 1U || !valid_code(p[0], dir)) {
        return false;
    }
    const uint32_t len = auth_be(p + 2U, 2U);
    return len >= RADIUS_HEADER && len <= RADIUS_MAX;
}

static bool seen_challenge(const struct auth_session *s, uint8_t id, const uint8_t *authenticator)
{
    for (unsigned i = 0U; i < s->radius_challenge_count; ++i) {
        const struct auth_radius_challenge *c = &s->radius_challenges[i];
        if (c->id == id && memcmp(c->authenticator, authenticator, sizeof(c->authenticator)) == 0) {
            return true;
        }
    }
    return false;
}

static void remember_challenge(struct auth_session *s, uint8_t id, const uint8_t *authenticator)
{
    struct auth_radius_challenge *c = &s->radius_challenges[s->radius_challenge_next];
    c->id = id;
    memcpy(c->authenticator, authenticator, sizeof(c->authenticator));
    s->radius_challenge_next = (s->radius_challenge_next + 1U) % AUTH_RADIUS_CHALLENGES;
    if (s->radius_challenge_count < AUTH_RADIUS_CHALLENGES) {
        ++s->radius_challenge_count;
    }
}

bool radius_message(struct auth_session *s, struct ber_view v, uint8_t dir)
{
    if (v.len < RADIUS_HEADER || v.len > RADIUS_MAX || auth_be(v.data + 2U, 2U) != v.len) {
        return false;
    }
    const uint8_t code = v.data[0], id = v.data[1];
    if (!valid_code(code, dir)) {
        return true;
    }
    struct ber_view user = {0}, calling = {0}, ip = {0}, state = {0};
    for (uint32_t i = RADIUS_HEADER; i < v.len;) {
        if (v.len - i < 2U) {
            return false;
        }
        const uint8_t kind = v.data[i], width = v.data[i + 1U];
        if (width < 2U || width > v.len - i) {
            return false;
        }
        const struct ber_view value = {v.data + i + 2U, width - 2U};
        switch (kind) {
        case 1U:
            if (user.data == NULL) {
                user = value;
            }
            break;
        case 8U:
            if (value.len != 4U) {
                return false;
            }
            if (ip.data == NULL) {
                ip = value;
            }
            break;
        case 24U:
            if (state.data == NULL) {
                state = value;
            }
            break;
        case 31U:
            if (calling.data == NULL) {
                calling = value;
            }
            break;
        default:
            break;
        }
        i += width;
    }
    if (dir == 0U) {
        const uint8_t *authenticator = v.data + 4U;
        struct auth_txn *t = NULL;
        for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
            struct auth_txn *candidate = &s->tx[i];
            if (!candidate->active) {
                continue;
            }
            if (candidate->id == id && memcmp(candidate->request_authenticator, authenticator,
                                              sizeof(candidate->request_authenticator)) == 0) {
                return true;
            }
            if (t == NULL && candidate->continuation && state.len != 0U &&
                candidate->state_len == state.len &&
                memcmp(candidate->state_token, state.data, state.len) == 0) {
                t = candidate;
            }
        }
        if (t == NULL) {
            t = auth_begin(s, id);
        } else {
            struct auth_txn *pending = auth_find(s, id);
            if (pending != NULL) {
                auth_abandon(s, pending);
            }
            t->id = id;
            t->continuation = false;
        }
        memcpy(t->request_authenticator, authenticator, sizeof(t->request_authenticator));
        if (user.len != 0U) {
            auth_qualified(s, t, user);
        }
        if (calling.len != 0U) {
            auth_set(s, t, AUTH_CALLING, calling, false);
        }
        auth_inspect(s, t, dir);
        return true;
    }
    if (code == 11U && seen_challenge(s, id, v.data + 4U)) {
        return true;
    }
    struct auth_txn *t = auth_find(s, id);
    if (t == NULL) {
        return true;
    }
    if (code == 11U) {
        if (state.len != 0U) {
            remember_challenge(s, id, v.data + 4U);
            memcpy(t->state_token, state.data, state.len);
            t->state_len = (uint8_t)state.len;
            t->continuation = true;
        }
        return true;
    }
    if (code == 2U && ip.data != NULL && auth_be(ip.data, 4U) < UINT32_MAX - 1U) {
        memcpy(t->framed_ip, ip.data, sizeof(t->framed_ip));
        t->has_ip = true;
    }
    auth_finish(s, t, code == 2U ? AUTH_SUCCESS : AUTH_FAILED, code == 2U ? NULL : "access_reject");
    return true;
}
