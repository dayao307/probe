/* IMAP4rev1 命令/应答状态机（RFC 3501、RFC 7888 LITERAL+、RFC 4959 SASL-IR）。author : devin_ai */

#include "mail_int.h"

#include <string.h>

enum imap_cmd { IMAP_LOGIN, IMAP_AUTH, IMAP_STARTTLS, IMAP_FETCH };
enum imap_lit { LIT_SKIP, LIT_LOGIN_USER };

static char upper(char c) { return c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c; }

static bool prefix_ci(const char *p, uint32_t n, const char *word)
{
    const uint32_t w = (uint32_t)strlen(word);
    return n >= w && mail_word_eq(p, w, word);
}

/* 行尾 "{n}" 或 "{n+}" 字面量长度；返回 '{' 位置，无字面量返回 UINT32_MAX。 */
static uint32_t trailing_literal(const char *line, uint32_t length, uint64_t *size)
{
    if (length < 3U || line[length - 1U] != '}') {
        return UINT32_MAX;
    }
    uint32_t i = length - 1U;
    if (line[i - 1U] == '+') {
        i--;
    }
    uint64_t v = 0U, mul = 1U;
    uint32_t digits = 0U;
    while (i > 0U && line[i - 1U] >= '0' && line[i - 1U] <= '9' && digits < 12U) {
        v += (uint64_t)(line[i - 1U] - '0') * mul;
        mul *= 10U;
        digits++;
        i--;
    }
    if (digits == 0U || i == 0U || line[i - 1U] != '{') {
        return UINT32_MAX;
    }
    *size = v;
    return i - 1U;
}

static uint64_t rfc822_size(const char *line, uint32_t length)
{
    static const char key[] = "RFC822.SIZE ";
    const uint32_t k = sizeof(key) - 1U;
    for (uint32_t i = 0U; i + k < length; i++) {
        if (mail_word_eq(line + i, k, key)) {
            uint64_t v = 0U;
            for (uint32_t j = i + k;
                 j < length && j < i + k + 12U && line[j] >= '0' && line[j] <= '9'; j++) {
                v = v * 10U + (uint64_t)(line[j] - '0');
            }
            return v;
        }
    }
    return 0U;
}

/* 取 '{' 之前的 FETCH 数据项名，例如 BODY[HEADER.FIELDS (FROM)]。 */
static uint32_t item_before(const char *line, uint32_t lb, const char **item)
{
    uint32_t e = lb;
    if (e > 0U && line[e - 1U] == '~') {
        e--; /* RFC 3516 literal8 */
    }
    while (e > 0U && line[e - 1U] == ' ') {
        e--;
    }
    uint32_t b = e, depth = 0U;
    while (b > 0U) {
        const char c = line[b - 1U];
        if (c == ']') {
            depth++;
        } else if (c == '[' && depth != 0U) {
            depth--;
        } else if ((c == ' ' || c == '(') && depth == 0U) {
            break;
        }
        b--;
    }
    *item = line + b;
    return e - b;
}

/* 无 tag 的 FETCH 应答按顺序属于最早未完成的 FETCH 命令。 */
static const struct mail_cmd *oldest_fetch(const struct mail_session *s)
{
    for (unsigned i = 0U; i < s->cmd_count; i++) {
        if (s->cmd[i].type == IMAP_FETCH) {
            return &s->cmd[i];
        }
    }
    return NULL;
}

static void server_literal(struct mail_session *s, const char *line, uint32_t lb, uint64_t n,
                           uint64_t tsc)
{
    const char *item = "";
    const uint32_t len = s->in_fetch ? item_before(line, lb, &item) : 0U;
    const bool full = prefix_ci(item, len, "BODY[]") || prefix_ci(item, len, "BINARY[]") ||
                      mail_word_eq(item, len, "RFC822");
    const bool header =
        prefix_ci(item, len, "BODY[HEADER") || mail_word_eq(item, len, "RFC822.HEADER");
    int idx = MAIL_NO_TXN;
    if (s->in_fetch && (full || header)) {
        if (s->cur < 0 || !s->txn[s->cur].active) {
            const struct mail_cmd *f = oldest_fetch(s);
            s->cur = (int8_t)mail_txn_new(s, f != NULL ? f->tsc : tsc);
            s->txn[s->cur].cmd_id = f != NULL ? f->id : 0U;
        }
        idx = s->cur;
        const uint64_t size = rfc822_size(line, lb);
        if (size != 0U) {
            s->txn[idx].size = size;
        }
        if (full && s->txn[idx].size == 0U) {
            s->txn[idx].size = n;
        }
    }
    if (!s->in_fetch) {
        s->server_cont = true;
    }
    mail_content_begin(s, 1U, idx, MAIL_MODE_COUNT, n);
    if (!full) {
        s->dir[1].mime_enabled = false;
    }
}

static void fetch_end(struct mail_session *s)
{
    s->in_fetch = false;
    if (s->cur >= 0 && s->txn[s->cur].active) {
        s->txn[s->cur].body_done = true;
    }
    s->cur = MAIL_NO_TXN;
}

static void tagged(struct mail_session *s, const char *line, uint32_t length, uint32_t tag_len,
                   uint64_t tsc)
{
    struct mail_cmd c;
    if (!mail_cmd_take_tag(s, line, tag_len, &c)) {
        return;
    }
    const char *status = line + tag_len;
    const uint32_t slen = mail_trim(&status, length - tag_len);
    const bool ok = prefix_ci(status, slen, "OK");
    switch (c.type) {
    case IMAP_LOGIN:
    case IMAP_AUTH:
        mail_auth_finish(s, ok, status, slen, tsc);
        break;
    case IMAP_STARTTLS:
        if (ok) {
            mail_starttls(s, status, slen, tsc);
        }
        break;
    default:
        if (s->in_fetch) {
            fetch_end(s);
        }
        for (unsigned i = 0U; i < MAIL_TXN_MAX; i++) {
            if (s->txn[i].active && s->txn[i].cmd_id == c.id) {
                mail_txn_emit(s, (int)i, s->txn[i].body_done ? MAIL_COMPLETE : MAIL_INCOMPLETE,
                              status, slen, tsc);
            }
        }
        break;
    }
}

static void server_line(struct mail_session *s, const char *line, uint32_t length, uint64_t tsc)
{
    uint64_t n = 0U;
    const uint32_t lb = trailing_literal(line, length, &n);
    if (s->in_fetch || s->server_cont) {
        /* 字面量之后的同一应答续行。 */
        s->server_cont = false;
        if (s->in_fetch && s->cur >= 0 && s->txn[s->cur].active) {
            const uint64_t size = rfc822_size(line, lb == UINT32_MAX ? length : lb);
            if (size != 0U) {
                s->txn[s->cur].size = size;
            }
        }
        if (lb != UINT32_MAX) {
            server_literal(s, line, lb, n, tsc);
        } else if (s->in_fetch) {
            fetch_end(s);
        }
        return;
    }
    mail_inspect(s, 1U, MAIL_BUF_RESPONSE, line, length);
    if (length >= 1U && line[0] == '+') {
        if (s->client_lit_wait) {
            s->client_lit_wait = false;
            mail_content_begin(s, 0U, MAIL_NO_TXN, MAIL_MODE_COUNT, s->client_lit);
            return;
        }
        s->auth.awaiting = s->auth.active && s->auth.mech != MAIL_SASL_NONE;
        return;
    }
    uint32_t pos = 0U;
    const char *tag, *num, *kind;
    const uint32_t tag_len = mail_token(line, length, &pos, &tag);
    if (tag_len == 0U) {
        return;
    }
    if (tag_len == 1U && tag[0] == '*') {
        s->greeted = true;
        (void)mail_token(line, length, &pos, &num);
        const uint32_t klen = mail_token(line, length, &pos, &kind);
        if (mail_word_eq(kind, klen, "FETCH")) {
            s->in_fetch = true;
            s->cur = MAIL_NO_TXN;
            if (lb != UINT32_MAX) {
                server_literal(s, line, lb, n, tsc);
            } else {
                fetch_end(s);
            }
        } else if (lb != UINT32_MAX) {
            server_literal(s, line, lb, n, tsc);
        }
        return;
    }
    if (s->client_lit_wait && tag_len == s->lit_tag_len && memcmp(tag, s->lit_tag, tag_len) == 0) {
        /* 服务器拒绝了带同步字面量的命令，客户端不会发送字面量。 */
        s->client_lit_wait = false;
        s->lit_kind = LIT_SKIP;
    }
    tagged(s, line, length, tag_len, tsc);
}

static void login_user(struct mail_session *s, const char *line, uint32_t length, uint32_t pos)
{
    while (pos < length && line[pos] == ' ') {
        pos++;
    }
    if (pos >= length) {
        return;
    }
    if (line[pos] == '{') {
        s->lit_kind = LIT_LOGIN_USER;
    } else if (line[pos] == '"') {
        char user[MAIL_USER_MAX];
        uint32_t o = 0U;
        for (uint32_t i = pos + 1U; i < length && line[i] != '"' && o < sizeof(user); i++) {
            if (line[i] == '\\' && i + 1U < length) {
                i++;
            }
            user[o++] = line[i];
        }
        mail_auth_user(s, user, o);
    } else {
        const char *atom;
        const uint32_t n = mail_token(line, length, &pos, &atom);
        mail_auth_user(s, atom, n);
    }
}

static void client_line(struct mail_session *s, const char *line, uint32_t length, uint64_t tsc)
{
    uint64_t n = 0U;
    const uint32_t lb = trailing_literal(line, length, &n);
    if (s->client_cont) {
        s->client_cont = false;
    } else if (s->auth.active && s->auth.awaiting) {
        s->auth.awaiting = false;
        if (!(length == 1U && line[0] == '*')) {
            mail_auth_sasl(s, line, length);
        }
        return;
    } else {
        uint32_t pos = 0U;
        const char *tag, *cmd;
        const uint32_t tag_len = mail_token(line, length, &pos, &tag);
        uint32_t clen = mail_token(line, length, &pos, &cmd);
        if (mail_word_eq(cmd, clen, "UID")) {
            clen = mail_token(line, length, &pos, &cmd);
        }
        const bool login = mail_word_eq(cmd, clen, "LOGIN");
        const bool auth = mail_word_eq(cmd, clen, "AUTHENTICATE");
        if (!login && !auth) {
            mail_inspect(s, 0U, MAIL_BUF_COMMAND, line, length);
        }
        if (tag_len == 0U || tag_len > MAIL_TAG_MAX) {
            return;
        }
        memcpy(s->lit_tag, tag, tag_len);
        s->lit_tag_len = (uint8_t)tag_len;
        s->lit_kind = LIT_SKIP;
        if (login) {
            mail_auth_begin(s, MAIL_SASL_NONE, tsc);
            login_user(s, line, length, pos);
            mail_cmd_push(s, IMAP_LOGIN, MAIL_NO_TXN, tag, tag_len, tsc);
        } else if (auth) {
            const char *mech, *init;
            const uint32_t mlen = mail_token(line, length, &pos, &mech);
            const uint32_t ilen = mail_token(line, length, &pos, &init);
            mail_auth_begin(s, mail_sasl_mech(mech, mlen), tsc);
            if (ilen != 0U) {
                mail_auth_sasl(s, init, ilen);
            }
            mail_cmd_push(s, IMAP_AUTH, MAIL_NO_TXN, tag, tag_len, tsc);
        } else if (mail_word_eq(cmd, clen, "STARTTLS")) {
            mail_cmd_push(s, IMAP_STARTTLS, MAIL_NO_TXN, tag, tag_len, tsc);
        } else if (mail_word_eq(cmd, clen, "FETCH")) {
            mail_cmd_push(s, IMAP_FETCH, MAIL_NO_TXN, tag, tag_len, tsc);
        }
    }
    if (lb != UINT32_MAX) {
        if (line[length - 2U] == '+') {
            mail_content_begin(s, 0U, MAIL_NO_TXN, MAIL_MODE_COUNT, n);
        } else {
            /* 同步字面量：等待服务器 "+" 续行许可后才发送（RFC 3501 7.5）。 */
            s->client_lit_wait = true;
            s->client_lit = n;
        }
    }
}

static void imap_line(struct mail_session *s, uint8_t dir, const char *line, uint32_t length,
                      bool overflow, uint64_t tsc)
{
    (void)overflow;
    if (dir == 0U) {
        client_line(s, line, length, tsc);
    } else {
        server_line(s, line, length, tsc);
    }
}

static void imap_content_end(struct mail_session *s, uint8_t dir, int idx, uint8_t mode,
                             uint64_t tsc)
{
    (void)idx;
    (void)mode;
    (void)tsc;
    if (dir == 0U) {
        if (s->lit_kind == LIT_LOGIN_USER) {
            mail_auth_user(s, s->dir[0].line, s->dir[0].len);
        }
        s->lit_kind = LIT_SKIP;
        s->client_cont = true;
    } else if (!s->in_fetch) {
        s->server_cont = true;
    }
}

static void imap_gap(struct mail_session *s, uint8_t dir)
{
    if (dir == 0U) {
        s->client_cont = false;
        s->client_lit_wait = false;
        s->auth.awaiting = false;
    } else {
        s->server_cont = false;
        if (s->in_fetch) {
            fetch_end(s);
        }
    }
}

const struct mail_proto_ops mail_imap_ops = {
    .line = imap_line,
    .content_end = imap_content_end,
    .gap = imap_gap,
};

bool mail_imap_probe(const uint8_t *data, uint32_t length, uint8_t dir)
{
    const char *p = (const char *)data;
    if (data == NULL || length < 4U) {
        return false;
    }
    if (dir != 0U) {
        return prefix_ci(p, length, "* OK") || prefix_ci(p, length, "* PREAUTH");
    }
    uint32_t pos = 0U;
    const char *tag, *cmd;
    const uint32_t tlen = mail_token(p, length, &pos, &tag);
    const uint32_t clen = mail_token(p, length, &pos, &cmd);
    char word[16];
    uint32_t n = 0U;
    for (; n < clen && n < sizeof(word) && cmd[n] != '\r' && cmd[n] != '\n'; n++) {
        word[n] = upper(cmd[n]);
    }
    return tlen != 0U && tlen <= MAIL_TAG_MAX &&
           (mail_word_eq(word, n, "CAPABILITY") || mail_word_eq(word, n, "LOGIN") ||
            mail_word_eq(word, n, "STARTTLS") || mail_word_eq(word, n, "AUTHENTICATE"));
}
