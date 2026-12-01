/* SMTP 命令/应答状态机（RFC 5321、RFC 3030 BDAT、RFC 4954 AUTH、RFC 3207 STARTTLS）。
 * author : devin_ai */

#include "mail_int.h"

#include <string.h>

enum smtp_cmd {
    SMTP_HELO,
    SMTP_MAIL,
    SMTP_RCPT,
    SMTP_DATA,
    SMTP_DOT,
    SMTP_BDAT,
    SMTP_AUTH,
    SMTP_STARTTLS,
    SMTP_RSET,
    SMTP_OTHER,
};

static bool prefix_ci(const char *data, uint32_t length, const char *word)
{
    const uint32_t n = (uint32_t)strlen(word);
    return length >= n && mail_word_eq(data, n, word);
}

static int ensure_txn(struct mail_session *s, uint64_t tsc)
{
    if (s->cur < 0 || !s->txn[s->cur].active) {
        s->cur = (int8_t)mail_txn_new(s, tsc);
    }
    return s->cur;
}

static bool parse_u64(const char *p, uint32_t n, uint64_t *out)
{
    uint64_t v = 0U;
    if (n == 0U || n > 12U) {
        return false;
    }
    for (uint32_t i = 0U; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        v = v * 10U + (uint64_t)(p[i] - '0');
    }
    *out = v;
    return true;
}

static void client_line(struct mail_session *s, const char *line, uint32_t length, uint64_t tsc)
{
    if (s->auth.active && s->auth.awaiting) {
        /* SASL 续行，不推送检测缓冲区以免泄露口令。 */
        s->auth.awaiting = false;
        if (!(length == 1U && line[0] == '*')) {
            mail_auth_sasl(s, line, length);
        }
        mail_cmd_push(s, SMTP_AUTH, MAIL_NO_TXN, NULL, 0U, tsc);
        return;
    }
    uint32_t pos = 0U;
    const char *verb;
    const uint32_t vlen = mail_token(line, length, &pos, &verb);
    const char *args = line + pos;
    const uint32_t alen = length - pos;
    if (!mail_word_eq(verb, vlen, "AUTH")) {
        mail_inspect(s, 0U, MAIL_BUF_COMMAND, line, length);
    }
    if (mail_word_eq(verb, vlen, "HELO") || mail_word_eq(verb, vlen, "EHLO") ||
        mail_word_eq(verb, vlen, "LHLO")) {
        mail_cmd_push(s, SMTP_HELO, MAIL_NO_TXN, NULL, 0U, tsc);
    } else if (mail_word_eq(verb, vlen, "MAIL")) {
        if (s->cur >= 0 && s->txn[s->cur].active && !s->txn[s->cur].started) {
            mail_txn_emit(s, s->cur, MAIL_INCOMPLETE, NULL, 0U, tsc);
        }
        s->cur = (int8_t)mail_txn_new(s, tsc);
        const char *a = args;
        const uint32_t n = mail_trim(&a, alen);
        if (prefix_ci(a, n, "FROM:")) {
            const char *addr;
            const uint32_t m = mail_angle_addr(a + 5, n - 5U, &addr);
            mail_txn_set(s, s->cur, MAIL_F_FROM, addr, m);
            if (m == 0U) {
                /* 空逆向路径 <> 交由信头 From 填充。 */
                s->txn[s->cur].set[MAIL_F_FROM] = false;
            }
        }
        mail_cmd_push(s, SMTP_MAIL, s->cur, NULL, 0U, tsc);
    } else if (mail_word_eq(verb, vlen, "RCPT")) {
        const int idx = ensure_txn(s, tsc);
        const char *a = args;
        const uint32_t n = mail_trim(&a, alen);
        if (prefix_ci(a, n, "TO:")) {
            const char *addr;
            const uint32_t m = mail_angle_addr(a + 3, n - 3U, &addr);
            mail_txn_addr(s, idx, false, addr, m);
            s->txn[idx].to_env = true;
        }
        if (!mail_cmd_repeat(s, SMTP_RCPT, (int8_t)idx)) {
            mail_cmd_push(s, SMTP_RCPT, (int8_t)idx, NULL, 0U, tsc);
        }
    } else if (mail_word_eq(verb, vlen, "DATA")) {
        const int idx = ensure_txn(s, tsc);
        s->txn[idx].start_tsc = tsc;
        mail_cmd_push(s, SMTP_DATA, (int8_t)idx, NULL, 0U, tsc);
        mail_content_begin(s, 0U, idx, MAIL_MODE_DOT, 0U);
    } else if (mail_word_eq(verb, vlen, "BDAT")) {
        const char *num, *last;
        const uint32_t nlen = mail_token(line, length, &pos, &num);
        const uint32_t llen = mail_token(line, length, &pos, &last);
        uint64_t size;
        if (!parse_u64(num, nlen, &size)) {
            return;
        }
        const int idx = ensure_txn(s, tsc);
        struct mail_txn *t = &s->txn[idx];
        if (!t->started) {
            t->start_tsc = tsc;
        }
        t->size += size;
        const bool is_last = mail_word_eq(last, llen, "LAST");
        if (mail_cmd_push(s, SMTP_BDAT, (int8_t)idx, NULL, 0U, tsc)) {
            s->cmd[s->cmd_count - 1U].flag = is_last;
        }
        if (is_last) {
            t->body_done = true;
        }
        if (size != 0U) {
            mail_content_begin(s, 0U, idx, MAIL_MODE_COUNT, size);
        } else {
            t->started = true;
        }
        if (is_last) {
            s->cur = MAIL_NO_TXN;
        }
    } else if (mail_word_eq(verb, vlen, "AUTH")) {
        const char *mech, *init;
        const uint32_t mlen = mail_token(line, length, &pos, &mech);
        const uint32_t ilen = mail_token(line, length, &pos, &init);
        mail_auth_begin(s, mail_sasl_mech(mech, mlen), tsc);
        if (ilen != 0U) {
            mail_auth_sasl(s, init, ilen);
        }
        mail_cmd_push(s, SMTP_AUTH, MAIL_NO_TXN, NULL, 0U, tsc);
    } else if (mail_word_eq(verb, vlen, "STARTTLS")) {
        mail_cmd_push(s, SMTP_STARTTLS, MAIL_NO_TXN, NULL, 0U, tsc);
    } else if (mail_word_eq(verb, vlen, "RSET") || mail_word_eq(verb, vlen, "QUIT")) {
        if (s->cur >= 0 && s->txn[s->cur].active) {
            mail_txn_emit(s, s->cur, MAIL_INCOMPLETE, NULL, 0U, tsc);
        }
        mail_cmd_push(s, SMTP_RSET, MAIL_NO_TXN, NULL, 0U, tsc);
    } else {
        mail_cmd_push(s, SMTP_OTHER, MAIL_NO_TXN, NULL, 0U, tsc);
    }
}

static void server_line(struct mail_session *s, const char *line, uint32_t length, uint64_t tsc)
{
    mail_inspect(s, 1U, MAIL_BUF_RESPONSE, line, length);
    if (length < 3U || line[0] < '1' || line[0] > '5' || line[1] < '0' || line[1] > '9' ||
        line[2] < '0' || line[2] > '9' || (length > 3U && line[3] != ' ' && line[3] != '-')) {
        return;
    }
    if (length > 3U && line[3] == '-') {
        return;
    }
    const unsigned code = (unsigned)(line[0] - '0') * 100U + (unsigned)(line[1] - '0') * 10U +
                          (unsigned)(line[2] - '0');
    struct mail_cmd c;
    if (!s->greeted && s->cmd_count == 0U) {
        s->greeted = true;
        return;
    }
    s->greeted = true;
    if (!mail_cmd_pop(s, &c)) {
        s->worker->stats.unpaired++;
        return;
    }
    const bool fail = code >= 400U;
    switch (c.type) {
    case SMTP_MAIL:
    case SMTP_RCPT:
        if (fail && c.type == SMTP_MAIL && c.txn >= 0 && s->txn[c.txn].active) {
            s->worker->stats.rejected++;
            mail_txn_emit(s, c.txn, MAIL_COMPLETE, line, length, tsc);
        }
        break;
    case SMTP_DATA:
        if (code != 354U) {
            /* MAIL 已被拒绝时事务已释放（c.txn 为空），仍需退出内容模式。 */
            struct mail_dir *d = &s->dir[0];
            if (d->mode == MAIL_MODE_DOT && d->txn == c.txn && d->content == 0U && d->len == 0U) {
                d->mode = MAIL_MODE_CMD;
            }
            if (c.txn >= 0 && s->txn[c.txn].active) {
                s->worker->stats.rejected++;
                mail_txn_emit(s, c.txn, MAIL_COMPLETE, line, length, tsc);
            }
        }
        break;
    case SMTP_DOT:
        if (c.txn >= 0) {
            mail_txn_emit(s, c.txn, MAIL_COMPLETE, line, length, tsc);
        }
        break;
    case SMTP_BDAT:
        if ((c.flag || fail) && c.txn >= 0) {
            mail_txn_emit(s, c.txn, MAIL_COMPLETE, line, length, tsc);
        }
        break;
    case SMTP_AUTH:
        if (code == 334U) {
            s->auth.awaiting = s->auth.active;
        } else {
            mail_auth_finish(s, !fail, line, length, tsc);
        }
        break;
    case SMTP_STARTTLS:
        if (code == 220U) {
            mail_starttls(s, line, length, tsc);
        }
        break;
    default:
        break;
    }
}

static void smtp_line(struct mail_session *s, uint8_t dir, const char *line, uint32_t length,
                      bool overflow, uint64_t tsc)
{
    (void)overflow;
    if (dir == 0U) {
        client_line(s, line, length, tsc);
    } else {
        server_line(s, line, length, tsc);
    }
}

static void smtp_content_end(struct mail_session *s, uint8_t dir, int idx, uint8_t mode,
                             uint64_t tsc)
{
    if (dir != 0U || idx < 0 || !s->txn[idx].active) {
        return;
    }
    if (mode == MAIL_MODE_DOT) {
        s->txn[idx].size = s->dir[0].content;
        s->txn[idx].body_done = true;
        mail_cmd_push(s, SMTP_DOT, (int8_t)idx, NULL, 0U, tsc);
        if (s->cur == idx) {
            s->cur = MAIL_NO_TXN;
        }
    }
}

static void smtp_gap(struct mail_session *s, uint8_t dir)
{
    (void)dir;
    /* 命令与应答顺序配对失效，清空待应答队列。 */
    mail_cmd_clear(s);
    s->auth.awaiting = false;
}

const struct mail_proto_ops mail_smtp_ops = {
    .line = smtp_line,
    .content_end = smtp_content_end,
    .gap = smtp_gap,
};

bool mail_smtp_probe(const uint8_t *data, uint32_t length, uint8_t dir)
{
    const char *p = (const char *)data;
    if (data == NULL || length < 4U) {
        return false;
    }
    if (dir != 0U) {
        return (p[0] == '2' || p[0] == '5') && p[1] >= '0' && p[1] <= '9' && p[2] >= '0' &&
               p[2] <= '9' && (p[3] == ' ' || p[3] == '-') && memcmp(p, "220", 3U) == 0;
    }
    return length >= 5U && (prefix_ci(p, length, "EHLO ") || prefix_ci(p, length, "HELO ") ||
                            prefix_ci(p, length, "LHLO "));
}
