/* POP3 命令/应答状态机（RFC 1939、RFC 2449、RFC 5034 AUTH、RFC 2595 STLS）。author : devin_ai */

#include "mail_int.h"

#include <string.h>

enum pop3_cmd {
    POP3_USER,
    POP3_PASS,
    POP3_APOP,
    POP3_AUTH,
    POP3_RETR,
    POP3_MULTI, /* 成功时带多行应答但不解析内容：TOP/CAPA/无参 LIST/UIDL/无参 AUTH */
    POP3_STLS,
    POP3_OTHER,
};

static void client_line(struct mail_session *s, const char *line, uint32_t length, uint64_t tsc)
{
    if (s->auth.active && s->auth.awaiting) {
        s->auth.awaiting = false;
        if (!(length == 1U && line[0] == '*')) {
            mail_auth_sasl(s, line, length);
        }
        mail_cmd_push(s, POP3_AUTH, MAIL_NO_TXN, NULL, 0U, tsc);
        return;
    }
    uint32_t pos = 0U;
    const char *verb, *arg;
    const uint32_t vlen = mail_token(line, length, &pos, &verb);
    const uint32_t alen = mail_token(line, length, &pos, &arg);
    const bool secret = mail_word_eq(verb, vlen, "PASS") || mail_word_eq(verb, vlen, "AUTH") ||
                        mail_word_eq(verb, vlen, "APOP");
    if (!secret) {
        mail_inspect(s, 0U, MAIL_BUF_COMMAND, line, length);
    }
    uint8_t type = POP3_OTHER;
    if (mail_word_eq(verb, vlen, "USER")) {
        mail_auth_begin(s, MAIL_SASL_NONE, tsc);
        mail_auth_user(s, arg, alen);
        type = POP3_USER;
    } else if (mail_word_eq(verb, vlen, "PASS")) {
        type = POP3_PASS;
    } else if (mail_word_eq(verb, vlen, "APOP")) {
        mail_auth_begin(s, MAIL_SASL_NONE, tsc);
        mail_auth_user(s, arg, alen);
        type = POP3_APOP;
    } else if (mail_word_eq(verb, vlen, "AUTH")) {
        if (alen == 0U) {
            type = POP3_MULTI;
        } else {
            const char *init;
            const uint32_t ilen = mail_token(line, length, &pos, &init);
            mail_auth_begin(s, mail_sasl_mech(arg, alen), tsc);
            if (ilen != 0U) {
                mail_auth_sasl(s, init, ilen);
            }
            type = POP3_AUTH;
        }
    } else if (mail_word_eq(verb, vlen, "RETR")) {
        type = POP3_RETR;
    } else if (mail_word_eq(verb, vlen, "TOP") || mail_word_eq(verb, vlen, "CAPA") ||
               ((mail_word_eq(verb, vlen, "LIST") || mail_word_eq(verb, vlen, "UIDL")) &&
                alen == 0U)) {
        type = POP3_MULTI;
    } else if (mail_word_eq(verb, vlen, "STLS")) {
        type = POP3_STLS;
    }
    mail_cmd_push(s, type, MAIL_NO_TXN, NULL, 0U, tsc);
}

static void server_line(struct mail_session *s, const char *line, uint32_t length, uint64_t tsc)
{
    mail_inspect(s, 1U, MAIL_BUF_RESPONSE, line, length);
    const bool ok = length >= 3U && memcmp(line, "+OK", 3U) == 0;
    const bool err = length >= 4U && memcmp(line, "-ERR", 4U) == 0;
    const bool cont = !ok && length >= 1U && line[0] == '+' && (length == 1U || line[1] == ' ');
    if (!ok && !err && !cont) {
        return;
    }
    if (!s->greeted && s->cmd_count == 0U) {
        s->greeted = true;
        return;
    }
    s->greeted = true;
    struct mail_cmd c;
    if (!mail_cmd_pop(s, &c)) {
        s->worker->stats.unpaired++;
        return;
    }
    switch (c.type) {
    case POP3_USER:
        if (!ok) {
            mail_auth_finish(s, false, line, length, tsc);
        }
        break;
    case POP3_PASS:
    case POP3_APOP:
    case POP3_AUTH:
        if (cont && c.type == POP3_AUTH) {
            s->auth.awaiting = s->auth.active;
        } else if (!cont) {
            mail_auth_finish(s, ok, line, length, tsc);
        }
        break;
    case POP3_RETR:
        if (ok) {
            const int idx = mail_txn_new(s, c.tsc);
            mail_txn_set(s, idx, MAIL_F_STATUS, line, length);
            s->cur = (int8_t)idx;
            mail_content_begin(s, 1U, idx, MAIL_MODE_DOT, 0U);
        } else {
            s->worker->stats.rejected++;
        }
        break;
    case POP3_MULTI:
        if (ok) {
            mail_content_begin(s, 1U, MAIL_NO_TXN, MAIL_MODE_DOT, 0U);
        }
        break;
    case POP3_STLS:
        if (ok) {
            mail_starttls(s, line, length, tsc);
        }
        break;
    default:
        break;
    }
}

static void pop3_line(struct mail_session *s, uint8_t dir, const char *line, uint32_t length,
                      bool overflow, uint64_t tsc)
{
    (void)overflow;
    if (dir == 0U) {
        client_line(s, line, length, tsc);
    } else {
        server_line(s, line, length, tsc);
    }
}

static void pop3_content_end(struct mail_session *s, uint8_t dir, int idx, uint8_t mode,
                             uint64_t tsc)
{
    (void)mode;
    if (dir != 1U || idx < 0 || !s->txn[idx].active) {
        return;
    }
    s->txn[idx].size = s->dir[1].content;
    s->txn[idx].body_done = true;
    /* RETR 多行应答结束即输出本封邮件。 */
    mail_txn_emit(s, idx, MAIL_COMPLETE, NULL, 0U, tsc);
}

static void pop3_gap(struct mail_session *s, uint8_t dir)
{
    (void)dir;
    mail_cmd_clear(s);
    s->auth.awaiting = false;
}

const struct mail_proto_ops mail_pop3_ops = {
    .line = pop3_line,
    .content_end = pop3_content_end,
    .gap = pop3_gap,
};

bool mail_pop3_probe(const uint8_t *data, uint32_t length, uint8_t dir)
{
    const char *p = (const char *)data;
    if (data == NULL || length < 4U) {
        return false;
    }
    if (dir != 0U) {
        return memcmp(p, "+OK", 3U) == 0 && (p[3] == ' ' || p[3] == '\r');
    }
    return mail_word_eq(p, 4U, "USER") || mail_word_eq(p, 4U, "CAPA") ||
           mail_word_eq(p, 4U, "APOP") || mail_word_eq(p, 4U, "STLS");
}
