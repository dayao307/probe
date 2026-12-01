#include "ftp_int.h"

#include <string.h>

#include <rte_byteorder.h>

static const char *const verbs[] = {
    "",     "USER", "PASS", "ACCT", "PORT", "PASV", "EPSV",
    "RETR", "STOR", "STOU", "APPE", "REST", "AUTH",
};

static bool login_verb(enum ftp_verb verb)
{
    return verb == CMD_USER || verb == CMD_PASS || verb == CMD_ACCT;
}

static bool transfer_verb(enum ftp_verb verb) { return verb >= CMD_RETR && verb <= CMD_APPE; }

static bool command(const uint8_t *text, uint32_t len, uint32_t *used)
{
    for (uint32_t i = 0U; i < len && i <= 32U; ++i) {
        const uint8_t c = text[i];
        if (c == ' ' || c == '\t') {
            *used = i;
            return i != 0U;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
            return false;
        }
    }
    *used = len;
    return len != 0U && len <= 32U;
}

static uint16_t reply_code(const uint8_t *text, uint32_t len)
{
    if (len < 3U || text[0] < '1' || text[0] > '5' ||
        (len > 3U && text[3] != ' ' && text[3] != '-')) {
        return 0U;
    }
    return ftp_number(text, 3U);
}

bool ftp_control_probe(const uint8_t *data, uint32_t len, uint8_t dir)
{
    if (data == NULL || len == 0U || dir > 1U) {
        return false;
    }
    const uint8_t *nl = memchr(data, '\n', len < FTP_LINE_MAX ? len : FTP_LINE_MAX);
    if (nl == NULL) {
        return false;
    }
    const uint32_t n = (uint32_t)(nl - data) - (nl > data && nl[-1] == '\r' ? 1U : 0U);
    if (dir == 1U) {
        return reply_code(data, n) == 220U;
    }
    uint32_t used;
    if (!command(data, n, &used)) {
        return false;
    }
    for (unsigned i = 1U; i < RTE_DIM(verbs); ++i) {
        if (ftp_word(data, used, verbs[i])) {
            return true;
        }
    }
    return false;
}

static uint16_t tuple_port(const uint8_t *text, uint32_t n)
{
    unsigned value[6] = {0};
    uint32_t off = 0U;
    for (unsigned i = 0U; i < RTE_DIM(value); ++i) {
        unsigned digits = 0U;
        for (; digits < 3U && off < n && text[off] >= '0' && text[off] <= '9'; ++digits, ++off) {
            value[i] = value[i] * 10U + text[off] - '0';
        }
        if (digits == 0U || value[i] > 255U) {
            return 0U;
        }
        if (i < RTE_DIM(value) - 1U && (off >= n || text[off++] != ',')) {
            return 0U;
        }
    }
    return off == n ? (uint16_t)(value[4] * 256U + value[5]) : 0U;
}

static uint16_t passive_port(const uint8_t *text, uint32_t n, bool extended)
{
    const uint8_t *a = memchr(text, '(', n);
    if (a == NULL) {
        if (extended) {
            return 0U;
        }
        uint32_t first = 3U;
        while (first < n && (text[first] < '0' || text[first] > '9')) {
            ++first;
        }
        uint32_t end = first;
        while (end < n && ((text[end] >= '0' && text[end] <= '9') || text[end] == ',')) {
            ++end;
        }
        return first < end ? tuple_port(text + first, end - first) : 0U;
    }
    ++a;
    const size_t remaining = (size_t)(text + n - a);
    if (!extended) {
        const uint8_t *b = memchr(a, ')', remaining);
        return b == NULL ? 0U : tuple_port(a, (uint32_t)(b - a));
    }
    if (remaining < 6U || a[0] < 33U || a[0] > 126U || a[0] != a[1] || a[0] != a[2]) {
        return 0U;
    }
    for (uint32_t digits = 1U; digits <= 5U && digits + 4U < remaining; ++digits) {
        if (a[digits + 3U] == a[0] && a[digits + 4U] == ')') {
            const uint16_t port = ftp_number(a + 3U, digits);
            if (port != 0U) {
                return port;
            }
        }
    }
    return 0U;
}

static uint64_t restart_offset(const uint8_t *text, uint32_t n)
{
    uint64_t v = 0U;
    if (n > 20U) {
        return 0U;
    }
    for (uint32_t i = 0U; i < n; ++i) {
        if (text[i] < '0' || text[i] > '9' || v > (UINT64_MAX - (text[i] - '0')) / 10U) {
            return 0U;
        }
        v = v * 10U + text[i] - '0';
    }
    return v;
}

static struct ftp_record record(const struct ftp_session *s, uint32_t seq, enum ftp_event event,
                                enum ftp_state state, uint64_t start, uint16_t code, uint64_t tsc)
{
    const struct ftp_control *ctl = &s->u.ctl;
    struct ftp_record r = {.session_id = s->flow->cl0.session_id,
                           .tsc = tsc,
                           .txn_seq = seq,
                           .event = event,
                           .state = state,
                           .reply = code,
                           .has_reply = code != 0U,
                           .user = ctl->user,
                           .resp_ms = ftp_elapsed(s->worker, start, tsc)};
    memcpy(r.username, ctl->username, r.user.len);
    return r;
}

static void finish_login(struct ftp_session *s, enum ftp_state state, uint16_t code, uint64_t tsc)
{
    struct ftp_control *ctl = &s->u.ctl;
    if (ctl->login_pending) {
        const struct ftp_record r =
            record(s, ctl->login_seq, FTP_LOGIN, state, ctl->login_start, code, tsc);
        ctl->login_pending = false;
        ftp_emit(s->worker, &r);
    }
}

static struct ftp_record transfer_record(const struct ftp_session *s, const struct ftp_pending *p,
                                         enum ftp_state state, uint16_t code, uint64_t tsc)
{
    struct ftp_record r = record(s, p->seq, FTP_TRANSFER, state, p->start, code, tsc);
    r.mode = s->u.ctl.mode;
    r.direction = p->verb == CMD_RETR ? FTP_DOWNLOAD : FTP_UPLOAD;
    r.name = ftp_copy(r.filename, s->worker->cfg.name_limit, p->text, p->arg.len);
    r.name.truncated |= p->arg.truncated;
    return r;
}

static void publish_transfer(struct ftp_session *s, struct ftp_pending *p, uint64_t tsc)
{
    struct ftp_control *ctl = &s->u.ctl;
    if (ctl->data_port != 0U && !p->attempted) {
        p->attempted = true;
        const struct ftp_transfer transfer = {
            .record = transfer_record(s, p, FTP_INCOMPLETE, 0U, p->start),
            .offset = ctl->restart,
        };
        struct ftp_route route = s->peers;
        route.client_port = ctl->mode == FTP_ACTIVE;
        route.port = ctl->data_port;
        p->lease = ftp_publish(s->worker, &route, &transfer, tsc);
        ctl->data_port = 0U;
        ctl->restart = 0U;
    }
}

static void stou_filename(struct ftp_session *s, struct ftp_pending *p, const uint8_t *text,
                          uint32_t n)
{
    if (n <= 9U || !ftp_word(text + 4U, 5U, "FILE:")) {
        return;
    }
    uint32_t start = 9U;
    while (start < n && (text[start] == ' ' || text[start] == '\t')) {
        ++start;
    }
    if (start != n) {
        p->arg = ftp_copy(p->text, s->worker->cfg.name_limit, text + start, n - start);
        ftp_inspect(s, 1U, FTP_BUF_FILENAME, p->text, p->arg.len, p->arg.truncated);
    }
}

static void finish_command(struct ftp_session *s, struct ftp_pending *p, enum ftp_state state,
                           uint16_t code, uint64_t tsc, bool flushing)
{
    struct ftp_control *ctl = &s->u.ctl;
    if (login_verb(p->verb)) {
        if (p->verb == CMD_USER) {
            finish_login(s, flushing ? state : FTP_INCOMPLETE, 0U, tsc);
            ctl->user = ftp_copy(ctl->username, s->worker->cfg.user_limit, p->text, p->arg.len);
            ctl->user.truncated |= p->arg.truncated;
        }
        if (!ctl->login_pending) {
            ctl->login_pending = true;
            ctl->login_seq = p->seq;
            ctl->login_start = p->start;
        }
        if (!flushing && code != 331U && code != 332U) {
            finish_login(s, state, code, tsc);
        }
    } else if (transfer_verb(p->verb)) {
        if (p->lease.generation != 0U) {
            ftp_control_done(s, p->lease, state, code, tsc);
        } else {
            const enum ftp_state outcome =
                state == FTP_COMPLETE && code < 400U ? FTP_INCOMPLETE : state;
            const struct ftp_record r = transfer_record(s, p, outcome, code, tsc);
            ftp_emit(s->worker, &r);
        }
    } else if (s->worker->cfg.commands) {
        struct ftp_record r = record(s, p->seq, FTP_COMMAND, state, p->start, code, tsc);
        r.argument = p->arg;
        memcpy(r.arg, p->text, p->arg.len);
        memcpy(r.command, p->command, sizeof(r.command));
        ftp_emit(s->worker, &r);
    }
}

static void pop(struct ftp_control *ctl)
{
    ctl->head = (uint8_t)((ctl->head + 1U) % FTP_PENDING);
    --ctl->count;
}

void ftp_control_flush(struct ftp_session *s, enum ftp_state state, uint64_t tsc)
{
    struct ftp_control *ctl = &s->u.ctl;
    for (unsigned i = 0U; i < FTP_PENDING && ctl->count != 0U; ++i) {
        finish_command(s, &ctl->pending[ctl->head], state, 0U, tsc, true);
        pop(ctl);
    }
    finish_login(s, state, 0U, tsc);
}

static void client(struct ftp_session *s, const uint8_t *text, uint32_t n, uint64_t tsc)
{
    uint32_t used;
    if (!command(text, n, &used)) {
        return;
    }
    enum ftp_verb verb = CMD_OTHER;
    for (unsigned i = 1U; i < RTE_DIM(verbs); ++i) {
        if (ftp_word(text, used, verbs[i])) {
            verb = (enum ftp_verb)i;
            break;
        }
    }
    uint32_t pos = used;
    for (; pos < n && (text[pos] == ' ' || text[pos] == '\t'); ++pos) {
    }
    const uint8_t *arg = text + pos;
    const uint32_t len = n - pos;
    struct ftp_control *ctl = &s->u.ctl;
    if (ctl->count == FTP_PENDING) {
        s->worker->stats.transaction_full++;
        finish_command(s, &ctl->pending[ctl->head], FTP_INCOMPLETE, 0U, tsc, false);
        pop(ctl);
        if (ctl->skipped == UINT16_MAX) {
            ftp_gap(s, tsc);
            return;
        }
        ++ctl->skipped;
    }
    struct ftp_pending *p = &ctl->pending[(ctl->head + ctl->count++) % FTP_PENDING];
    p->start = tsc;
    p->seq = ++s->flow->cl2.txn_seq;
    p->lease = (struct ftp_lease){0};
    p->attempted = false;
    p->verb = verb;
    p->port = 0U;
    p->offset = 0U;
    p->arg = (struct ftp_text){0};
    for (uint32_t i = 0U; i < used; ++i) {
        p->command[i] =
            text[i] >= 'a' && text[i] <= 'z' ? (char)(text[i] - ('a' - 'A')) : (char)text[i];
    }
    p->command[used] = '\0';
    ftp_inspect(s, 0U, FTP_BUF_COMMAND, (const uint8_t *)p->command, used, false);
    if (verb == CMD_PORT && s->peers.ip == 4U) {
        p->port = tuple_port(arg, len);
    } else if (verb == CMD_REST) {
        p->offset = restart_offset(arg, len);
    }
    if (verb != CMD_PASS && verb != CMD_ACCT && !ftp_word(text, used, "ADAT")) {
        const struct ftp_config *cfg = &s->worker->cfg;
        const uint16_t cap = transfer_verb(verb) ? cfg->name_limit
                             : verb == CMD_USER  ? cfg->user_limit
                                                 : cfg->arg_limit;
        p->arg = ftp_copy(p->text, cap, arg, len);
    }
    if (transfer_verb(verb)) {
        ftp_inspect(s, 0U, FTP_BUF_FILENAME, p->text, p->arg.len, p->arg.truncated);
        if (verb != CMD_STOU && ctl->count == 1U && ctl->skipped == 0U) {
            publish_transfer(s, p, tsc);
        }
    }
}

static void server(struct ftp_session *s, const uint8_t *text, uint32_t n, uint64_t tsc)
{
    const uint16_t code = reply_code(text, n);
    if (code == 0U) {
        return;
    }
    ftp_inspect(s, 1U, FTP_BUF_REPLY, text, 3U, false);
    struct ftp_control *ctl = &s->u.ctl;
    if (ctl->multiline != 0U) {
        if (code != ctl->multiline || (n > 3U && text[3] != ' ')) {
            return;
        }
        ctl->multiline = 0U;
    } else if (n > 3U && text[3] == '-') {
        ctl->multiline = code;
        if ((code == 125U || code == 150U) && ctl->skipped == 0U && ctl->count != 0U) {
            struct ftp_pending *p = &ctl->pending[ctl->head];
            if (p->verb == CMD_STOU && !p->attempted) {
                stou_filename(s, p, text, n);
            }
        }
        return;
    }
    if (!ctl->greeted && (code == 220U || code == 120U)) {
        ctl->greeted = code == 220U;
        return;
    }
    ctl->greeted = true;
    if (ctl->skipped != 0U) {
        if (code >= 200U) {
            --ctl->skipped;
            if (ctl->skipped == 0U && ctl->count != 0U &&
                transfer_verb(ctl->pending[ctl->head].verb) &&
                ctl->pending[ctl->head].verb != CMD_STOU) {
                publish_transfer(s, &ctl->pending[ctl->head], tsc);
            }
        }
        return;
    }
    if (ctl->count == 0U) {
        return;
    }
    struct ftp_pending *p = &ctl->pending[ctl->head];
    if (code < 200U) {
        if (p->verb == CMD_STOU) {
            if (!p->attempted && (code == 125U || code == 150U)) {
                stou_filename(s, p, text, n);
                publish_transfer(s, p, tsc);
            }
        } else if (transfer_verb(p->verb)) {
            publish_transfer(s, p, tsc);
        }
        return;
    }
    if (p->verb == CMD_PORT || p->verb == CMD_PASV || p->verb == CMD_EPSV) {
        ctl->mode = FTP_NO_MODE;
        if (p->verb == CMD_PORT) {
            ctl->data_port = code == 200U ? rte_cpu_to_be_16(p->port) : 0U;
            ctl->mode = FTP_ACTIVE;
        } else {
            const bool ext = p->verb == CMD_EPSV;
            ctl->data_port =
                code == (ext ? 229U : 227U) ? rte_cpu_to_be_16(passive_port(text, n, ext)) : 0U;
            ctl->mode = FTP_PASSIVE;
        }
        if (ctl->data_port == 0U) {
            ctl->mode = FTP_NO_MODE;
        }
    }
    if (p->verb == CMD_REST && code == 350U) {
        ctl->restart = p->offset;
    }
    const bool tls = p->verb == CMD_AUTH && (code == 234U || code == 334U);
    finish_command(s, p, FTP_COMPLETE, code, tsc, false);
    pop(ctl);
    if (ctl->count != 0U && transfer_verb(ctl->pending[ctl->head].verb) &&
        ctl->pending[ctl->head].verb != CMD_STOU) {
        publish_transfer(s, &ctl->pending[ctl->head], tsc);
    }
    if (tls) {
        s->stopped = true;
        ftp_control_flush(s, FTP_INCOMPLETE, tsc);
    }
}

enum proto_parse_status ftp_control_parse(struct ftp_session *s, const uint8_t *data, uint32_t n,
                                          uint8_t dir, uint64_t tsc)
{
    struct ftp_line *l = &s->u.ctl.line[dir];
    for (uint32_t i = 0U; i < n; ++i) {
        if (data[i] == '\n') {
            const uint32_t len = l->used - (l->used != 0U && l->data[l->used - 1U] == '\r');
            if (dir == 0U) {
                client(s, l->data, len, tsc);
            } else {
                server(s, l->data, len, tsc);
            }
            l->used = 0U;
            if (s->stopped) {
                return PROTO_PARSE_OK;
            }
        } else if (l->used == sizeof(l->data)) {
            s->worker->stats.line_full++;
            ftp_gap(s, tsc);
            return PROTO_PARSE_LIMIT;
        } else {
            l->data[l->used++] = data[i];
        }
    }
    return l->used == 0U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
