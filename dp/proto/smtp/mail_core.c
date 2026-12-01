/* 邮件解析核心：会话池、行组装、事务表、认证与话单输出。author : devin_ai */

#include "mail_int.h"

#include <string.h>

#include <rte_malloc.h>

#define MAIL_STATUS_RESERVE 64U

static struct mail_session unavailable;

void mail_config_default(struct mail_config *config, uint64_t tsc_hz)
{
    *config = (struct mail_config){
        .tsc_hz = tsc_hz,
        .attach_max_bytes = MAIL_DEFAULT_ATTACH_MAX,
        .sessions = 256U,
        .body_detect_max = MAIL_DEFAULT_BODY_DETECT,
        .from_limit = 320U,
        .addr_limit = 320U,
        .subject_limit = 2048U,
        .message_id_limit = 512U,
        .date_limit = 128U,
        .x_mailer_limit = 512U,
        .status_limit = 64U,
        .user_limit = MAIL_USER_MAX,
        .reason_limit = MAIL_REASON_MAX,
        .filename_limit = MAIL_FILENAME_MAX,
        .to_limit = MAIL_ADDR_MAX,
        .cc_limit = MAIL_ADDR_MAX,
        .attach_limit = MAIL_ATTACH_MAX,
        .socket_id = SOCKET_ID_ANY,
    };
}

struct mail_worker *mail_worker_create(const struct mail_config *cfg)
{
    if (cfg == NULL || cfg->tsc_hz < 1000U || cfg->tsc_hz > MAIL_TSC_HZ_MAX ||
        cfg->sessions > MAIL_POOL_LIMIT || cfg->from_limit > 320U || cfg->addr_limit > 320U ||
        cfg->addr_limit == 0U || cfg->subject_limit > 2048U || cfg->message_id_limit > 512U ||
        cfg->date_limit > 128U || cfg->x_mailer_limit > 512U ||
        cfg->status_limit > MAIL_STATUS_RESERVE || cfg->user_limit > MAIL_USER_MAX ||
        cfg->reason_limit > MAIL_REASON_MAX || cfg->filename_limit > MAIL_FILENAME_MAX ||
        cfg->to_limit > MAIL_ADDR_MAX || cfg->cc_limit > MAIL_ADDR_MAX ||
        cfg->attach_limit > MAIL_ATTACH_MAX) {
        return NULL;
    }
    struct mail_worker *w =
        rte_zmalloc_socket("mail-worker", sizeof(*w), RTE_CACHE_LINE_SIZE, cfg->socket_id);
    if (w == NULL) {
        return NULL;
    }
    if (cfg->sessions != 0U) {
        w->pool = rte_zmalloc_socket("mail-sessions", sizeof(*w->pool) * cfg->sessions,
                                     RTE_CACHE_LINE_SIZE, cfg->socket_id);
        if (w->pool == NULL) {
            rte_free(w);
            return NULL;
        }
    }
    w->cfg = *cfg;
    if (w->cfg.attach_max_bytes == 0U) {
        w->cfg.attach_max_bytes = MAIL_DEFAULT_ATTACH_MAX;
    }
    for (uint32_t i = cfg->sessions; i > 0U; i--) {
        w->pool[i - 1U].next_free = w->free;
        w->free = &w->pool[i - 1U];
    }
    return w;
}

size_t mail_session_bytes(void) { return sizeof(struct mail_session); }

const struct mail_stats *mail_worker_stats(const struct mail_worker *worker)
{
    return &worker->stats;
}

uint64_t mail_ticks_ms(const struct mail_session *s, uint64_t start, uint64_t end)
{
    const uint64_t hz = s->worker->cfg.tsc_hz;
    if (end < start) {
        return 0U;
    }
    const uint64_t ticks = end - start;
    return ticks / hz * 1000U + ticks % hz * 1000U / hz;
}

static void session_reset(struct mail_session *s)
{
    s->abandoned = s->tls = s->greeted = s->in_fetch = false;
    s->client_cont = s->server_cont = false;
    s->lit_kind = 0U;
    s->cur = MAIL_NO_TXN;
    s->cmd_head = s->cmd_count = 0U;
    s->cmd_next_id = s->cmd_lost = 0U;
    s->client_lit_wait = false;
    s->client_lit = 0U;
    s->lit_tag_len = 0U;
    s->hdr.partial = false;
    s->auth.active = s->auth.awaiting = false;
    s->hdr.id = 0U;
    s->hdr.len = 0U;
    mail_mime_reset(s);
    for (unsigned d = 0U; d < 2U; d++) {
        s->dir[d].mode = MAIL_MODE_CMD;
        s->dir[d].len = s->dir[d].raw = 0U;
        s->dir[d].txn = MAIL_NO_TXN;
        s->dir[d].resync = s->dir[d].headers = false;
        s->dir[d].mime_enabled = s->dir[d].line_stuffed = false;
        s->dir[d].remaining = s->dir[d].content = 0U;
    }
    for (unsigned i = 0U; i < MAIL_TXN_MAX; i++) {
        s->txn[i].active = false;
    }
}

static struct mail_session *session_init(struct mail_worker *w, struct dp_flow *flow,
                                         enum mail_proto proto, uint16_t app_id)
{
    if (w == NULL || flow == NULL || flow->cl2.parser_state != NULL ||
        (flow->cl2.app_id != 0U && flow->cl2.app_id != app_id)) {
        return NULL;
    }
    struct mail_session *s = w->free;
    flow->cl2.app_id = app_id;
    if (s == NULL) {
        w->stats.pool_full++;
        flow->cl2.parser_state = &unavailable;
        return NULL;
    }
    w->free = s->next_free;
    s->next_free = NULL;
    s->worker = w;
    s->flow = flow;
    s->proto = (uint8_t)proto;
    session_reset(s);
    flow->cl2.parser_state = s;
    return s;
}

static uint32_t next_seq(struct mail_session *s)
{
    if (s->flow->cl2.txn_seq != UINT32_MAX) {
        s->flow->cl2.txn_seq++;
    }
    return s->flow->cl2.txn_seq;
}

/* 截取合法 UTF-8 前缀，非法字节替换为 '?'。返回写入字节数。 */
uint32_t mail_utf8_copy(char *dst, uint32_t cap, const char *src, uint32_t length, bool *trunc)
{
    const uint8_t *in = (const uint8_t *)src;
    uint32_t i = 0U, o = 0U;
    while (i < length) {
        const uint8_t c = in[i];
        uint32_t n = c < 0x80U              ? 1U
                     : (c & 0xe0U) == 0xc0U ? 2U
                     : (c & 0xf0U) == 0xe0U ? 3U
                     : (c & 0xf8U) == 0xf0U ? 4U
                                            : 0U;
        bool valid =
            n != 0U && i + n <= length && (n != 2U || c >= 0xc2U) && (n != 4U || c <= 0xf4U);
        for (uint32_t k = 1U; valid && k < n; k++) {
            valid = (in[i + k] & 0xc0U) == 0x80U;
        }
        if (valid && n == 3U) {
            const uint32_t cp = (uint32_t)(c & 0x0fU) << 12U | (uint32_t)(in[i + 1U] & 0x3fU) << 6U;
            valid = cp >= 0x800U && (cp < 0xd800U || cp > 0xdfffU);
        } else if (valid && n == 4U) {
            const uint32_t cp = (uint32_t)(c & 0x07U) << 18U | (uint32_t)(in[i + 1U] & 0x3fU)
                                                                   << 12U;
            valid = cp >= 0x10000U && cp <= 0x10ffffU;
        }
        if (!valid) {
            n = 1U;
        }
        if (o + n > cap) {
            *trunc = true;
            return o;
        }
        if (valid) {
            memcpy(dst + o, in + i, n);
        } else {
            dst[o] = '?';
        }
        o += n;
        i += n;
    }
    return o;
}

static uint16_t field_limit(const struct mail_config *c, enum mail_field f)
{
    switch (f) {
    case MAIL_F_FROM:
        return c->from_limit;
    case MAIL_F_SUBJECT:
        return c->subject_limit;
    case MAIL_F_MESSAGE_ID:
        return c->message_id_limit;
    case MAIL_F_DATE:
        return c->date_limit;
    case MAIL_F_X_MAILER:
        return c->x_mailer_limit;
    default:
        return c->status_limit;
    }
}

static uint32_t arena_room(const struct mail_txn *t, bool status)
{
    const uint32_t reserve = status ? 0U : MAIL_STATUS_RESERVE;
    return t->used + reserve >= MAIL_TXN_ARENA ? 0U : MAIL_TXN_ARENA - reserve - t->used;
}

static struct mail_txn *txn_at(struct mail_session *s, int idx)
{
    return idx >= 0 && idx < (int)MAIL_TXN_MAX && s->txn[idx].active ? &s->txn[idx] : NULL;
}

void mail_txn_set(struct mail_session *s, int idx, enum mail_field field, const char *data,
                  uint32_t length)
{
    struct mail_txn *t = txn_at(s, idx);
    if (t == NULL || (unsigned)field >= MAIL_F_COUNT || t->set[field] || data == NULL) {
        return;
    }
    uint32_t cap = field_limit(&s->worker->cfg, field);
    const uint32_t room = arena_room(t, field == MAIL_F_STATUS);
    bool trunc = false;
    if (cap > room) {
        cap = room;
    }
    const uint32_t n = mail_utf8_copy(t->arena + t->used, cap, data, length, &trunc);
    t->off[field] = t->used;
    t->len[field] = (uint16_t)n;
    t->trunc[field] = trunc;
    t->set[field] = true;
    t->used = (uint16_t)(t->used + n);
}

void mail_txn_addr(struct mail_session *s, int idx, bool cc, const char *data, uint32_t length)
{
    struct mail_txn *t = txn_at(s, idx);
    if (t == NULL || data == NULL || length == 0U) {
        return;
    }
    uint8_t *count = cc ? &t->cc_count : &t->to_count;
    const uint16_t *off = cc ? t->cc_off : t->to_off, *len = cc ? t->cc_len : t->to_len;
    for (unsigned i = 0U; i < *count && i < MAIL_ADDR_MAX; i++) {
        /* 同一邮件的多段信头（IMAP 多个信头字面量）不重复记录地址。 */
        if (len[i] == length && memcmp(t->arena + off[i], data, length) == 0) {
            return;
        }
    }
    bool *trunc = cc ? &t->cc_trunc : &t->to_trunc;
    const uint8_t limit = cc ? s->worker->cfg.cc_limit : s->worker->cfg.to_limit;
    uint32_t cap = s->worker->cfg.addr_limit;
    const uint32_t room = arena_room(t, false);
    if (*count >= limit || room == 0U) {
        *trunc = true;
        return;
    }
    bool cut = false;
    if (cap > room) {
        cap = room;
    }
    const uint32_t n = mail_utf8_copy(t->arena + t->used, cap, data, length, &cut);
    if (n == 0U) {
        *trunc = true;
        return;
    }
    /* 地址项被截断视为列表截断。 */
    *trunc |= cut;
    (cc ? t->cc_off : t->to_off)[*count] = t->used;
    (cc ? t->cc_len : t->to_len)[*count] = (uint16_t)n;
    (*count)++;
    t->used = (uint16_t)(t->used + n);
}

int mail_txn_attach_open(struct mail_session *s, int idx, const char *name, uint16_t name_len,
                         bool name_trunc, const char *mime, uint16_t mime_len, bool mime_trunc,
                         uint64_t file_id)
{
    struct mail_txn *t = txn_at(s, idx);
    if (t == NULL) {
        return -1;
    }
    const uint8_t limit = s->worker->cfg.attach_limit;
    if (t->attach_count >= limit || t->attach_count >= MAIL_ATTACH_MAX) {
        t->attach_trunc = true;
        return -1;
    }
    struct mail_attach_slot *a = &t->attach[t->attach_count];
    memset(a, 0, sizeof(*a));
    a->file_id = file_id;
    a->name_trunc = name_trunc;
    a->mime_trunc = mime_trunc;
    uint32_t room = arena_room(t, false);
    if (name_len != 0U) {
        bool cut = false;
        const uint32_t cap = name_len < room ? name_len : room;
        const uint32_t n = mail_utf8_copy(t->arena + t->used, cap, name, name_len, &cut);
        a->name_off = t->used;
        a->name_len = (uint16_t)n;
        a->name_trunc |= cut;
        t->used = (uint16_t)(t->used + n);
        room = arena_room(t, false);
    }
    if (mime_len != 0U) {
        bool cut = false;
        const uint32_t cap = mime_len < room ? mime_len : room;
        const uint32_t n = mail_utf8_copy(t->arena + t->used, cap, mime, mime_len, &cut);
        a->mime_off = t->used;
        a->mime_len = (uint16_t)n;
        a->mime_trunc |= cut;
        t->used = (uint16_t)(t->used + n);
    }
    return (int)(t->attach_count++);
}

static size_t bounded_len(const char *s, size_t limit)
{
    const char *z = memchr(s, '\0', limit);
    return z == NULL ? limit : (size_t)(z - s);
}

void mail_txn_attach_finish(struct mail_session *s, int idx, int attach_idx, uint64_t size,
                            const struct mail_file_hashes *hashes)
{
    struct mail_txn *t = txn_at(s, idx);
    if (t == NULL || attach_idx < 0 || (unsigned)attach_idx >= t->attach_count) {
        return;
    }
    struct mail_attach_slot *a = &t->attach[attach_idx];
    a->size = size;
    if (hashes == NULL) {
        return;
    }
    const size_t md5_len = bounded_len(hashes->md5, 32U);
    if (md5_len != 0U) {
        const uint32_t room = arena_room(t, false);
        if (room >= md5_len) {
            a->md5_off = t->used;
            a->md5_len = (uint16_t)md5_len;
            memcpy(t->arena + t->used, hashes->md5, md5_len);
            t->used = (uint16_t)(t->used + md5_len);
        }
    }
    const size_t sha_len = bounded_len(hashes->sha256, 64U);
    if (sha_len != 0U) {
        const uint32_t room = arena_room(t, false);
        if (room >= sha_len) {
            a->sha_off = t->used;
            a->sha_len = (uint16_t)sha_len;
            memcpy(t->arena + t->used, hashes->sha256, sha_len);
            t->used = (uint16_t)(t->used + sha_len);
        }
    }
}

static void release(struct mail_session *s, int idx)
{
    if (s->mime.active && s->mime.txn == idx) {
        mail_mime_finish(s, idx, true);
    }
    s->txn[idx].active = false;
    if (s->cur == idx) {
        s->cur = MAIL_NO_TXN;
    }
    for (unsigned d = 0U; d < 2U; d++) {
        if (s->dir[d].txn == idx) {
            s->dir[d].txn = MAIL_NO_TXN;
            s->dir[d].headers = false;
        }
    }
    for (unsigned i = 0U; i < s->cmd_count; i++) {
        if (s->cmd[i].txn == idx) {
            s->cmd[i].txn = MAIL_NO_TXN;
        }
    }
}

void mail_txn_drop(struct mail_session *s, int idx)
{
    if (txn_at(s, idx) != NULL) {
        release(s, idx);
    }
}

static struct mail_str view(const struct mail_txn *t, uint16_t off, uint16_t len, bool trunc)
{
    return (struct mail_str){.data = t->arena + off, .length = len, .truncated = trunc};
}

void mail_txn_emit(struct mail_session *s, int idx, enum mail_txn_state state, const char *status,
                   uint32_t status_len, uint64_t tsc)
{
    struct mail_txn *t = txn_at(s, idx);
    if (t == NULL) {
        return;
    }
    struct mail_worker *w = s->worker;
    for (unsigned d = 0U; d < 2U; d++) {
        if (s->dir[d].txn == idx && s->dir[d].headers) {
            mail_hdr_finish(s, idx);
        }
    }
    if (t->hdr_open) {
        /* BDAT 末块为空（BDAT 0 LAST）时，未结束的信头在输出前完成。 */
        t->hdr_open = false;
        s->hdr.partial = false;
        mail_hdr_finish(s, idx);
    }
    if (s->mime.active && s->mime.txn == idx) {
        mail_mime_finish(s, idx, state != MAIL_COMPLETE);
    }
    if (status != NULL) {
        mail_txn_set(s, idx, MAIL_F_STATUS, status, status_len);
    }
    if (t->gap && state != MAIL_TIMEOUT) {
        state = MAIL_GAP;
    }
    struct mail_record *r = &w->record;
    r->session_id = s->flow->cl0.session_id;
    r->tsc = tsc;
    r->txn_seq = t->seq;
    r->proto = (enum mail_proto)s->proto;
    r->state = state;
    r->has_resp = state == MAIL_COMPLETE && t->set[MAIL_F_STATUS];
    r->resp_time_ms = r->has_resp ? mail_ticks_ms(s, t->start_tsc, tsc) : 0U;
    r->size = t->size;
    r->starttls = t->starttls;
    for (unsigned f = 0U; f < MAIL_F_COUNT; f++) {
        r->field[f] = t->set[f] ? view(t, t->off[f], t->len[f], t->trunc[f])
                                : (struct mail_str){.data = "", .length = 0U};
    }
    r->to_count = t->to_count;
    r->cc_count = t->cc_count;
    r->to_truncated = t->to_trunc;
    r->cc_truncated = t->cc_trunc;
    for (unsigned i = 0U; i < t->to_count && i < MAIL_ADDR_MAX; i++) {
        r->to[i] = view(t, t->to_off[i], t->to_len[i], false);
    }
    for (unsigned i = 0U; i < t->cc_count && i < MAIL_ADDR_MAX; i++) {
        r->cc[i] = view(t, t->cc_off[i], t->cc_len[i], false);
    }
    r->attachment_count = t->attach_count;
    r->attachments_truncated = t->attach_trunc;
    for (unsigned i = 0U; i < t->attach_count && i < MAIL_ATTACH_MAX; i++) {
        const struct mail_attach_slot *a = &t->attach[i];
        r->attachments[i] = (struct mail_attachment){
            .name = view(t, a->name_off, a->name_len, a->name_trunc),
            .mime = view(t, a->mime_off, a->mime_len, a->mime_trunc),
            .md5 = view(t, a->md5_off, a->md5_len, false),
            .sha256 = view(t, a->sha_off, a->sha_len, false),
            .size = a->size,
            .file_id = a->file_id,
        };
    }
    w->stats.mails++;
    if (w->cfg.emit != NULL && !w->cfg.emit(w->cfg.arg, r)) {
        w->stats.output_dropped++;
    }
    release(s, idx);
}

static int oldest(const struct mail_session *s)
{
    int best = MAIL_NO_TXN;
    for (unsigned i = 0U; i < MAIL_TXN_MAX; i++) {
        if (s->txn[i].active && (best < 0 || s->txn[i].seq < s->txn[best].seq)) {
            best = (int)i;
        }
    }
    return best;
}

int mail_txn_new(struct mail_session *s, uint64_t tsc)
{
    int idx = MAIL_NO_TXN;
    for (unsigned i = 0U; i < MAIL_TXN_MAX && idx < 0; i++) {
        if (!s->txn[i].active) {
            idx = (int)i;
        }
    }
    if (idx < 0) {
        /* 事务表满：最旧事务提前输出并计数。 */
        idx = oldest(s);
        s->worker->stats.evicted++;
        mail_txn_emit(s, idx, s->txn[idx].body_done ? MAIL_COMPLETE : MAIL_INCOMPLETE, NULL, 0U,
                      tsc);
    }
    struct mail_txn *t = &s->txn[idx];
    t->start_tsc = tsc;
    t->size = 0U;
    t->seq = next_seq(s);
    t->cmd_id = 0U;
    t->used = 0U;
    t->active = true;
    t->gap = t->starttls = t->to_env = t->body_done = t->started = t->hdr_open = false;
    t->to_count = t->cc_count = t->attach_count = 0U;
    t->to_trunc = t->cc_trunc = t->attach_trunc = false;
    for (unsigned f = 0U; f < MAIL_F_COUNT; f++) {
        t->set[f] = t->trunc[f] = false;
        t->off[f] = t->len[f] = 0U;
    }
    return idx;
}

static void auth_emit(struct mail_session *s, enum mail_txn_state state, bool success,
                      const char *reason, uint32_t length, uint64_t tsc)
{
    struct mail_worker *w = s->worker;
    struct mail_auth *a = &s->auth;
    char text[MAIL_REASON_MAX];
    bool reason_trunc = false;
    uint32_t n = 0U;
    if (reason != NULL) {
        n = mail_utf8_copy(text, w->cfg.reason_limit, reason, length, &reason_trunc);
    }
    if (a->gap && state != MAIL_TIMEOUT) {
        state = MAIL_GAP;
    }
    const bool has_result = state == MAIL_COMPLETE;
    const struct mail_auth_record r = {
        .session_id = s->flow->cl0.session_id,
        .tsc = tsc,
        .resp_time_ms = has_result ? mail_ticks_ms(s, a->tsc, tsc) : 0U,
        .txn_seq = a->seq,
        .proto = (enum mail_proto)s->proto,
        .state = state,
        .has_result = has_result,
        .success = success,
        .user = {.data = a->user, .length = a->user_len, .truncated = a->user_trunc},
        .fail_reason = {.data = text,
                        .length = has_result && !success ? (uint16_t)n : 0U,
                        .truncated = has_result && !success && reason_trunc},
    };
    a->active = a->awaiting = false;
    w->stats.auths++;
    if (w->cfg.emit_auth != NULL && !w->cfg.emit_auth(w->cfg.arg, &r)) {
        w->stats.output_dropped++;
    }
}

void mail_auth_begin(struct mail_session *s, uint8_t mech, uint64_t tsc)
{
    if (s->auth.active) {
        auth_emit(s, MAIL_INCOMPLETE, false, NULL, 0U, tsc);
    }
    s->auth.active = true;
    s->auth.awaiting = s->auth.gap = s->auth.user_trunc = false;
    s->auth.mech = mech;
    s->auth.step = 0U;
    s->auth.user_len = 0U;
    s->auth.tsc = tsc;
    s->auth.seq = next_seq(s);
}

void mail_auth_user(struct mail_session *s, const char *data, uint32_t length)
{
    if (!s->auth.active || data == NULL) {
        return;
    }
    bool trunc = false;
    s->auth.user_len =
        (uint16_t)mail_utf8_copy(s->auth.user, s->worker->cfg.user_limit, data, length, &trunc);
    s->auth.user_trunc = trunc;
    mail_inspect(s, 0U, MAIL_BUF_AUTH_USER, s->auth.user, s->auth.user_len);
}

void mail_auth_finish(struct mail_session *s, bool success, const char *reason, uint32_t length,
                      uint64_t tsc)
{
    if (s->auth.active) {
        auth_emit(s, MAIL_COMPLETE, success, reason, length, tsc);
    }
}

uint8_t mail_sasl_mech(const char *name, uint32_t length)
{
    if (mail_word_eq(name, length, "PLAIN")) {
        return MAIL_SASL_PLAIN;
    }
    if (mail_word_eq(name, length, "LOGIN")) {
        return MAIL_SASL_LOGIN;
    }
    if (mail_word_eq(name, length, "CRAM-MD5")) {
        return MAIL_SASL_CRAM;
    }
    if (mail_word_eq(name, length, "XOAUTH2")) {
        return MAIL_SASL_XOAUTH2;
    }
    if (mail_word_eq(name, length, "OAUTHBEARER")) {
        return MAIL_SASL_OAUTHBEARER;
    }
    return MAIL_SASL_OTHER;
}

static const char *find_byte(const char *p, uint32_t length, char c)
{
    return length == 0U ? NULL : memchr(p, c, length);
}

/* 从客户端 SASL 应答中提取用户名；口令部分直接丢弃。 */
void mail_auth_sasl(struct mail_session *s, const char *line, uint32_t length)
{
    struct mail_auth *a = &s->auth;
    char raw[MAIL_LINE_MAX];
    if (!a->active || a->mech == MAIL_SASL_NONE || a->mech == MAIL_SASL_OTHER) {
        return;
    }
    const uint8_t step = a->step;
    if (a->step < UINT8_MAX) {
        a->step++;
    }
    length = mail_trim(&line, length);
    if (length == 1U && line[0] == '=') {
        return;
    }
    const uint32_t n =
        mail_base64_decode((const uint8_t *)line, length, (uint8_t *)raw, sizeof(raw));
    if (n == 0U) {
        return;
    }
    const char *p = raw, *end;
    uint32_t left = n;
    switch (a->mech) {
    case MAIL_SASL_PLAIN: {
        /* authzid NUL authcid NUL passwd */
        const char *z = find_byte(raw, n, '\0');
        if (z == NULL) {
            return;
        }
        const char *c = z + 1;
        const char *c_end = find_byte(c, (uint32_t)(raw + n - c), '\0');
        if (c_end == NULL) {
            return;
        }
        if (c_end > c) {
            mail_auth_user(s, c, (uint32_t)(c_end - c));
        } else {
            mail_auth_user(s, raw, (uint32_t)(z - raw));
        }
        return;
    }
    case MAIL_SASL_LOGIN:
        if (step == 0U && a->user_len == 0U) {
            mail_auth_user(s, raw, n);
        }
        return;
    case MAIL_SASL_CRAM:
        end = raw + n;
        while (end > raw && end[-1] != ' ') {
            end--;
        }
        if (end > raw + 1) {
            mail_auth_user(s, raw, (uint32_t)(end - raw - 1));
        }
        return;
    case MAIL_SASL_XOAUTH2:
        if (left > 5U && memcmp(p, "user=", 5U) == 0) {
            p += 5;
            left -= 5U;
            end = find_byte(p, left, '\x01');
            mail_auth_user(s, p, end == NULL ? left : (uint32_t)(end - p));
        }
        return;
    default:
        /* OAUTHBEARER：gs2 头 "n,a=user,"。 */
        for (uint32_t i = 0U; i + 2U < n; i++) {
            if ((i == 0U || raw[i - 1U] == ',') && raw[i] == 'a' && raw[i + 1U] == '=') {
                p = raw + i + 2U;
                left = n - i - 2U;
                end = find_byte(p, left, ',');
                mail_auth_user(s, p, end == NULL ? left : (uint32_t)(end - p));
                return;
            }
        }
        return;
    }
}

bool mail_cmd_push(struct mail_session *s, uint8_t type, int8_t txn, const char *tag,
                   uint32_t tag_len, uint64_t tsc)
{
    if (s->cmd_count >= MAIL_CMD_MAX || (tag_len == 0U && s->cmd_lost != 0U)) {
        /* 队列满：新命令不入队。无 tag 协议按顺序配对，丢失命令（及其后的命令）的应答
         * 在队列排空后逐条按未配对消费，保证已入队命令的配对不错位。 */
        if (tag_len == 0U && s->cmd_lost < UINT16_MAX) {
            s->cmd_lost++;
        }
        return false;
    }
    struct mail_cmd *c = &s->cmd[s->cmd_count++];
    c->tsc = tsc;
    c->id = ++s->cmd_next_id;
    if (c->id == 0U) {
        c->id = s->cmd_next_id = 1U;
    }
    c->type = type;
    c->txn = txn;
    c->flag = false;
    c->repeat = 0U;
    c->tag_len = (uint8_t)(tag_len > MAIL_TAG_MAX ? MAIL_TAG_MAX : tag_len);
    if (c->tag_len != 0U) {
        memcpy(c->tag, tag, c->tag_len);
    }
    return true;
}

static void cmd_remove(struct mail_session *s, unsigned i, struct mail_cmd *out)
{
    *out = s->cmd[i];
    if (i + 1U < s->cmd_count) {
        memmove(&s->cmd[i], &s->cmd[i + 1U], sizeof(s->cmd[0]) * (s->cmd_count - i - 1U));
    }
    s->cmd_count--;
}

bool mail_cmd_pop(struct mail_session *s, struct mail_cmd *out)
{
    if (s->cmd_count == 0U) {
        if (s->cmd_lost != 0U) {
            s->cmd_lost--;
        }
        return false;
    }
    if (s->cmd[0].repeat != 0U) {
        s->cmd[0].repeat--;
        *out = s->cmd[0];
        return true;
    }
    cmd_remove(s, 0U, out);
    return true;
}

/* 与队尾同类型、同事务的无 tag 命令合并计数（SMTP 流水线 RCPT）。 */
bool mail_cmd_repeat(struct mail_session *s, uint8_t type, int8_t txn)
{
    if (s->cmd_count == 0U || s->cmd_lost != 0U) {
        return false;
    }
    struct mail_cmd *c = &s->cmd[s->cmd_count - 1U];
    if (c->type != type || c->txn != txn || c->tag_len != 0U || c->repeat == UINT8_MAX) {
        return false;
    }
    c->repeat++;
    return true;
}

bool mail_cmd_take_tag(struct mail_session *s, const char *tag, uint32_t tag_len,
                       struct mail_cmd *out)
{
    for (unsigned i = 0U; i < s->cmd_count; i++) {
        if (s->cmd[i].tag_len == tag_len && memcmp(s->cmd[i].tag, tag, tag_len) == 0) {
            cmd_remove(s, i, out);
            return true;
        }
    }
    return false;
}

void mail_cmd_clear(struct mail_session *s)
{
    s->cmd_count = 0U;
    s->cmd_lost = 0U;
}

static void flush(struct mail_session *s, enum mail_txn_state state, uint64_t tsc)
{
    for (unsigned n = 0U; n < MAIL_TXN_MAX; n++) {
        const int idx = oldest(s);
        if (idx < 0) {
            break;
        }
        mail_txn_emit(s, idx, state, NULL, 0U, tsc);
    }
    if (s->auth.active) {
        auth_emit(s, state, false, NULL, 0U, tsc);
    }
}

void mail_starttls(struct mail_session *s, const char *status, uint32_t length, uint64_t tsc)
{
    s->worker->stats.starttls++;
    s->tls = true;
    int idx = txn_at(s, s->cur) != NULL ? s->cur : mail_txn_new(s, tsc);
    s->txn[idx].starttls = true;
    mail_txn_emit(s, idx, MAIL_INCOMPLETE, status, length, tsc);
    flush(s, MAIL_INCOMPLETE, tsc);
    /* 升级为 TLS 后不再解析密文。 */
    s->abandoned = true;
}

static void abandon(struct mail_session *s, uint64_t tsc)
{
    s->worker->stats.abandoned++;
    flush(s, MAIL_GAP, tsc);
    s->abandoned = true;
}

void mail_content_begin(struct mail_session *s, uint8_t dir, int idx, enum mail_mode mode,
                        uint64_t count)
{
    struct mail_dir *d = &s->dir[dir & 1U];
    struct mail_txn *t = txn_at(s, idx);
    d->mode = (uint8_t)mode;
    d->remaining = count;
    d->txn = t == NULL ? MAIL_NO_TXN : (int8_t)idx;
    d->line_stuffed = false;
    d->mime_enabled = t != NULL;
    if (t == NULL) {
        d->headers = false;
        d->content = 0U;
    } else if (!t->started) {
        for (unsigned i = 0U; i < MAIL_TXN_MAX; i++) {
            if (s->txn[i].active && s->txn[i].hdr_open) {
                /* 信头缓冲每会话一份：新邮件开始前完成旧事务未结束的信头。 */
                s->txn[i].hdr_open = false;
                mail_hdr_finish(s, (int)i);
            }
        }
        t->started = true;
        d->headers = true;
        d->content = 0U;
        s->hdr.id = 0U;
        s->hdr.len = 0U;
        s->hdr.partial = false;
        mail_mime_begin(s, dir, idx);
    } else if (t->hdr_open) {
        /* BDAT 后续块：继续上一块未结束的信头。 */
        t->hdr_open = false;
        d->headers = true;
    } else if (s->proto == MAIL_IMAP) {
        /* 同一 FETCH 的后续信头字面量，逐段提取。 */
        d->headers = true;
        s->hdr.id = 0U;
        s->hdr.len = 0U;
        s->hdr.partial = false;
    }
}

void mail_inspect_flags(struct mail_session *s, uint8_t dir, uint16_t id, const uint8_t *data,
                        uint32_t length, uint16_t flags)
{
    const struct mail_config *c = &s->worker->cfg;
    struct detect_buf buf;
    if (c->inspect != NULL && detect_buf_init(&buf, id, data, length, flags)) {
        c->inspect(c->arg, s->flow, dir, &buf);
    }
}

void mail_inspect(struct mail_session *s, uint8_t dir, uint16_t id, const char *data,
                  uint32_t length)
{
    mail_inspect_flags(s, dir, id, (const uint8_t *)data, length, DETECT_BUF_F_NORMALIZED);
}

static const struct mail_proto_ops *ops(const struct mail_session *s)
{
    return s->proto == MAIL_SMTP   ? &mail_smtp_ops
           : s->proto == MAIL_POP3 ? &mail_pop3_ops
                                   : &mail_imap_ops;
}

static void content_line(struct mail_session *s, uint8_t dir, struct mail_dir *d, const char *line,
                         uint32_t length, bool had_cr, bool has_lf)
{
    if (d->txn < 0) {
        return;
    }
    if (d->headers) {
        if (s->hdr.partial) {
            mail_hdr_join(s, line, length);
            return;
        }
        if (length == 0U) {
            mail_hdr_finish(s, d->txn);
            d->headers = false;
            if (d->mime_enabled) {
                mail_mime_headers_end(s, dir, d->txn);
            }
        } else {
            mail_hdr_line(s, d->txn, line, length);
        }
        return;
    }
    if (!d->mime_enabled) {
        return;
    }
    if (s->mime.partial_len != 0U) {
        const uint16_t plen = s->mime.partial_len;
        s->mime.partial_len = 0U;
        if ((uint32_t)plen + length <= MAIL_LINE_MAX) {
            char merged[MAIL_LINE_MAX];
            memcpy(merged, s->mime.partial, plen);
            if (length != 0U) {
                memcpy(merged + plen, line, length);
            }
            mail_mime_line(s, dir, d->txn, merged, (uint32_t)plen + length, had_cr, has_lf);
            return;
        }
        mail_mime_chunk(s, dir, d->txn, s->mime.partial, plen);
    }
    mail_mime_line(s, dir, d->txn, line, length, had_cr, has_lf);
}

static void flush_long_body(struct mail_session *s, uint8_t dir, struct mail_dir *d)
{
    if (d->len == 0U) {
        return;
    }
    const char *ptr = d->line;
    uint32_t len = d->len;
    if (d->mode == MAIL_MODE_DOT && d->raw == d->len && d->line[0] == '.') {
        d->line_stuffed = true;
        ptr++;
        len--;
    }
    if (s->mime.partial_len != 0U) {
        const uint16_t plen = s->mime.partial_len;
        s->mime.partial_len = 0U;
        mail_mime_chunk(s, dir, d->txn, s->mime.partial, plen);
    }
    mail_mime_chunk(s, dir, d->txn, ptr, len);
    d->len = 0U;
}

static void append(struct mail_session *s, uint8_t dir, struct mail_dir *d, const uint8_t *data,
                   uint32_t n)
{
    const bool body_stream =
        !d->resync && d->mode != MAIL_MODE_CMD && !d->headers && d->txn >= 0 && d->mime_enabled;
    if (body_stream) {
        uint32_t pos = 0U;
        while (pos < n) {
            const uint32_t room = MAIL_LINE_MAX - d->len;
            const uint32_t take = n - pos < room ? n - pos : room;
            memcpy(d->line + d->len, data + pos, take);
            d->len += take;
            d->raw = d->raw + take < d->raw ? UINT32_MAX : d->raw + take;
            pos += take;
            if (d->len == MAIL_LINE_MAX) {
                flush_long_body(s, dir, d);
            }
        }
        return;
    }
    if (!d->resync) {
        const uint32_t room = MAIL_LINE_MAX - d->len;
        const uint32_t take = n < room ? n : room;
        memcpy(d->line + d->len, data, take);
        d->len += take;
        if (take < n && d->raw <= MAIL_LINE_MAX) {
            s->worker->stats.long_lines++;
        }
    }
    d->raw = d->raw + n < d->raw ? UINT32_MAX : d->raw + n;
}

/* 结束一行：去掉行尾 CR，返回内容长度。 */
static uint32_t line_end(const struct mail_session *s, struct mail_dir *d, bool *had_cr)
{
    uint32_t n = d->len;
    const bool cr =
        n != 0U && d->line[n - 1U] == '\r' && (d->raw == d->len || s->mime.in_long_line);
    if (had_cr != NULL) {
        *had_cr = cr;
    }
    return cr ? n - 1U : n;
}

/* SMTP BDAT 非末块：内容在下一块继续。 */
static bool bdat_more(struct mail_session *s, int idx)
{
    const struct mail_txn *t = txn_at(s, idx);
    return s->proto == MAIL_SMTP && t != NULL && !t->body_done;
}

static void finish_content(struct mail_session *s, uint8_t dir, uint8_t mode, uint64_t tsc)
{
    struct mail_dir *d = &s->dir[dir];
    const int idx = d->txn;
    if (mode == MAIL_MODE_COUNT && bdat_more(s, idx)) {
        s->txn[idx].hdr_open = d->headers;
    } else {
        if (d->headers && idx >= 0) {
            mail_hdr_finish(s, idx);
        }
        if (idx >= 0 && d->mime_enabled) {
            mail_mime_finish(s, idx, false);
        }
    }
    d->headers = false;
    d->mime_enabled = false;
    d->line_stuffed = false;
    d->mode = MAIL_MODE_CMD;
    d->txn = MAIL_NO_TXN;
    ops(s)->content_end(s, dir, idx, mode, tsc);
}

/* 计数内容：按行切分，支持信头与 MIME 正文流式解析。 */
static uint32_t count_input(struct mail_session *s, uint8_t dir, const uint8_t *data,
                            uint32_t length, uint64_t tsc)
{
    struct mail_dir *d = &s->dir[dir];
    const uint32_t n = d->remaining < length ? (uint32_t)d->remaining : length;
    uint32_t pos = 0U;
    while (pos < n) {
        const uint8_t *lf = memchr(data + pos, '\n', n - pos);
        const uint32_t end = lf == NULL ? n : (uint32_t)(lf - data) + 1U;
        append(s, dir, d, data + pos, end - pos - (lf != NULL ? 1U : 0U));
        pos = end;
        if (lf != NULL) {
            if (!d->resync) {
                bool had_cr = false;
                const uint32_t m = line_end(s, d, &had_cr);
                content_line(s, dir, d, d->line, m, had_cr, true);
            }
            d->resync = false;
            d->len = d->raw = 0U;
        }
    }
    d->remaining -= n;
    d->content += n;
    if (d->remaining == 0U) {
        if (d->len != 0U && !d->resync) {
            if (d->headers) {
                content_line(s, dir, d, d->line, line_end(s, d, NULL), false, false);
                /* 块边界切开的信头行由下一块首行续接。 */
                s->hdr.partial = bdat_more(s, d->txn);
            } else if (d->mime_enabled && bdat_more(s, d->txn)) {
                if (!s->mime.in_long_line && s->mime.partial_len == 0U &&
                    d->len <= MAIL_MIME_PARTIAL_MAX) {
                    memcpy(s->mime.partial, d->line, d->len);
                    s->mime.partial_len = (uint16_t)d->len;
                } else {
                    flush_long_body(s, dir, d);
                }
            } else {
                content_line(s, dir, d, d->line, d->len, false, false);
            }
        }
        d->resync = false;
        finish_content(s, dir, MAIL_MODE_COUNT, tsc);
        d->len = d->raw = 0U;
    }
    return n;
}

static void dot_line(struct mail_session *s, uint8_t dir, uint64_t tsc)
{
    struct mail_dir *d = &s->dir[dir];
    bool had_cr = false;
    const uint32_t n = line_end(s, d, &had_cr);
    if (!s->mime.in_long_line && n == 1U && d->line[0] == '.' && d->raw <= 2U) {
        finish_content(s, dir, MAIL_MODE_DOT, tsc);
        return;
    }
    const bool stuffed = s->mime.in_long_line ? d->line_stuffed : (n != 0U && d->line[0] == '.');
    const bool strip = !s->mime.in_long_line && stuffed;
    d->content += (uint64_t)d->raw + 1U - (stuffed ? 1U : 0U);
    d->line_stuffed = false;
    content_line(s, dir, d, d->line + (strip ? 1U : 0U), n - (strip ? 1U : 0U), had_cr, true);
}

static void mail_input(struct mail_session *s, uint8_t dir, const uint8_t *data, uint32_t length,
                       uint64_t tsc)
{
    uint32_t pos = 0U;
    /* 每轮至少消费 1 字节，循环次数不超过 length。 */
    while (pos < length && !s->abandoned) {
        struct mail_dir *d = &s->dir[dir];
        if (d->mode == MAIL_MODE_COUNT) {
            if (d->remaining == 0U) {
                finish_content(s, dir, MAIL_MODE_COUNT, tsc);
                continue;
            }
            pos += count_input(s, dir, data + pos, length - pos, tsc);
            continue;
        }
        const uint8_t *lf = memchr(data + pos, '\n', length - pos);
        const uint32_t end = lf == NULL ? length : (uint32_t)(lf - data) + 1U;
        append(s, dir, d, data + pos, end - pos - (lf != NULL ? 1U : 0U));
        pos = end;
        if (lf == NULL) {
            break;
        }
        if (d->resync) {
            d->resync = false;
        } else if (d->mode == MAIL_MODE_DOT) {
            dot_line(s, dir, tsc);
        } else {
            s->worker->stats.lines++;
            ops(s)->line(s, dir, d->line, line_end(s, d, NULL), d->raw > MAIL_LINE_MAX, tsc);
        }
        s->dir[dir].len = s->dir[dir].raw = 0U;
    }
}

static void session_gap(struct mail_session *s, uint8_t dir, uint32_t length, uint64_t tsc)
{
    if (s == NULL || s == &unavailable || s->abandoned || dir > 1U) {
        return;
    }
    s->worker->stats.gaps++;
    for (unsigned i = 0U; i < MAIL_TXN_MAX; i++) {
        s->txn[i].gap |= s->txn[i].active;
    }
    s->auth.gap |= s->auth.active;
    struct mail_dir *d = &s->dir[dir];
    if (d->mode == MAIL_MODE_COUNT) {
        if (length == 0U || length >= d->remaining) {
            abandon(s, tsc);
            return;
        }
        d->remaining -= length;
        d->content += length;
    }
    /* 丢弃半行，从下一个 LF 重新同步；内容中的信头停止解析。 */
    d->resync = true;
    d->line_stuffed = false;
    d->len = d->raw = 0U;
    if (d->mode != MAIL_MODE_CMD) {
        if (d->headers && d->txn >= 0) {
            mail_hdr_finish(s, d->txn);
            d->headers = false;
            if (d->mime_enabled) {
                mail_mime_headers_end(s, dir, d->txn);
            }
        }
        d->headers = false;
        mail_mime_gap(s, dir);
    } else {
        ops(s)->gap(s, dir);
    }
}

static void session_free(struct mail_session *s, uint64_t tsc)
{
    if (s == NULL || s == &unavailable) {
        return;
    }
    struct mail_worker *w = s->worker;
    if (!s->abandoned) {
        flush(s, MAIL_INCOMPLETE, tsc);
    }
    s->flow->cl2.parser_state = NULL;
    s->flow = NULL;
    s->next_free = w->free;
    w->free = s;
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t dir)
{
    struct mail_session *s = ctx->session_state;
    if (s == NULL || s == &unavailable || ctx->flow == NULL || s->flow != ctx->flow || dir > 1U) {
        return PROTO_PARSE_REJECT;
    }
    if (s->abandoned) {
        return PROTO_PARSE_OK;
    }
    const uint64_t tsc = ctx->meta != NULL ? ctx->meta->timestamp_tsc : s->last_tsc;
    s->last_tsc = tsc;
    mail_input(s, dir, data, length, tsc);
    const struct mail_dir *d = &s->dir[dir];
    return d->len != 0U || d->mode != MAIL_MODE_CMD ? PROTO_PARSE_NEED_MORE : PROTO_PARSE_OK;
}

static void reset(struct proto_parse_ctx *ctx)
{
    struct mail_session *s = ctx == NULL ? NULL : ctx->session_state;
    if (s == NULL || s == &unavailable) {
        return;
    }
    if (!s->abandoned) {
        flush(s, MAIL_INCOMPLETE, s->last_tsc);
    }
    session_reset(s);
}

bool mail_smtp_probe(const uint8_t *data, uint32_t length, uint8_t dir);
bool mail_pop3_probe(const uint8_t *data, uint32_t length, uint8_t dir);
bool mail_imap_probe(const uint8_t *data, uint32_t length, uint8_t dir);

static struct mail_session *smtp_init(struct mail_worker *w, struct dp_flow *f)
{
    return session_init(w, f, MAIL_SMTP, MAIL_SMTP_APP_ID);
}
static struct mail_session *pop3_init(struct mail_worker *w, struct dp_flow *f)
{
    return session_init(w, f, MAIL_POP3, MAIL_POP3_APP_ID);
}
static struct mail_session *imap_init(struct mail_worker *w, struct dp_flow *f)
{
    return session_init(w, f, MAIL_IMAP, MAIL_IMAP_APP_ID);
}

static const struct proto_parser parsers[MAIL_PROTO_COUNT] = {
    {.name = "smtp", .app_proto_id = MAIL_SMTP_APP_ID, .parse = parse, .reset = reset},
    {.name = "pop3", .app_proto_id = MAIL_POP3_APP_ID, .parse = parse, .reset = reset},
    {.name = "imap", .app_proto_id = MAIL_IMAP_APP_ID, .parse = parse, .reset = reset},
};

static const struct mail_buffer_desc buffers[MAIL_PROTO_COUNT][MAIL_BUF_COUNT] = {
    {{"smtp.command", MAIL_BUF_COMMAND},
     {"smtp.response", MAIL_BUF_RESPONSE},
     {"smtp.header", MAIL_BUF_HEADER},
     {"smtp.auth_user", MAIL_BUF_AUTH_USER},
     {"smtp.body", MAIL_BUF_BODY}},
    {{"pop3.command", MAIL_BUF_COMMAND},
     {"pop3.response", MAIL_BUF_RESPONSE},
     {"pop3.header", MAIL_BUF_HEADER},
     {"pop3.auth_user", MAIL_BUF_AUTH_USER},
     {"pop3.body", MAIL_BUF_BODY}},
    {{"imap.command", MAIL_BUF_COMMAND},
     {"imap.response", MAIL_BUF_RESPONSE},
     {"imap.header", MAIL_BUF_HEADER},
     {"imap.auth_user", MAIL_BUF_AUTH_USER},
     {"imap.body", MAIL_BUF_BODY}},
};

static const struct mail_parser_entry entries[MAIL_PROTO_COUNT] = {
    {&parsers[MAIL_SMTP], MAIL_SMTP, mail_smtp_probe, smtp_init, session_gap, session_free,
     buffers[MAIL_SMTP], MAIL_BUF_COUNT},
    {&parsers[MAIL_POP3], MAIL_POP3, mail_pop3_probe, pop3_init, session_gap, session_free,
     buffers[MAIL_POP3], MAIL_BUF_COUNT},
    {&parsers[MAIL_IMAP], MAIL_IMAP, mail_imap_probe, imap_init, session_gap, session_free,
     buffers[MAIL_IMAP], MAIL_BUF_COUNT},
};

const struct mail_parser_entry *mail_parser_lookup(uint16_t app_id)
{
    for (unsigned i = 0U; i < MAIL_PROTO_COUNT; i++) {
        if (parsers[i].app_proto_id == app_id) {
            return &entries[i];
        }
    }
    return NULL;
}

static struct mail_session *get_session(struct mail_worker *w, struct dp_flow *flow,
                                        const struct mail_parser_entry *e)
{
    if (w == NULL || flow == NULL) {
        return NULL;
    }
    struct mail_session *s = flow->cl2.parser_state;
    if (s == NULL) {
        return e->session_init(w, flow);
    }
    return s != &unavailable && flow->cl2.app_id == e->parser->app_proto_id && s->worker == w
               ? s
               : NULL;
}

enum proto_parse_status mail_tcp_stream(struct mail_worker *w, struct dp_flow *flow,
                                        uint16_t app_id, const uint8_t *data, uint32_t length,
                                        uint8_t dir, uint64_t tsc)
{
    const struct mail_parser_entry *e = mail_parser_lookup(app_id);
    if (e == NULL || data == NULL || length == 0U || length > PROTO_PARSER_MAX_INPUT || dir > 1U) {
        return PROTO_PARSE_REJECT;
    }
    struct mail_session *s = get_session(w, flow, e);
    if (s == NULL) {
        return PROTO_PARSE_LIMIT;
    }
    struct pkt_meta meta = {.timestamp_tsc = tsc};
    struct proto_parse_ctx ctx = {.flow = flow, .meta = &meta, .session_state = s};
    return proto_parser_run(e->parser, &ctx, data, length, dir);
}

static struct mail_session *owned(struct mail_worker *w, struct dp_flow *flow)
{
    if (w == NULL || flow == NULL || mail_parser_lookup((uint16_t)flow->cl2.app_id) == NULL) {
        return NULL;
    }
    struct mail_session *s = flow->cl2.parser_state;
    if (s == &unavailable) {
        return s;
    }
    return s != NULL && s->worker == w ? s : NULL;
}

void mail_tcp_gap(struct mail_worker *w, struct dp_flow *flow, uint8_t dir, uint32_t length,
                  uint64_t tsc)
{
    session_gap(owned(w, flow), dir, length, tsc);
}

void mail_flow_close(struct mail_worker *w, struct dp_flow *flow, uint64_t tsc)
{
    struct mail_session *s = owned(w, flow);
    if (s == &unavailable) {
        flow->cl2.parser_state = NULL;
    } else {
        session_free(s, tsc);
    }
}

void mail_worker_destroy(struct mail_worker *w, uint64_t tsc)
{
    if (w == NULL) {
        return;
    }
    for (uint32_t i = 0U; i < w->cfg.sessions; i++) {
        if (w->pool[i].flow != NULL) {
            session_free(&w->pool[i], tsc);
        }
    }
    rte_free(w->pool);
    rte_free(w);
}
