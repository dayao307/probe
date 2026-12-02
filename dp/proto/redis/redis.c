/* Redis RESP2/RESP3 命令与应答流式解析。author : devin_ai */
#include <stdint.h>
#include "../db/db_internal.h"

#define REDIS_LINE_MAX 65536U
#define REDIS_ARGS_MAX (1U << 20U)
#define REDIS_BULK_MAX (512ULL << 20U)
#define REDIS_PENDING_MAX (1ULL << 32U)

enum {
    REQ_IDLE,
    REQ_ARRAY,
    REQ_DOLLAR,
    REQ_BULK_HDR,
    REQ_BULK,
    REQ_BULK_CR,
    REQ_BULK_LF,
    REQ_INLINE
};
enum { REP_TYPE, REP_LINE, REP_BULK, REP_BULK_CR, REP_BULK_LF };
enum { K_PLAIN, K_ROWS, K_AUTH, K_SELECT, K_HELLO, K_STOP };

static bool tls(const uint8_t *p) { return p[0] == 22U && p[1] == 3U && p[2] <= 4U; }

static bool digit(uint8_t c) { return c >= '0' && c <= '9'; }

bool redis_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || dir != 0U || n < 4U) {
        return false;
    }
    if (tls(p)) {
        return n >= 5U;
    }
    if (p[0] != '*' || !digit(p[1])) {
        return false;
    }
    for (uint32_t i = 2U; i + 2U < n && i < 16U; ++i) {
        if (p[i] == '\r') {
            return p[i + 1U] == '\n' && p[i + 2U] == '$';
        }
        if (!digit(p[i])) {
            return false;
        }
    }
    return false;
}

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32U) : c; }

static bool word_is(const struct db_redis *r, unsigned i, const char *w)
{
    const size_t n = strlen(w);
    if (r->word_len[i] != n) {
        return false;
    }
    for (size_t k = 0U; k < n; ++k) {
        if (lower(r->word[i][k]) != (uint8_t)w[k]) {
            return false;
        }
    }
    return true;
}

/* 命令到 db_sql_type 与应答语义的映射。 / Map commands to db_sql_type and reply semantics. */
static const struct {
    const char *name;
    enum db_sql_type type;
    uint8_t kind;
} commands[] = {
    {"get", DB_SELECT, K_PLAIN},
    {"mget", DB_SELECT, K_PLAIN},
    {"hget", DB_SELECT, K_PLAIN},
    {"hmget", DB_SELECT, K_PLAIN},
    {"hgetall", DB_SELECT, K_PLAIN},
    {"hkeys", DB_SELECT, K_PLAIN},
    {"hvals", DB_SELECT, K_PLAIN},
    {"hlen", DB_SELECT, K_PLAIN},
    {"hexists", DB_SELECT, K_PLAIN},
    {"lrange", DB_SELECT, K_PLAIN},
    {"llen", DB_SELECT, K_PLAIN},
    {"lindex", DB_SELECT, K_PLAIN},
    {"smembers", DB_SELECT, K_PLAIN},
    {"sismember", DB_SELECT, K_PLAIN},
    {"scard", DB_SELECT, K_PLAIN},
    {"zrange", DB_SELECT, K_PLAIN},
    {"zrangebyscore", DB_SELECT, K_PLAIN},
    {"zrevrange", DB_SELECT, K_PLAIN},
    {"zscore", DB_SELECT, K_PLAIN},
    {"zcard", DB_SELECT, K_PLAIN},
    {"zrank", DB_SELECT, K_PLAIN},
    {"exists", DB_SELECT, K_PLAIN},
    {"keys", DB_SELECT, K_PLAIN},
    {"scan", DB_SELECT, K_PLAIN},
    {"hscan", DB_SELECT, K_PLAIN},
    {"sscan", DB_SELECT, K_PLAIN},
    {"zscan", DB_SELECT, K_PLAIN},
    {"type", DB_SELECT, K_PLAIN},
    {"ttl", DB_SELECT, K_PLAIN},
    {"pttl", DB_SELECT, K_PLAIN},
    {"strlen", DB_SELECT, K_PLAIN},
    {"getrange", DB_SELECT, K_PLAIN},
    {"xrange", DB_SELECT, K_PLAIN},
    {"xread", DB_SELECT, K_PLAIN},
    {"dbsize", DB_SELECT, K_PLAIN},
    {"randomkey", DB_SELECT, K_PLAIN},
    {"lpush", DB_INSERT, K_PLAIN},
    {"rpush", DB_INSERT, K_PLAIN},
    {"sadd", DB_INSERT, K_ROWS},
    {"zadd", DB_INSERT, K_ROWS},
    {"xadd", DB_INSERT, K_PLAIN},
    {"hsetnx", DB_INSERT, K_ROWS},
    {"setnx", DB_INSERT, K_ROWS},
    {"msetnx", DB_INSERT, K_PLAIN},
    {"linsert", DB_INSERT, K_PLAIN},
    {"pfadd", DB_INSERT, K_PLAIN},
    {"geoadd", DB_INSERT, K_ROWS},
    {"set", DB_UPDATE, K_PLAIN},
    {"mset", DB_UPDATE, K_PLAIN},
    {"setex", DB_UPDATE, K_PLAIN},
    {"psetex", DB_UPDATE, K_PLAIN},
    {"hset", DB_UPDATE, K_ROWS},
    {"hmset", DB_UPDATE, K_PLAIN},
    {"append", DB_UPDATE, K_PLAIN},
    {"incr", DB_UPDATE, K_PLAIN},
    {"incrby", DB_UPDATE, K_PLAIN},
    {"incrbyfloat", DB_UPDATE, K_PLAIN},
    {"decr", DB_UPDATE, K_PLAIN},
    {"decrby", DB_UPDATE, K_PLAIN},
    {"hincrby", DB_UPDATE, K_PLAIN},
    {"zincrby", DB_UPDATE, K_PLAIN},
    {"getset", DB_UPDATE, K_PLAIN},
    {"expire", DB_UPDATE, K_ROWS},
    {"pexpire", DB_UPDATE, K_ROWS},
    {"expireat", DB_UPDATE, K_ROWS},
    {"persist", DB_UPDATE, K_ROWS},
    {"rename", DB_UPDATE, K_PLAIN},
    {"lset", DB_UPDATE, K_PLAIN},
    {"setrange", DB_UPDATE, K_PLAIN},
    {"del", DB_DELETE, K_ROWS},
    {"unlink", DB_DELETE, K_ROWS},
    {"hdel", DB_DELETE, K_ROWS},
    {"srem", DB_DELETE, K_ROWS},
    {"zrem", DB_DELETE, K_ROWS},
    {"lrem", DB_DELETE, K_ROWS},
    {"xdel", DB_DELETE, K_ROWS},
    {"lpop", DB_DELETE, K_PLAIN},
    {"rpop", DB_DELETE, K_PLAIN},
    {"spop", DB_DELETE, K_PLAIN},
    {"zpopmin", DB_DELETE, K_PLAIN},
    {"zpopmax", DB_DELETE, K_PLAIN},
    {"getdel", DB_DELETE, K_PLAIN},
    {"ltrim", DB_DELETE, K_PLAIN},
    {"zremrangebyscore", DB_DELETE, K_ROWS},
    {"flushdb", DB_DDL, K_PLAIN},
    {"flushall", DB_DDL, K_PLAIN},
    {"auth", DB_OTHER, K_AUTH},
    {"select", DB_OTHER, K_SELECT},
    {"hello", DB_OTHER, K_HELLO},
    {"subscribe", DB_OTHER, K_STOP},
    {"psubscribe", DB_OTHER, K_STOP},
    {"ssubscribe", DB_OTHER, K_STOP},
    {"monitor", DB_OTHER, K_STOP},
    {"sync", DB_OTHER, K_STOP},
    {"psync", DB_OTHER, K_STOP},
};

static void lookup(const struct db_redis *r, enum db_sql_type *type, uint8_t *kind)
{
    *type = DB_OTHER;
    *kind = K_PLAIN;
    for (size_t i = 0U; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        if (word_is(r, 0U, commands[i].name)) {
            *type = commands[i].type;
            *kind = commands[i].kind;
            return;
        }
    }
}

static void reset_command(struct db_redis *r)
{
    r->arg = 0U;
    r->args = 0U;
    r->sql_len = 0U;
    r->sql_cut = false;
    r->hello = 0U;
    r->redact = false;
    for (unsigned i = 0U; i < 4U; ++i) {
        r->word_len[i] = 0U;
    }
}

/* 参数开始：决定是否脱敏并写入分隔符。 / Start an argument: decide redaction and separator. */
static void arg_begin(struct db_session *s)
{
    struct db_redis *r = &s->wire.redis;
    const uint32_t i = r->arg;
    r->redact = false;
    if (i >= 1U && word_is(r, 0U, "auth")) {
        r->redact = r->inline_cmd || r->args != 3U || i != 1U;
    } else if (r->hello == 2U) {
        r->redact = true;
    }
    r->word_len[i < 4U ? i : 3U] = 0U;
    if (!r->redact && i != 0U) {
        if (r->sql_len < s->w->cfg.sql_max) {
            r->sql[r->sql_len++] = ' ';
        } else {
            r->sql_cut = true;
        }
    }
}

static void arg_bytes(struct db_session *s, const uint8_t *p, uint32_t n)
{
    struct db_redis *r = &s->wire.redis;
    const uint32_t w = r->arg < 4U ? r->arg : 3U;
    const bool quote = r->inline_cmd && n == 1U && (*p == '"' || *p == '\'');
    if (!quote && (!r->redact || (r->inline_cmd && r->arg == 1U))) {
        const uint32_t room = DB_NAME_MAX - r->word_len[w];
        const uint32_t take = n < room ? n : room;
        memcpy(r->word[w] + r->word_len[w], p, take);
        r->word_len[w] = (uint16_t)(r->word_len[w] + take);
    }
    if (r->redact) {
        return;
    }
    const uint32_t room = s->w->cfg.sql_max - r->sql_len;
    const uint32_t take = n < room ? n : room;
    memcpy(r->sql + r->sql_len, p, take);
    r->sql_len += take;
    if (take < n) {
        r->sql_cut = true;
    }
}

static void arg_end(struct db_session *s)
{
    struct db_redis *r = &s->wire.redis;
    if (word_is(r, 0U, "hello") && r->arg >= 1U) {
        const unsigned i = r->arg < 4U ? r->arg : 3U;
        if (r->hello == 1U) {
            r->change_len = r->word_len[i];
            memcpy(r->change, r->word[i], r->change_len);
            r->hello = 2U;
        } else if (r->hello == 2U) {
            r->hello = 3U;
        } else if (r->hello == 0U && word_is(r, i, "auth")) {
            r->hello = 1U;
        }
    }
    ++r->arg;
}

static void command_end(struct db_session *s)
{
    struct db_redis *r = &s->wire.redis;
    if (r->arg == 0U) {
        return;
    }
    enum db_sql_type type;
    uint8_t kind;
    lookup(r, &type, &kind);
    if (kind == K_AUTH) {
        const unsigned u = r->arg == 3U ? 1U : 0U;
        r->change_len = u != 0U ? r->word_len[1] : 7U;
        memcpy(r->change, u != 0U ? r->word[1] : (const uint8_t *)"default", r->change_len);
        memset(r->word[1], 0, sizeof(r->word) - sizeof(r->word[0]));
    } else if (kind == K_HELLO && r->hello < 2U) {
        kind = K_PLAIN;
    }
    struct db_txn *t = db_statement(s, r->sql, r->sql_len, false, r->sql_cut);
    if (t != NULL) {
        t->sql_type = type;
        r->kind[t - s->pending] = kind;
        if (kind == K_AUTH || kind == K_HELLO) {
            r->change_kind = kind;
            r->change_seq = t->seq;
        }
    }
    if (kind == K_SELECT && r->arg >= 2U) {
        if (t != NULL) {
            r->prev_len = s->identity.name_len;
            memcpy(r->prev, s->identity.name, r->prev_len);
            r->prev_seq = t->seq;
            r->prev_set = true;
        }
        db_identity_set(s, false, r->word[1], r->word_len[1], false);
    }
    reset_command(r);
}

/* 读取十进制头部行，返回消费字节或 UINT32_MAX 表示错误。 / Read a decimal header line. */
static uint32_t number(struct db_redis_num *r, const uint8_t *p, uint32_t n, bool *done)
{
    *done = false;
    for (uint32_t i = 0U; i < n; ++i) {
        const uint8_t c = p[i];
        if (c == '\n') {
            if (r->line == 0U) {
                return UINT32_MAX;
            }
            *done = true;
            return i + 1U;
        }
        if (++r->line > 24U) {
            return UINT32_MAX;
        }
        if (c == '\r') {
            continue;
        }
        if (c == '-' && r->line == 1U) {
            r->negative = true;
        } else if (digit(c) && r->value <= (UINT64_MAX - 9U) / 10U) {
            r->value = r->value * 10U + (uint64_t)(c - '0');
        } else {
            return UINT32_MAX;
        }
    }
    return n;
}

static enum proto_parse_status request(struct db_session *s, const uint8_t *p, uint32_t n)
{
    struct db_redis *r = &s->wire.redis;
    struct db_redis_num *q = &r->num[0];
    for (uint32_t pos = 0U; pos < n && !s->stopped;) {
        bool done;
        uint32_t used;
        switch (r->req) {
        case REQ_IDLE:
            if (s->seq == 0U && s->count == 0U && p[pos] == 22U) {
                db_handshake(s, true);
                return PROTO_PARSE_OK;
            }
            reset_command(r);
            q->line = 0U;
            q->value = 0U;
            q->negative = false;
            if (p[pos] == '*') {
                r->inline_cmd = false;
                r->req = REQ_ARRAY;
                ++pos;
            } else if (p[pos] == '\r' || p[pos] == '\n') {
                ++pos;
            } else {
                r->inline_cmd = true;
                r->word_space = true;
                r->req = REQ_INLINE;
            }
            break;
        case REQ_ARRAY:
        case REQ_BULK_HDR:
            used = number(q, p + pos, n - pos, &done);
            if (used == UINT32_MAX) {
                return PROTO_PARSE_REJECT;
            }
            pos += used;
            if (!done) {
                break;
            }
            if (r->req == REQ_ARRAY) {
                if (q->negative || q->value == 0U) {
                    r->req = REQ_IDLE;
                    break;
                }
                if (q->value > REDIS_ARGS_MAX) {
                    return PROTO_PARSE_LIMIT;
                }
                r->args = (uint32_t)q->value;
                r->req = REQ_DOLLAR;
                break;
            }
            if (q->negative || q->value > REDIS_BULK_MAX) {
                return q->negative ? PROTO_PARSE_REJECT : PROTO_PARSE_LIMIT;
            }
            q->bulk = q->value;
            arg_begin(s);
            r->req = q->bulk == 0U ? REQ_BULK_CR : REQ_BULK;
            break;
        case REQ_BULK: {
            const uint32_t take = (uint64_t)(n - pos) < q->bulk ? n - pos : (uint32_t)q->bulk;
            arg_bytes(s, p + pos, take);
            pos += take;
            q->bulk -= take;
            if (q->bulk == 0U) {
                r->req = REQ_BULK_CR;
            }
            break;
        }
        case REQ_BULK_CR:
            if (p[pos++] != '\r') {
                return PROTO_PARSE_REJECT;
            }
            r->req = REQ_BULK_LF;
            break;
        case REQ_BULK_LF:
            if (p[pos++] != '\n') {
                return PROTO_PARSE_REJECT;
            }
            arg_end(s);
            if (r->arg == r->args) {
                command_end(s);
                r->req = REQ_IDLE;
            } else {
                r->req = REQ_DOLLAR;
            }
            break;
        case REQ_DOLLAR:
            if (p[pos++] != '$') {
                return PROTO_PARSE_REJECT;
            }
            q->line = 0U;
            q->value = 0U;
            q->negative = false;
            r->req = REQ_BULK_HDR;
            break;
        case REQ_INLINE: {
            const uint8_t c = p[pos++];
            if (++q->line > REDIS_LINE_MAX) {
                return PROTO_PARSE_LIMIT;
            }
            if (c == '\n') {
                if (!r->word_space) {
                    arg_end(s);
                }
                r->args = r->arg;
                command_end(s);
                r->req = REQ_IDLE;
            } else if (c == ' ' || c == '\t' || c == '\r') {
                if (!r->word_space) {
                    arg_end(s);
                    r->word_space = true;
                }
            } else {
                if (r->word_space) {
                    arg_begin(s);
                    r->word_space = false;
                }
                arg_bytes(s, &c, 1U);
            }
            break;
        }
        default:
            return PROTO_PARSE_REJECT;
        }
    }
    return PROTO_PARSE_OK;
}

static void reply_done(struct db_session *s)
{
    struct db_redis *r = &s->wire.redis;
    struct db_txn *t = db_front(s);
    if (r->attr || (r->push && (t == NULL || r->kind[s->oldest] != K_STOP))) {
        r->attr = false;
        r->push = false;
        return;
    }
    r->push = false;
    uint8_t kind = K_PLAIN;
    if (t != NULL) {
        kind = r->kind[s->oldest];
        const bool selected = r->prev_set && t->seq == r->prev_seq;
        r->prev_set = r->prev_set && !selected;
        if (r->error) {
            if (selected) {
                db_identity_set(s, false, r->prev, r->prev_len, false);
            }
            db_result(s, -1, r->msg, r->msg_len, r->msg_cut);
        } else {
            db_result(s, 0, NULL, 0U, false);
            if (kind == K_ROWS && r->top == ':' && !r->num[1].negative) {
                db_rows(s, r->num[1].value);
            }
            if (t->seq == r->change_seq && r->change_kind != K_PLAIN) {
                db_identity_set(s, true, r->change, r->change_len, false);
                r->change_kind = K_PLAIN;
            }
        }
    }
    db_finish(s);
    if (kind == K_STOP && !r->error) {
        s->stopped = true;
    }
}

static void element_done(struct db_session *s)
{
    struct db_redis *r = &s->wire.redis;
    if (r->pending != 0U && --r->pending == 0U) {
        reply_done(s);
    }
}

static enum proto_parse_status response(struct db_session *s, const uint8_t *p, uint32_t n)
{
    struct db_redis *r = &s->wire.redis;
    struct db_redis_num *q = &r->num[1];
    for (uint32_t pos = 0U; pos < n && !s->stopped;) {
        switch (r->rep) {
        case REP_TYPE: {
            const uint8_t c = p[pos++];
            if (r->pending == 0U) {
                r->pending = 1U;
                r->top = c;
                r->error = c == '-' || c == '!';
                r->msg_len = 0U;
                r->msg_cut = false;
                r->attr = c == '|';
                r->push = c == '>';
            }
            if (strchr("+-:$*_#,(!=%~>|", c) == NULL || c == '\0') {
                return PROTO_PARSE_REJECT;
            }
            r->reply_type = c;
            q->line = 0U;
            q->value = 0U;
            q->negative = false;
            r->rep = REP_LINE;
            break;
        }
        case REP_LINE: {
            const uint8_t t = r->reply_type;
            const bool numeric = strchr(":$*!=%~>|", t) != NULL;
            if (numeric) {
                bool done;
                const uint32_t used = number(q, p + pos, n - pos, &done);
                if (used == UINT32_MAX) {
                    return PROTO_PARSE_REJECT;
                }
                pos += used;
                if (!done) {
                    break;
                }
            } else {
                const uint8_t c = p[pos++];
                if (++q->line > REDIS_LINE_MAX) {
                    return PROTO_PARSE_LIMIT;
                }
                if (c != '\n') {
                    if (c != '\r' && t == '-' && r->pending == 1U && r->top == '-') {
                        if (r->msg_len < s->w->cfg.msg_max) {
                            r->msg[r->msg_len++] = c;
                        } else {
                            r->msg_cut = true;
                        }
                    }
                    break;
                }
            }
            r->rep = REP_TYPE;
            if (t == ':' || t == '+' || t == '-' || t == '_' || t == '#' || t == ',' || t == '(' ||
                q->negative) {
                element_done(s);
            } else if (t == '$' || t == '!' || t == '=') {
                q->bulk = q->value;
                if (q->bulk > REDIS_BULK_MAX) {
                    return PROTO_PARSE_LIMIT;
                }
                r->rep = q->bulk == 0U ? REP_BULK_CR : REP_BULK;
            } else {
                const uint64_t mult = t == '%' || t == '|' ? 2U : 1U;
                if (q->value > REDIS_PENDING_MAX / mult ||
                    r->pending > REDIS_PENDING_MAX - q->value * mult) {
                    return PROTO_PARSE_LIMIT;
                }
                r->pending += q->value * mult;
                element_done(s);
            }
            break;
        }
        case REP_BULK: {
            const uint32_t take = (uint64_t)(n - pos) < q->bulk ? n - pos : (uint32_t)q->bulk;
            if (r->reply_type == '!' && r->pending == 1U) {
                const uint32_t room = s->w->cfg.msg_max - r->msg_len;
                const uint32_t copy = take < room ? take : room;
                memcpy(r->msg + r->msg_len, p + pos, copy);
                r->msg_len = (uint16_t)(r->msg_len + copy);
                r->msg_cut = r->msg_cut || copy < take;
            }
            pos += take;
            q->bulk -= take;
            if (q->bulk == 0U) {
                r->rep = REP_BULK_CR;
            }
            break;
        }
        case REP_BULK_CR:
            if (p[pos++] != '\r') {
                return PROTO_PARSE_REJECT;
            }
            r->rep = REP_BULK_LF;
            break;
        case REP_BULK_LF:
            if (p[pos++] != '\n') {
                return PROTO_PARSE_REJECT;
            }
            r->rep = REP_TYPE;
            element_done(s);
            break;
        default:
            return PROTO_PARSE_REJECT;
        }
    }
    return PROTO_PARSE_OK;
}

enum proto_parse_status redis_parse(struct db_session *s, uint8_t dir, const uint8_t *p, uint32_t n)
{
    return dir == 0U ? request(s, p, n) : response(s, p, n);
}
