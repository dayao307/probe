/* T37 会话池、生命周期和检测缓冲区。author : devin_ai */

#include "remote_internal.h"

#include <stdatomic.h>
#include <stdio.h>
#include <rte_malloc.h>

static const uint16_t limits[] = {256U, 256U, 128U, 128U, 256U, 128U};

void remote_config_default(struct remote_config *cfg, uint64_t hz)
{
    *cfg = (struct remote_config){.sessions = 64U, .tsc_hz = hz};
    memcpy(cfg->limits, limits, sizeof(limits));
}

struct remote_worker *remote_worker_create(const struct remote_config *cfg)
{
    if (cfg == NULL || cfg->sessions == 0U || cfg->sessions > 65536U || cfg->tsc_hz == 0U ||
        cfg->tsc_hz > UINT64_MAX / 1000U) {
        return NULL;
    }
    for (unsigned i = 0; i < REMOTE_FIELD_COUNT; ++i) {
        if (cfg->limits[i] > limits[i]) {
            return NULL;
        }
    }
    struct remote_worker *w = rte_zmalloc("remote-worker", sizeof(*w), RTE_CACHE_LINE_SIZE);
    if (w == NULL) {
        return NULL;
    }
    w->cfg = *cfg;
    static _Atomic uint32_t next_pool;
    char name[RTE_MEMPOOL_NAMESIZE];
    (void)snprintf(name, sizeof(name), "remote_%u",
                   atomic_fetch_add_explicit(&next_pool, 1U, memory_order_relaxed));
    w->pool =
        rte_mempool_create(name, cfg->sessions, sizeof(struct remote_session), 0U, 0U, NULL, NULL,
                           NULL, NULL, SOCKET_ID_ANY, RTE_MEMPOOL_F_SP_PUT | RTE_MEMPOOL_F_SC_GET);
    if (w->pool == NULL) {
        rte_free(w);
        return NULL;
    }
    return w;
}

void remote_worker_destroy(struct remote_worker *w)
{
    if (w != NULL) {
        rte_mempool_free(w->pool);
        rte_free(w);
    }
}

const struct remote_stats *remote_worker_stats(const struct remote_worker *w) { return &w->stats; }
size_t remote_session_size(void) { return sizeof(struct remote_session); }

struct remote_session *remote_session_init(struct remote_worker *w, enum remote_proto type,
                                           struct dp_flow *flow, const struct pkt_meta *meta)
{
    if (w == NULL || (unsigned)type >= REMOTE_COUNT || flow == NULL || meta == NULL ||
        meta->key.l4_proto != 6U || meta->direction > 1U || flow->cl2.parser_state != NULL) {
        return NULL;
    }
    struct remote_session *s;
    if (rte_mempool_get(w->pool, (void **)&s) != 0) {
        w->stats.session_full++;
        return NULL;
    }
    memset(s, 0, offsetof(struct remote_session, dir));
    memset(&s->dir[0], 0, offsetof(struct remote_dir, bytes));
    memset(&s->dir[1], 0, offsetof(struct remote_dir, bytes));
    s->worker = w;
    s->flow = flow;
    s->started = meta->timestamp_tsc;
    s->proto = type;
    s->rec.session_id = flow->cl0.session_id;
    s->rec.txn_seq = 1U;
    s->rec.proto = type;
    flow->cl2.parser_state = s;
    flow->cl2.app_id = remote_registry[type].parser->app_proto_id;
    return s;
}

void remote_text_set(struct remote_session *s, enum remote_field field, uint8_t dir,
                     const uint8_t *p, uint16_t len, bool truncated)
{
    struct remote_text *text = &s->rec.fields[field];
    text->len = RTE_MIN(len, s->worker->cfg.limits[field]);
    text->truncated = truncated || len > text->len;
    for (uint16_t i = 0; i < text->len; ++i) {
        text->bytes[i] = p[i] >= 0x20U && p[i] <= 0x7eU ? p[i] : '?';
    }
    if (s->worker->cfg.inspect != NULL && text->len != 0U) {
        struct detect_buf buffer;
        const uint16_t flags = text->truncated ? DETECT_BUF_F_TRUNCATED : 0U;
        if (detect_buf_init(&buffer, REMOTE_BUFFER_ID(field), text->bytes, text->len, flags)) {
            s->worker->cfg.inspect(s->worker->cfg.arg, s->flow, dir, &buffer);
        }
    }
}

void remote_auth_result(struct remote_session *s, enum remote_auth auth) { s->rec.auth = auth; }

static uint64_t elapsed_ms(const struct remote_session *s, uint64_t time)
{
    const struct remote_config *cfg = &s->worker->cfg;
    const uint64_t elapsed = time >= s->started ? time - s->started : 0U;
    const uint64_t sec = elapsed / cfg->tsc_hz;
    return sec >= UINT64_MAX / 1000U ? UINT64_MAX
                                     : sec * 1000U + (elapsed % cfg->tsc_hz) * 1000U / cfg->tsc_hz;
}

static void emit(struct remote_session *s, enum remote_state state, uint64_t time, bool final)
{
    const struct remote_config *cfg = &s->worker->cfg;
    s->rec.state = state;
    s->rec.tsc = time;
    s->rec.duration_ms = elapsed_ms(s, time);
    s->rec.is_final = final;
    if (cfg->emit != NULL && !cfg->emit(cfg->arg, &s->rec)) {
        s->worker->stats.event_drop++;
    }
}

void remote_gap(struct remote_session *s, uint64_t time)
{
    (void)time;
    if (s != NULL && !s->stopped && !s->complete) {
        s->worker->stats.gaps++;
        s->gap = true;
        s->stopped = true;
    }
}

void remote_session_free(struct remote_session *s, enum remote_state state, uint64_t time)
{
    if (s == NULL) {
        return;
    }
    if (s->observed) {
        emit(s,
             s->gap                    ? REMOTE_GAP
             : s->complete             ? REMOTE_COMPLETE
             : state == REMOTE_TIMEOUT ? REMOTE_TIMEOUT
                                       : REMOTE_INCOMPLETE,
             time, true);
    }
    s->flow->cl2.parser_state = NULL;
    rte_mempool_put(s->worker->pool, s);
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data, uint32_t len,
                                     uint8_t dir)
{
    struct remote_session *s = ctx->session_state;
    if (s == NULL || dir > 1U || s->stopped || (data == NULL && len != 0U)) {
        return PROTO_PARSE_REJECT;
    }
    if (len == 0U || s->complete) {
        return PROTO_PARSE_OK;
    }
    if (len > PROTO_PARSER_MAX_INPUT) {
        s->worker->stats.input_limit++;
        return PROTO_PARSE_LIMIT;
    }
    static enum proto_parse_status (*const handlers[])(
        struct remote_session *, uint8_t, const uint8_t *, uint32_t) = {ssh_parse, telnet_parse,
                                                                        rdp_parse, vnc_parse};
    const enum proto_parse_status status = handlers[s->proto](s, dir, data, len);
    if (status == PROTO_PARSE_REJECT || status == PROTO_PARSE_LIMIT) {
        s->stopped = true;
        if (status == PROTO_PARSE_REJECT) {
            s->worker->stats.bad_frame++;
        } else {
            s->worker->stats.input_limit++;
        }
    }
    const uint64_t time = ctx->meta == NULL ? s->started : ctx->meta->timestamp_tsc;
    if (!s->rec.has_response && (s->complete || s->rec.auth != REMOTE_UNKNOWN)) {
        s->rec.resp_time_ms = elapsed_ms(s, time);
        s->rec.has_response = true;
    }
    if (s->rec.auth != REMOTE_UNKNOWN && !s->notified) {
        s->notified = true;
        emit(s, REMOTE_COMPLETE, time, false);
    }
    return status;
}

static void reset(struct proto_parse_ctx *ctx)
{
    remote_gap(ctx->session_state, ctx->meta == NULL ? 0U : ctx->meta->timestamp_tsc);
}

static const struct proto_parser parsers[] = {
    {"ssh", 92U, parse, reset},
    {"telnet", 77U, parse, reset},
    {"rdp", 88U, parse, reset},
    {"vnc", 89U, parse, reset},
};

#define BUF(x) REMOTE_BUFFER_ID(REMOTE_##x)
static const uint16_t ssh_buffers[] = {BUF(CLIENT_VER), BUF(SERVER_VER), BUF(HASSH),
                                       BUF(HASSH_SERVER)};
static const uint16_t telnet_buffers[] = {BUF(USER)};
static const uint16_t rdp_buffers[] = {BUF(USER), BUF(SECURITY)};
static const uint16_t vnc_buffers[] = {BUF(CLIENT_VER), BUF(SERVER_VER), BUF(SECURITY)};
#define ENTRY(proto, name)                                                                         \
    {                                                                                              \
        &parsers[proto], name##_probe, remote_session_init, remote_gap, remote_session_free,       \
            name##_buffers, RTE_DIM(name##_buffers)                                                \
    }
const struct remote_entry remote_registry[REMOTE_COUNT] = {
    ENTRY(REMOTE_SSH, ssh),
    ENTRY(REMOTE_TELNET, telnet),
    ENTRY(REMOTE_RDP, rdp),
    ENTRY(REMOTE_VNC, vnc),
};
