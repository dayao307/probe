/* author : devin_ai */
#include "http2_internal.h"

static enum proto_parse_status parse(struct proto_parse_ctx *c, const uint8_t *p, uint32_t n,
                                     uint8_t direction)
{
    return http2_parse(c->session_state, p, n, direction,
                       c->meta != NULL ? c->meta->timestamp_tsc : 0U);
}

static void reset(struct proto_parse_ctx *c)
{
    struct http2_session *s = c->session_state;
    if (s != NULL) {
        const struct http2_config *cfg = s->cfg;
        const uint64_t id = s->session_id;
        http2_end(s, HTTP_TXN_INCOMPLETE);
        http2_init(s, cfg, id);
    }
}

static void gap(struct proto_parse_ctx *c, uint8_t direction, uint32_t seq, uint32_t length)
{
    (void)direction;
    (void)seq;
    http2_gap(c->session_state, length);
}

static void free_session(struct proto_parse_ctx *c)
{
    http2_end(c->session_state, HTTP_TXN_INCOMPLETE);
}

static uint32_t buffers(struct proto_parse_ctx *c, uint8_t d, struct detect_buf *out, uint32_t cap)
{
    return http2_buffers(c->session_state, d, out, cap);
}

const struct proto_parser http2_registry[1] = {
    {.name = "http2", .app_proto_id = HTTP2_APP_PROTO_ID, .parse = parse, .reset = reset},
};

const struct http2_ops http2_parser_ops = {
    .base = &http2_registry[0],
    .probe = http2_probe,
    .session_init = http2_init,
    .gap = gap,
    .session_free = free_session,
    .buffers = buffers,
    .buffer_descs = http_buffer_descs,
    .session_size = sizeof(struct http2_session),
};

static uint16_t process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                        uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    struct http2_stage_ctx *state = ctx->user_data;
    if (state->lookup == NULL) {
        return 0U;
    }
    for (uint16_t i = 0U; i < count; ++i) {
        struct rte_mbuf *m = packets[i];
        next[i] = DP_NEXT_CONTINUE;
        if (m == NULL || m->pool == NULL || rte_pktmbuf_priv_size(m->pool) < PKT_META_PRIV_SIZE) {
            ++state->rejected;
            next[i] = DP_NEXT_DROP;
            continue;
        }
        struct pkt_meta *meta = pkt_meta_from_mbuf(m);
        if (meta->payload_length == 0U || meta->app_proto_id != HTTP2_APP_PROTO_ID) {
            continue;
        }
        struct http2_session *s = state->lookup(state->arg, meta);
        if (s == NULL) {
            ++state->rejected;
            continue;
        }
        if (m->buf_addr == NULL || m->data_off > m->buf_len ||
            m->data_len > m->buf_len - m->data_off || meta->payload_offset > m->data_len ||
            meta->payload_length > m->data_len - meta->payload_offset) {
            ++state->rejected;
            http2_gap(s, meta->payload_length);
            continue;
        }
        struct proto_parse_ctx parser = {.flow = meta->flow, .meta = meta, .session_state = s};
        const uint8_t *p = rte_pktmbuf_mtod_offset(m, const uint8_t *, meta->payload_offset);
        const enum proto_parse_status rc = proto_parser_run(http2_parser_ops.base, &parser, p,
                                                            meta->payload_length, meta->direction);
        state->rejected += rc == PROTO_PARSE_REJECT || rc == PROTO_PARSE_LIMIT;
    }
    return count;
}

const struct dp_stage http2_stage = {
    .name = "http2",
    .process = process,
    .flags = DP_STAGE_F_MULTI_INSTANCE,
};
