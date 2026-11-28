/*
 * 解析器接口适配层。冻结的 proto_parser 只有 parse/reset；probe、session_init、gap、
 * session_free、buffers 通过 http_parser_ops 提供，待 docs/interface-change/T31-解析器扩展回调.md
 * 获批后并入公共结构。ctx->session_state 指向调用方从内存池取得的 http_session。
 */
#include "http.h"
#include "pkt_meta.h"

static enum proto_parse_status http_parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                          uint32_t length, uint8_t direction)
{
    struct http_session *s = ctx->session_state;
    if (s == NULL) {
        return PROTO_PARSE_REJECT;
    }
    const uint64_t tsc = ctx->meta != NULL ? ctx->meta->timestamp_tsc : 0U;
    return http_session_parse(s, data, length, direction, tsc);
}

static void http_reset(struct proto_parse_ctx *ctx)
{
    struct http_session *s = ctx->session_state;
    if (s == NULL || s->worker == NULL) {
        return;
    }
    struct http_worker *w = s->worker;
    struct dp_flow *flow = s->flow;
    const uint64_t id = s->session_id;
    http_session_end(s);
    http_session_init(s, w, flow, id);
}

static void http_gap(struct proto_parse_ctx *ctx, uint8_t direction, uint32_t seq, uint32_t length)
{
    (void)seq;
    http_session_gap(ctx->session_state, direction, length);
}

static void http_free(struct proto_parse_ctx *ctx) { http_session_end(ctx->session_state); }

static uint32_t http_buffers(struct proto_parse_ctx *ctx, uint8_t direction, struct detect_buf *out,
                             uint32_t capacity)
{
    return http_session_buffers(ctx->session_state, direction, out, capacity);
}

#define REQ 1U
#define RESP 2U

const struct http_buffer_desc http_buffer_descs[] = {
    {HTTP_BUF_METHOD, REQ, "http.method"},
    {HTTP_BUF_URI, REQ, "http.uri"},
    {HTTP_BUF_URI_RAW, REQ, "http.uri.raw"},
    {HTTP_BUF_URI_PATH, REQ, "http.uri_path"},
    {HTTP_BUF_HOST, REQ, "http.host"},
    {HTTP_BUF_HOST_RAW, REQ, "http.host.raw"},
    {HTTP_BUF_USER_AGENT, REQ, "http.user_agent"},
    {HTTP_BUF_COOKIE, REQ, "http.cookie"},
    {HTTP_BUF_REFERER, REQ, "http.referer"},
    {HTTP_BUF_CONTENT_TYPE, REQ | RESP, "http.content_type"},
    {HTTP_BUF_HEADER, REQ | RESP, "http.header"},
    {HTTP_BUF_REQUEST_BODY, REQ, "http.request_body"},
    {HTTP_BUF_STAT_CODE, RESP, "http.stat_code"},
    {HTTP_BUF_SERVER, RESP, "http.server"},
    {HTTP_BUF_LOCATION, RESP, "http.location"},
    {HTTP_BUF_RESPONSE_BODY, RESP, "http.response_body"},
};

const uint32_t http_buffer_desc_count =
    (uint32_t)(sizeof(http_buffer_descs) / sizeof(http_buffer_descs[0]));

const struct proto_parser http_proto_parser = {
    .name = "http",
    .app_proto_id = HTTP_APP_PROTO_ID,
    .parse = http_parse,
    .reset = http_reset,
};

const struct http_parser_ops http_parser_ops = {
    .base = &http_proto_parser,
    .probe = http_probe,
    .session_init = http_session_init,
    .gap = http_gap,
    .session_free = http_free,
    .buffers = http_buffers,
    .buffer_descs = http_buffer_descs,
    .buffer_desc_count = (uint32_t)(sizeof(http_buffer_descs) / sizeof(http_buffer_descs[0])),
    .session_size = (uint32_t)sizeof(struct http_session),
};
