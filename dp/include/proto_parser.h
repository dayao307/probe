#ifndef PROBE_PROTO_PARSER_H
#define PROBE_PROTO_PARSER_H

#include <stdbool.h>
#include <stdint.h>

#include "flow.h"
#include "pkt_meta.h"

#define PROTO_PARSER_MAX_INPUT (1024U * 1024U)

enum proto_parse_status {
    PROTO_PARSE_OK = 0,
    PROTO_PARSE_NEED_MORE,
    PROTO_PARSE_REJECT,
    PROTO_PARSE_LIMIT,
};

struct proto_parse_ctx {
    struct dp_flow *flow;
    struct pkt_meta *meta;
    void *session_state;
};

struct proto_parser {
    const char *name;
    uint16_t app_proto_id;
    enum proto_parse_status (*parse)(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t direction);
    void (*reset)(struct proto_parse_ctx *ctx);
};

bool proto_parser_valid(const struct proto_parser *parser);
enum proto_parse_status proto_parser_run(const struct proto_parser *parser,
                                         struct proto_parse_ctx *ctx, const uint8_t *data,
                                         uint32_t length, uint8_t direction);

#endif
