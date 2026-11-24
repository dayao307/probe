#include "proto_parser.h"

bool proto_parser_valid(const struct proto_parser *parser)
{
    return parser != NULL && parser->name != NULL && parser->parse != NULL;
}

enum proto_parse_status proto_parser_run(const struct proto_parser *parser,
                                         struct proto_parse_ctx *ctx, const uint8_t *data,
                                         uint32_t length, uint8_t direction)
{
    if (!proto_parser_valid(parser) || ctx == NULL || (data == NULL && length != 0U)) {
        return PROTO_PARSE_REJECT;
    }
    if (length > PROTO_PARSER_MAX_INPUT) {
        return PROTO_PARSE_LIMIT;
    }
    return parser->parse(ctx, data, length, direction);
}
