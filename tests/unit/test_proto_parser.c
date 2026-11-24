#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>

#include <cmocka.h>

#include "proto_parser.h"

static enum proto_parse_status stub_parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                          uint32_t length, uint8_t direction)
{
    (void)ctx;
    (void)data;
    (void)direction;
    return length == 1U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}

static void test_parser_validation_and_bounds(void **state)
{
    const struct proto_parser parser = {
        .name = "stub",
        .app_proto_id = 1U,
        .parse = stub_parse,
    };
    struct proto_parse_ctx ctx = {0};
    const uint8_t byte = 0x41U;

    (void)state;
    assert_true(proto_parser_valid(&parser));
    assert_int_equal(proto_parser_run(&parser, &ctx, &byte, 1U, 0U), PROTO_PARSE_OK);
    assert_int_equal(proto_parser_run(&parser, &ctx, &byte, 0U, 0U), PROTO_PARSE_NEED_MORE);
    assert_int_equal(proto_parser_run(&parser, &ctx, &byte, PROTO_PARSER_MAX_INPUT + 1U, 0U),
                     PROTO_PARSE_LIMIT);
    assert_int_equal(proto_parser_run(&parser, &ctx, NULL, 1U, 0U), PROTO_PARSE_REJECT);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parser_validation_and_bounds),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
