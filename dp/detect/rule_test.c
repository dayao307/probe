/* author : devin_ai */

#include "rule.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#define HEADER "alert tcp any any -> any any ("

static struct rule *parse(const char *input)
{
    struct rule *rule = NULL;
    struct rule_error error;
    const enum rule_status status =
        rule_parse((const uint8_t *)input, strlen(input), &rule, &error);
    if (status != RULE_OK)
        print_error("Rule error at %zu: %s\n", error.offset, error.reason);
    assert_int_equal(status, RULE_OK);
    assert_non_null(rule);
    assert_null(error.reason);
    return rule;
}

static void span(const struct rule *rule, struct rule_span s, const char *expected)
{
    assert_int_equal(s.length, strlen(expected));
    assert_memory_equal(rule->bytes + s.offset, expected, s.length);
}

static void rejects(const char *input, enum rule_status expected, const char *reason)
{
    struct rule *rule = NULL;
    struct rule_error error;
    const size_t length = strlen(input);
    assert_int_equal(rule_parse((const uint8_t *)input, length, &rule, &error), expected);
    assert_null(rule);
    assert_true(error.offset <= length);
    assert_string_equal(error.reason, reason);
}

static void test_header(void **state)
{
    (void)state;
    struct rule *rule = parse("  rejectboth tcp-pkt ![192.0.2.0/24, [2001:db8::/32, !$HOME_NET]] "
                              "[1024:, :53, !100:200] <> any $PORTS(sid:4294967295;)\r\n");
    assert_int_equal(rule->action, RULE_REJECT_BOTH);
    assert_int_equal(rule->direction, RULE_BIDIRECTIONAL);
    span(rule, rule->protocol, "tcp-pkt");
    assert_int_equal(rule->sid, UINT32_MAX);
    assert_int_equal(rule->src_addr.count, 5);
    const struct rule_term *addr = rule->src_addr.terms;
    assert_int_equal(addr[0].kind, RULE_LIST);
    assert_true(addr[0].negated);
    assert_int_equal(addr[0].next, 5);
    assert_int_equal(addr[1].kind, RULE_IPV4);
    assert_int_equal(addr[1].data.address.prefix, 24);
    assert_int_equal(addr[1].data.address.bytes[0], 192);
    assert_int_equal(addr[2].kind, RULE_LIST);
    assert_int_equal(addr[2].next, 5);
    assert_int_equal(addr[3].kind, RULE_IPV6);
    assert_int_equal(addr[3].data.address.prefix, 32);
    assert_int_equal(addr[3].data.address.bytes[0], 0x20);
    assert_int_equal(addr[4].kind, RULE_VARIABLE);
    assert_true(addr[4].negated);
    span(rule, addr[4].data.variable, "HOME_NET");
    const struct rule_term *port = rule->src_port.terms;
    assert_int_equal(port[1].data.port.first, 1024);
    assert_int_equal(port[1].data.port.last, UINT16_MAX);
    assert_int_equal(port[2].data.port.first, 0);
    assert_int_equal(port[2].data.port.last, 53);
    assert_true(port[3].negated);
    assert_int_equal(port[3].data.port.first, 100);
    assert_int_equal(port[3].data.port.last, 200);
    assert_int_equal(rule->dst_addr.terms[0].kind, RULE_ANY);
    span(rule, rule->dst_port.terms[0].data.variable, "PORTS");
    rule_free(rule);
}

static void test_content_and_metadata(void **state)
{
    (void)state;
    const char text[] =
        "alert http $HOME_NET any -> $EXTERNAL_NET 80 ("
        "msg:\"Test \\\"quote\\\"\\;\\:\\\\\"; flow:established, from_client, only_stream;"
        "http.uri; content:!\"Ab|00 7C|\\;\\\"\\\\\\:\"; nocase; offset:0; depth:24;"
        "fast_pattern:1,3; content:\"z\"; distance:-1; within:variable;"
        "pcre:!\"/^\\/api\\d+\\;\\\"/iR\"; classtype:policy-violation;"
        "reference:url,example.test/a; metadata:created_at 2026_01_01,confidence High;"
        "sid:17; rev:2;)";
    struct rule *rule = parse(text);
    const struct rule_option *opt = rule->options;
    assert_int_equal(rule->rev, 2);
    assert_int_equal(rule->option_count, 17);
    assert_false(rule->has_unsupported);
    assert_int_equal(opt[0].kind, RULE_KW_MSG);
    span(rule, opt[0].data.text, "Test \"quote\";:\\");
    assert_int_equal(opt[1].data.number,
                     RULE_FLOW_ESTABLISHED | RULE_FLOW_TO_SERVER | RULE_FLOW_ONLY_STREAM);
    const uint8_t bytes[] = {'A', 'b', 0, '|', ';', '"', '\\', ':'};
    assert_int_equal(opt[3].data.content.bytes.length, sizeof(bytes));
    assert_memory_equal(rule->bytes + opt[3].data.content.bytes.offset, bytes, sizeof(bytes));
    assert_true(opt[3].data.content.negated);
    assert_int_equal(opt[3].data.content.buffer, RULE_BUFFER_HTTP_URI);
    for (size_t i = 4; i < 8; i++)
        assert_int_equal(opt[i].target, 3);
    assert_int_equal(opt[6].data.position.number, 24);
    assert_int_equal(opt[7].data.fast_pattern.offset, 1);
    assert_int_equal(opt[7].data.fast_pattern.length, 3);
    assert_int_equal(opt[9].data.position.number, -1);
    assert_int_equal(opt[9].target, 8);
    span(rule, opt[10].data.position.variable, "variable");
    span(rule, opt[11].data.pcre.pattern, "^\\/api\\d+;\"");
    span(rule, opt[11].data.pcre.flags, "iR");
    assert_true(opt[11].data.pcre.negated);
    assert_int_equal(opt[11].data.pcre.buffer, RULE_BUFFER_HTTP_URI);
    span(rule, opt[12].data.text, "policy-violation");
    span(rule, opt[13].data.reference.key, "url");
    span(rule, opt[13].data.reference.value, "example.test/a");
    assert_int_equal(opt[14].data.metadata.first, 0);
    assert_int_equal(opt[14].data.metadata.count, 2);
    span(rule, rule->metadata[1].key, "confidence");
    span(rule, rule->metadata[1].value, "High");
    rule_free(rule);
}

static void test_buffers(void **state)
{
    (void)state;
    struct rule *rule =
        parse(HEADER "content:\"a\"; http_uri; fast_pattern:only;"
                     "http.uri; content:\"b\"; http.method; content:\"b\";"
                     "http.header; content:\"b\"; http.host; content:\"b\";"
                     "http.user_agent; content:\"b\"; http.request_body; content:\"b\";"
                     "http.stat_code; content:\"b\"; dns.query; content:\"b\";"
                     "tls.sni; content:\"b\"; tls.cert_subject; content:\"b\";"
                     "ja3.hash; content:\"b\"; file.data; content:\"b\"; fast_pattern; sid:1;)");
    assert_int_equal(rule->options[0].data.content.buffer, RULE_BUFFER_HTTP_URI);
    assert_int_equal(rule->options[1].target, 0);
    assert_true(rule->options[2].data.fast_pattern.only);
    for (size_t i = 0; i < 12; i++) {
        assert_int_equal(rule->options[3 + i * 2].kind, RULE_KW_BUFFER);
        assert_int_equal(rule->options[4 + i * 2].data.content.buffer, i + 1U);
    }
    rule_free(rule);
    rule = parse(HEADER
                 "content:\"a\"; http_method; content:\"a\"; http_header; content:\"a\"; http_host;"
                 "content:\"a\"; http_user_agent; content:\"a\"; http_client_body; content:\"a\";"
                 "http_stat_code; file_data; content:\"a\"; sid:1;)");
    for (size_t i = 0; i < 6; i++)
        assert_int_equal(rule->options[i * 2].data.content.buffer, i + 2U);
    assert_int_equal(rule->options[13].data.content.buffer, RULE_BUFFER_FILE_DATA);
    rule_free(rule);
}

static void test_keyword_case(void **state)
{
    (void)state;
    struct rule *rule = parse(HEADER "HTTP.URI; CONTENT:\"Ab\"; NoCase; SID:11;)");
    assert_false(rule->has_unsupported);
    assert_int_equal(rule->sid, 11);
    assert_int_equal(rule->options[1].kind, RULE_KW_CONTENT);
    assert_int_equal(rule->options[1].data.content.buffer, RULE_BUFFER_HTTP_URI);
    span(rule, rule->options[1].data.content.bytes, "Ab");
    assert_int_equal(rule->options[2].kind, RULE_KW_NOCASE);
    rule_free(rule);
    rejects(HEADER "FLOW:Established; SID:11;)", RULE_INVALID, "invalid flow flags");
}

static void test_pcre_delimiter(void **state)
{
    (void)state;
    struct rule *rule = parse(HEADER "pcre:\"/a[/]b/i\"; pcre:\"/a\\//\"; sid:1;)");
    span(rule, rule->options[0].data.pcre.pattern, "a[/]b");
    span(rule, rule->options[0].data.pcre.flags, "i");
    span(rule, rule->options[1].data.pcre.pattern, "a\\/");
    assert_int_equal(rule->options[1].data.pcre.flags.length, 0);
    rule_free(rule);
    rejects(HEADER "pcre:\"/a\\/\"; sid:1;)", RULE_INVALID, "unterminated PCRE pattern");
}

static void test_quoted_reference(void **state)
{
    (void)state;
    struct rule *rule =
        parse(HEADER "reference:cve, \"2020-0001\" ; reference:url,\"example.test/a,b\"; sid:1;)");
    span(rule, rule->options[0].data.reference.key, "cve");
    span(rule, rule->options[0].data.reference.value, "2020-0001");
    span(rule, rule->options[1].data.reference.value, "example.test/a,b");
    rule_free(rule);
    rejects(HEADER "reference:cve,\"\"; sid:1;)", RULE_INVALID,
            "expected reference type and value");
}

static void test_reference_escapes(void **state)
{
    (void)state;
    struct rule *rule =
        parse(HEADER "reference:url,\"a\\;b\\:\\\"c\\\\d\"; reference:url,a\\;b; sid:1;)");
    span(rule, rule->options[0].data.reference.value, "a;b:\"c\\d");
    span(rule, rule->options[1].data.reference.value, "a\\;b");
    rule_free(rule);
    rejects(HEADER "reference:url,\"a\\qb\"; sid:1;)", RULE_INVALID, "invalid quoted escape");
}

static void test_flow_and_unsupported(void **state)
{
    (void)state;
    struct rule *rule =
        parse(HEADER "flow:to_client,stateless,no_stream,no_frag;"
                     "flow:from_server,not_established,only_frag;"
                     "flowbits:set,one & two; flowbits:isset,one|two; flowbits:isnotset,one;"
                     "flowbits:unset,one; flowbits:toggle,one; flowbits:noalert;"
                     "threshold:seconds 10, track by_src, count 1, type both;"
                     "threshold:type limit, track by_dst, count 2, seconds 3;"
                     "threshold:type threshold, track by_rule, count 2, seconds 3;"
                     "byte_test:1,=,0,0; noalert; raw:\"x\\;y\"; sid:3;)");
    const struct rule_option *opt = rule->options;
    assert_int_equal(opt[0].data.number, RULE_FLOW_TO_CLIENT | RULE_FLOW_STATELESS |
                                             RULE_FLOW_NO_STREAM | RULE_FLOW_NO_FRAG);
    assert_int_equal(opt[1].data.number,
                     RULE_FLOW_TO_CLIENT | RULE_FLOW_NOT_ESTABLISHED | RULE_FLOW_ONLY_FRAG);
    for (size_t i = 0; i < 6; i++) {
        assert_int_equal(opt[i + 2].kind, RULE_KW_FLOWBITS);
        assert_int_equal(opt[i + 2].data.flowbits.operation, i);
    }
    span(rule, opt[2].data.flowbits.names, "one & two");
    span(rule, opt[3].data.flowbits.names, "one|two");
    assert_int_equal(opt[8].data.threshold.mode, RULE_THRESHOLD_BOTH);
    assert_int_equal(opt[8].data.threshold.track, RULE_TRACK_SRC);
    assert_int_equal(opt[8].data.threshold.count, 1);
    assert_int_equal(opt[8].data.threshold.seconds, 10);
    assert_int_equal(opt[9].data.threshold.track, RULE_TRACK_DST);
    assert_int_equal(opt[10].data.threshold.track, RULE_TRACK_RULE);
    assert_true(rule->has_unsupported);
    for (size_t i = 11; i < 14; i++)
        assert_int_equal(opt[i].kind, RULE_KW_UNSUPPORTED);
    span(rule, opt[11].name, "byte_test");
    span(rule, opt[11].data.text, "1,=,0,0");
    span(rule, opt[13].data.text, "\"x\\;y\"");
    rule_free(rule);
}

static void test_invalid(void **state)
{
    (void)state;
    rejects("", RULE_INVALID, "empty input");
    rejects("   ", RULE_INVALID, "invalid action");
    rejects("permit tcp", RULE_INVALID, "invalid action");
    rejects("alert tcp any 90:80 -> any any (sid:1;)", RULE_INVALID, "invalid port");
    rejects("alert tcp any 65536 -> any any (sid:1;)", RULE_INVALID, "invalid port");
    rejects("alert tcp any : -> any any (sid:1;)", RULE_INVALID, "invalid port");
    rejects("alert tcp 2001:db8::/129 any -> any any (sid:1;)", RULE_INVALID, "invalid address");
    rejects("alert tcp [any any] any -> any any (sid:1;)", RULE_INVALID,
            "expected comma or closing bracket");
    rejects("alert tcp [any,] any -> any any (sid:1;)", RULE_INVALID, "invalid address");
    rejects("alert tcp [any]80 -> any any (sid:1;)", RULE_INVALID,
            "expected source port after whitespace");
    rejects("alert tcp any any <- any any (sid:1;)", RULE_INVALID, "invalid direction");
    rejects(HEADER ")", RULE_INVALID, "missing sid");
    rejects(HEADER "sid:0;)", RULE_INVALID, "invalid or duplicate sid/rev");
    rejects(HEADER "sid:4294967296;)", RULE_INVALID, "invalid or duplicate sid/rev");
    rejects(HEADER "sid:1; sid:2;)", RULE_INVALID, "invalid or duplicate sid/rev");
    rejects(HEADER "sid:1)", RULE_INVALID, "expected option semicolon");
    rejects(HEADER "sid:1; key key;)", RULE_INVALID, "expected option colon or semicolon");
    rejects(HEADER "sid:1; key:;)", RULE_INVALID, "missing option value");
    rejects(HEADER "sid:1; msg:\"abc", RULE_INVALID, "unterminated quoted value");
    rejects(HEADER "sid:1; msg:\"abc\\", RULE_INVALID, "incomplete escape");
    rejects(HEADER "sid:1; msg:\"a\" extra;)", RULE_INVALID, "expected quoted message");
    rejects(HEADER "sid:1; msg:\"\\q\";)", RULE_INVALID, "invalid quoted escape");
    rejects(HEADER "sid:1; content:\"\";)", RULE_INVALID, "empty content");
    rejects(HEADER "sid:1; content:\"|\";)", RULE_INVALID, "unterminated content hex block");
    rejects(HEADER "sid:1; content:\"||\";)", RULE_INVALID, "empty content hex block");
    rejects(HEADER "sid:1; content:\"|0g|\";)", RULE_INVALID, "invalid content hex byte");
    rejects(HEADER "sid:1; pcre:\"/abc\";)", RULE_INVALID, "unterminated PCRE pattern");
    rejects(HEADER "sid:1; pcre:\"/abc/1\";)", RULE_INVALID, "invalid PCRE flag");
    rejects(HEADER "sid:1; nocase;)", RULE_INVALID, "content modifier without content");
    rejects(HEADER "sid:1; content:\"a\"; fast_pattern:0,2;)", RULE_INVALID,
            "invalid fast_pattern value");
    rejects(HEADER "sid:1; content:\"a\"; offset:-1;)", RULE_INVALID, "invalid content position");
    rejects(HEADER "sid:1; content:\"a\"; nocase; nocase;)", RULE_INVALID,
            "duplicate content modifier");
    rejects(HEADER "sid:1; http.uri:x;)", RULE_INVALID, "unexpected option value");
    rejects(HEADER "sid:1; flow:to_server,to_client;)", RULE_INVALID, "invalid flow flags");
    rejects(HEADER "sid:1; flow:to_server,;)", RULE_INVALID, "invalid flow flags");
    rejects(HEADER "sid:1; flowbits:isset,a&b|c;)", RULE_INVALID, "invalid flowbits expression");
    rejects(HEADER "sid:1; threshold:type both,track by_src,count 2;)", RULE_INVALID,
            "invalid threshold");
    rejects(HEADER "sid:1; reference:cve;)", RULE_INVALID, "expected reference type and value");
    rejects(HEADER "sid:1; metadata:key;)", RULE_INVALID, "expected metadata key and value");
    rejects(HEADER "sid:1;) extra", RULE_INVALID, "unexpected text after rule");
    const uint8_t embedded_nul[] = {'a', 'b', 0, 'c'};
    struct rule *rule = NULL;
    struct rule_error error;
    assert_int_equal(rule_parse(embedded_nul, sizeof(embedded_nul), &rule, &error), RULE_INVALID);
    assert_int_equal(error.offset, 2);
    assert_string_equal(error.reason, "NUL in rule");
    assert_int_equal(rule_parse(NULL, 0, NULL, NULL), RULE_INVALID);
}

static void test_tier(void **state)
{
    (void)state;
    static const struct {
        const char *input;
        enum rule_tier tier;
    } cases[] = {
        {HEADER "sid:1;)", RULE_T1},
        {HEADER "sid:1;classtype:custom;)", RULE_T1},
        {HEADER "sid:1;classtype:Trojan-Activity;)", RULE_T1},
        {HEADER "sid:1;classtype:network-scan;)", RULE_T2},
        {HEADER "sid:1;classtype:policy-violation;)", RULE_T3},
        {HEADER "sid:1;classtype:policy-violation;metadata:signature_severity Major;)", RULE_T1},
        {HEADER "sid:1;classtype:network-scan;metadata:signature_severity Critical;)", RULE_T1},
        {HEADER "sid:1;classtype:network-scan;metadata:tier bad;)", RULE_T2},
        {HEADER "sid:1;metadata:tier T3, signature_severity Critical, TiEr t2;)", RULE_T2},
        {HEADER "sid:1;metadata:tier T1;)", RULE_T1},
        {HEADER "sid:1;metadata:tier T3;)", RULE_T3},
        {HEADER "sid:1;metadata:tier T1;dsize:2;)", RULE_T3},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct rule *rule = parse(cases[i].input);
        assert_int_equal(rule->tier, cases[i].tier);
        rule_free(rule);
    }
}

static void test_limits(void **state)
{
    (void)state;
    char input[RULE_MAX_BYTES + 2U];
    memset(input, ' ', sizeof(input) - 1U);
    input[sizeof(input) - 1U] = '\0';
    rejects(input, RULE_LIMIT, "rule too long");
    snprintf(input, sizeof(input), HEADER "sid:1;msg:\"%0*d\";)", (int)RULE_MAX_VALUE, 0);
    rejects(input, RULE_LIMIT, "option value too long");
    snprintf(input, sizeof(input), "alert tcp [[[[[[[[[any]]]]]]]]] any -> any any (sid:1;)");
    rejects(input, RULE_LIMIT, "header list nested too deeply");

    strcpy(input, "alert tcp [any");
    for (size_t i = 1; i < RULE_MAX_LIST_NODES; i++)
        strcat(input, ",any");
    strcat(input, "] any -> any any (sid:1;)");
    rejects(input, RULE_LIMIT, "too many header terms");

    strcpy(input, HEADER "sid:1;");
    for (size_t i = 0; i < RULE_MAX_CONTENTS + 1U; i++)
        strcat(input, "content:\"x\";");
    strcat(input, ")");
    rejects(input, RULE_LIMIT, "too many content options");

    strcpy(input, HEADER "sid:1;");
    for (size_t i = 0; i < RULE_MAX_OPTIONS - 1U; i++)
        strcat(input, "unsupported;");
    const size_t len = strlen(input);
    strcat(input, ")");
    struct rule *rule = parse(input);
    assert_int_equal(rule->option_count, RULE_MAX_OPTIONS);
    rule_free(rule);
    strcpy(input + len, "unsupported;)");
    rejects(input, RULE_LIMIT, "too many options");

    strcpy(input, HEADER "sid:1;metadata:k v");
    for (size_t i = 0; i < RULE_MAX_METADATA; i++)
        strcat(input, ",k v");
    strcat(input, ";)");
    rejects(input, RULE_LIMIT, "metadata limit exceeded");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_header),
        cmocka_unit_test(test_content_and_metadata),
        cmocka_unit_test(test_buffers),
        cmocka_unit_test(test_flow_and_unsupported),
        cmocka_unit_test(test_invalid),
        cmocka_unit_test(test_limits),
        cmocka_unit_test(test_keyword_case),
        cmocka_unit_test(test_pcre_delimiter),
        cmocka_unit_test(test_quoted_reference),
        cmocka_unit_test(test_reference_escapes),
        cmocka_unit_test(test_tier),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
