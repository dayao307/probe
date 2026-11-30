#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "g5sbi_util.h"
#include "g5sbi_h2_util.h"

static const char create_roam_out_json[] =
    "{\"supi\":\"imsi-460001234567890\","
    "\"gpsi\":\"msisdn-8613800138000\","
    "\"pei\":\"imeisv-861380013800001\","
    "\"pduSessionId\":10,"
    "\"pduAddress\":{\"pduIp\":{\"ipv4\":\"10.60.0.8\"},\"pduIpv6Prefix\":\"2001:db8:60::/64\"},"
    "\"dnn\":\"internet\","
    "\"sNssai\":{\"sst\":1,\"sd\":\"010203\"},"
    "\"servingNetwork\":{\"mcc\":\"001\",\"mnc\":\"01\"},"
    "\"requestType\":\"INITIAL_REQUEST\","
    "\"ratType\":\"NR\","
    "\"anType\":\"3GPP_ACCESS\","
    "\"guami\":{\"plmnId\":{\"mcc\":\"001\",\"mnc\":\"01\"},\"amfId\":\"010203\"},"
    "\"ueLocation\":{\"nrLocation\":{\"tai\":{\"plmnId\":{\"mcc\":\"001\",\"mnc\":\"01\"},\"tac\":"
    "\"00A001\"},\"ncgi\":{\"nrCellId\":\"000000001\"}}},"
    "\"servingNfId\":\"amf-visited-1\","
    "\"hSmfUri\":\"https://h-smf.example/nsmf-pdusession/v1\","
    "\"n1SmMsg\":\"deadbeef\"}";

/**
 * 函数名称：test_g5sbi_util_parse_create_roam_out
 * 函数功能：验证漫出 Create SM Context 字段提取。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_parse_create_roam_out(void **state)
{
    (void)state;
    struct g5sbi_config config;
    struct g5sbi_signal signal;
    struct g5sbi_user_table table;
    struct g5sbi_user_node *node;

    g5sbi_util_config_init(&config, "46000");
    assert_int_equal(g5sbi_util_parse_json(G5SBI_IF_N16, G5SBI_MSG_REQUEST, "POST",
                                           "/nsmf-pdusession/v1/sm-contexts",
                                           (const uint8_t *)create_roam_out_json,
                                           strlen(create_roam_out_json), &config, &signal),
                     0);
    assert_int_equal(signal.procedure, G5SBI_PROC_CREATE_SM_CONTEXT);
    assert_int_equal(signal.roaming, G5SBI_ROAMING_OUT);
    assert_string_equal(signal.home_plmn, "46000");
    assert_string_equal(signal.serving_plmn, "00101");
    assert_string_equal(signal.supi, "imsi-460001234567890");
    assert_string_equal(signal.user_key, signal.supi);
    assert_string_equal(signal.dnn, "internet");
    assert_string_equal(signal.ue_ip, "10.60.0.8");
    assert_string_equal(signal.ue_ipv6_prefix, "2001:db8:60::/64");
    assert_string_equal(signal.snssai_sst, "1");
    assert_string_equal(signal.snssai_sd, "010203");
    assert_string_equal(signal.guami, "00101-010203");
    assert_true(signal.has_pdu_session_id);
    assert_int_equal(signal.pdu_session_id, 10);
    assert_int_equal(signal.n1_sm_msg_len, 8);

    g5sbi_util_user_table_init(&table);
    node = g5sbi_util_user_table_upsert(&table, &signal, 1000U);
    assert_non_null(node);
    assert_int_equal(table.count, 1);
    assert_true(signal.user_node_id != 0U);
    assert_int_equal(node->procedure_seen[G5SBI_PROC_CREATE_SM_CONTEXT], 1);
    assert_string_equal(node->supi, signal.supi);
    assert_ptr_equal(g5sbi_util_user_table_find(&table, signal.supi), node);
}

/**
 * 函数名称：test_g5sbi_util_parse_create_roam_in
 * 函数功能：验证漫入 Create SM Context 字段提取。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_parse_create_roam_in(void **state)
{
    static const char body[] =
        "{\"supi\":\"imsi-310260123456789\",\"pduSessionId\":3,\"dnn\":\"ims\","
        "\"servingNetwork\":{\"mcc\":\"460\",\"mnc\":\"00\"}}";
    struct g5sbi_config config;
    struct g5sbi_signal signal;

    (void)state;
    g5sbi_util_config_init(&config, "46000");
    assert_int_equal(g5sbi_util_parse_json(G5SBI_IF_N11, G5SBI_MSG_REQUEST, "POST",
                                           "/nsmf-pdusession/v1/sm-contexts", (const uint8_t *)body,
                                           strlen(body), &config, &signal),
                     0);
    assert_int_equal(signal.roaming, G5SBI_ROAMING_IN);
    assert_string_equal(signal.home_plmn, "310260");
    assert_string_equal(signal.serving_plmn, "46000");
}

/**
 * 函数名称：test_g5sbi_util_update_correlation_and_tlv
 * 函数功能：验证用户节点更新与 TLV 编码。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_update_correlation_and_tlv(void **state)
{
    static const char update_body[] =
        "{\"supi\":\"imsi-460001234567890\",\"hoState\":\"PREPARING\","
        "\"targetId\":\"target-amf-1\",\"servingNetwork\":{\"mcc\":\"001\",\"mnc\":\"01\"},"
        "\"cause\":\"HANDOVER\"}";
    struct g5sbi_config config;
    struct g5sbi_signal first;
    struct g5sbi_signal update;
    struct g5sbi_user_table table;
    struct g5sbi_user_node *node;
    uint8_t frame[2048];
    size_t frame_len = 0U;
    struct dp_event_tlv tlvs[40];
    size_t count = 0U;
    size_t i;
    bool saw_supi = false;
    bool saw_roaming = false;
    bool saw_node = false;

    (void)state;
    g5sbi_util_config_init(&config, "46000");
    assert_int_equal(g5sbi_util_parse_json(G5SBI_IF_N16, G5SBI_MSG_REQUEST, "POST",
                                           "/nsmf-pdusession/v1/sm-contexts",
                                           (const uint8_t *)create_roam_out_json,
                                           strlen(create_roam_out_json), &config, &first),
                     0);
    assert_int_equal(g5sbi_util_parse_json(G5SBI_IF_N16, G5SBI_MSG_REQUEST, "POST",
                                           "/nsmf-pdusession/v1/sm-contexts/abc123/modify",
                                           (const uint8_t *)update_body, strlen(update_body),
                                           &config, &update),
                     0);
    assert_int_equal(update.procedure, G5SBI_PROC_HANDOVER_UPDATE);
    assert_string_equal(update.sm_context_ref, "abc123");

    g5sbi_util_user_table_init(&table);
    assert_non_null(g5sbi_util_user_table_upsert(&table, &first, 1000U));
    node = g5sbi_util_user_table_upsert(&table, &update, 2000U);
    assert_non_null(node);
    assert_int_equal(table.count, 1);
    assert_int_equal(node->procedure_seen[G5SBI_PROC_CREATE_SM_CONTEXT], 1);
    assert_int_equal(node->procedure_seen[G5SBI_PROC_HANDOVER_UPDATE], 1);
    assert_string_equal(node->sm_context_ref, "abc123");
    assert_int_equal(node->last_procedure, G5SBI_PROC_HANDOVER_UPDATE);

    assert_int_equal(g5sbi_util_encode_tlv_frame(&update, 2000U, frame, sizeof(frame), &frame_len),
                     0);
    assert_true(frame_len > G5SBI_TLVLOG_HEADER_SIZE);
    assert_int_equal(frame[0], 'G');
    assert_int_equal(frame[1], '5');
    assert_int_equal(frame[2], 'L');
    assert_int_equal(frame[3], 'T');
    assert_int_equal(dp_event_tlvs_decode(frame + G5SBI_TLVLOG_HEADER_SIZE,
                                          frame_len - G5SBI_TLVLOG_HEADER_SIZE, tlvs, 40U, &count),
                     DP_EVENT_OK);
    for (i = 0U; i < count; i++) {
        if (tlvs[i].field_id == G5SBI_TLV_SUPI &&
            tlvs[i].length == strlen("imsi-460001234567890") &&
            memcmp(tlvs[i].value, "imsi-460001234567890", tlvs[i].length) == 0) {
            saw_supi = true;
        }
        if (tlvs[i].field_id == G5SBI_TLV_ROAMING && tlvs[i].length == 1U &&
            tlvs[i].value[0] == G5SBI_ROAMING_OUT) {
            saw_roaming = true;
        }
        if (tlvs[i].field_id == G5SBI_TLV_USER_NODE_ID && tlvs[i].length == 8U) {
            saw_node = true;
        }
    }
    assert_true(saw_supi);
    assert_true(saw_roaming);
    assert_true(saw_node);
}

/**
 * 函数名称：test_g5sbi_util_multipart_preamble_boundary
 * 函数功能：验证 MIME 前言中的 boundary 样文本不会覆盖真实 multipart boundary。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_multipart_preamble_boundary(void **state)
{
    static const char body[] = "--junk\r\npreamble {\"supi\":\"imsi-999999999999999\"}\r\n"
                               "--mime-boundary\r\n"
                               "Content-Type: application/json\r\n\r\n"
                               "{\"supi\":\"imsi-460001234567890\",\"pduSessionId\":10,"
                               "\"servingNetwork\":{\"mcc\":\"001\",\"mnc\":\"01\"}}"
                               "\r\n--mime-boundary--\r\n";
    struct g5sbi_config config;
    struct g5sbi_signal signal;

    (void)state;
    g5sbi_util_config_init(&config, "46000");
    assert_int_equal(g5sbi_util_parse_json(G5SBI_IF_N16, G5SBI_MSG_REQUEST, "POST",
                                           "/nsmf-pdusession/v1/sm-contexts", (const uint8_t *)body,
                                           strlen(body), &config, &signal),
                     0);
    assert_string_equal(signal.supi, "imsi-460001234567890");
    assert_int_equal(signal.roaming, G5SBI_ROAMING_OUT);
}

struct h2_capture {
    unsigned count;
    struct g5sbi_h2_message messages[3];
    uint8_t bodies[3][512];
};

/**
 * 函数名称：test_g5sbi_util_capture_h2
 * 函数功能：捕获测试中的 HTTP/2 完整消息。
 * 参数说明：
 *   [输入/输出] user：回调上下文。
 *   [输入] message：HTTP/2 消息。
 */
static void test_g5sbi_util_capture_h2(void *user, const struct g5sbi_h2_message *message)
{
    struct h2_capture *capture = user;
    struct g5sbi_h2_message *dst;

    if (capture->count >= 3U || message->body_len > sizeof(capture->bodies[0])) {
        return;
    }
    dst = &capture->messages[capture->count];
    memcpy(capture->bodies[capture->count], message->body, message->body_len);
    *dst = *message;
    dst->body = capture->bodies[capture->count];
    capture->count++;
}

/**
 * 函数名称：test_g5sbi_util_put_frame
 * 函数功能：构造一个 HTTP/2 -wire 帧。
 * 参数说明：
 *   [输入/输出] output：函数处理上下文参数。
 *   [输入] type：函数处理上下文参数。
 *   [输入] flags：帧标志。
 *   [输入] stream_id：stream 标识。
 *   [输入] payload：负载。
 *   [输入] payload_len：函数处理上下文参数。
 */
static size_t test_g5sbi_util_put_frame(uint8_t *output, uint8_t type, uint8_t flags,
                                        uint32_t stream_id, const uint8_t *payload,
                                        size_t payload_len)
{
    output[0] = (uint8_t)(payload_len >> 16U);
    output[1] = (uint8_t)(payload_len >> 8U);
    output[2] = (uint8_t)payload_len;
    output[3] = type;
    output[4] = flags;
    output[5] = (uint8_t)(stream_id >> 24U);
    output[6] = (uint8_t)(stream_id >> 16U);
    output[7] = (uint8_t)(stream_id >> 8U);
    output[8] = (uint8_t)stream_id;
    memcpy(output + 9U, payload, payload_len);
    return 9U + payload_len;
}

/**
 * 函数名称：test_g5sbi_util_http2_message_extraction
 * 函数功能：验证 HTTP/2 消息和头部提取。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_http2_message_extraction(void **state)
{
    static const char path[] = "/nsmf-pdusession/v1/sm-contexts";
    static const char req[] =
        "{\"supi\":\"imsi-460001234567890\",\"pduSessionId\":10,\"dnn\":\"internet\"}";
    static const char rsp[] = "{\"cause\":\"SUCCESS\"}";
    uint8_t request_headers[256];
    uint8_t stream[1024];
    size_t len = 0U;
    size_t pos = 0U;
    struct g5sbi_h2_parser *parser;
    struct h2_capture capture = {0};

    (void)state;
    request_headers[0] = 0x83; /* indexed :method POST */
    request_headers[1] = 0x04; /* literal without indexing, indexed name :path */
    request_headers[2] = (uint8_t)strlen(path);
    memcpy(request_headers + 3U, path, strlen(path));
    len = test_g5sbi_util_put_frame(stream, 0x1, 0x4, 1U, request_headers, 3U + strlen(path));
    pos += len;
    len = test_g5sbi_util_put_frame(stream + pos, 0x0, 0x1, 1U, (const uint8_t *)req, strlen(req));
    pos += len;

    parser = g5sbi_h2_util_parser_new(4U, 4096U);
    assert_non_null(parser);
    assert_int_equal(g5sbi_h2_util_parser_feed(parser, stream, pos, G5SBI_H2_CLIENT_TO_SERVER,
                                               test_g5sbi_util_capture_h2, &capture),
                     0);
    assert_int_equal(capture.count, 1);
    assert_string_equal(capture.messages[0].method, "POST");
    assert_string_equal(capture.messages[0].path, path);
    assert_int_equal(capture.messages[0].body_len, strlen(req));

    pos = 0U;
    len = test_g5sbi_util_put_frame(stream, 0x1, 0x4, 1U, (const uint8_t *)"\x88", 1U);
    pos += len;
    len = test_g5sbi_util_put_frame(stream + pos, 0x0, 0x1, 1U, (const uint8_t *)rsp, strlen(rsp));
    pos += len;
    assert_int_equal(g5sbi_h2_util_parser_feed(parser, stream, pos, G5SBI_H2_SERVER_TO_CLIENT,
                                               test_g5sbi_util_capture_h2, &capture),
                     0);
    assert_int_equal(capture.count, 2);
    assert_int_equal(capture.messages[1].status, 200);
    assert_string_equal(capture.messages[1].path, "");
    assert_int_equal(capture.messages[1].body_len, strlen(rsp));

    pos = 0U;
    len = test_g5sbi_util_put_frame(stream, 0x1, 0x1, 3U, (const uint8_t *)"\x88", 1U);
    pos += len;
    len =
        test_g5sbi_util_put_frame(stream + pos, 0x9, 0x4, 3U, (const uint8_t *)"\x0f\x1f\x01x", 4U);
    pos += len;
    assert_int_equal(g5sbi_h2_util_parser_feed(parser, stream, pos, G5SBI_H2_SERVER_TO_CLIENT,
                                               test_g5sbi_util_capture_h2, &capture),
                     0);
    assert_int_equal(capture.count, 3);
    assert_int_equal(capture.messages[2].status, 200);
    assert_int_equal(capture.messages[2].body_len, 0U);
    g5sbi_h2_util_parser_free(parser);
}

/**
 * 函数名称：test_g5sbi_util_http2_huffman_headers_when_available
 * 函数功能：验证 nghttp2 可用时的 Huffman 头部解码。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_http2_huffman_headers_when_available(void **state)
{
    static const uint8_t compressed_headers[] = {
        0x83, 0x04, 0x96, 0x62, 0xa4, 0x53, 0x2a, 0xd5, 0xc9, 0x6a, 0x0a, 0x84, 0x18,
        0xf5, 0x31, 0xdc, 0x2c, 0x22, 0x95, 0x88, 0x7a, 0x92, 0x5f, 0x29, 0x47, 0x87,
    };
    static const char req[] = "{\"supi\":\"imsi-460001234567890\"}";
    uint8_t stream[512];
    size_t len;
    size_t pos = 0U;
    struct g5sbi_h2_parser *parser;
    struct h2_capture capture = {0};

    (void)state;
    parser = g5sbi_h2_util_parser_new(2U, 1024U);
    assert_non_null(parser);
    if (!g5sbi_h2_util_parser_has_hpack_huffman(parser)) {
        g5sbi_h2_util_parser_free(parser);
        skip();
    }
    len = test_g5sbi_util_put_frame(stream, 0x1, 0x4, 1U, compressed_headers,
                                    sizeof(compressed_headers));
    pos += len;
    len = test_g5sbi_util_put_frame(stream + pos, 0x0, 0x1, 1U, (const uint8_t *)req, strlen(req));
    pos += len;
    assert_int_equal(g5sbi_h2_util_parser_feed(parser, stream, pos, G5SBI_H2_CLIENT_TO_SERVER,
                                               test_g5sbi_util_capture_h2, &capture),
                     0);
    assert_int_equal(capture.count, 1);
    assert_string_equal(capture.messages[0].method, "POST");
    assert_string_equal(capture.messages[0].path, "/nsmf-pdusession/v1/sm-contexts");
    g5sbi_h2_util_parser_free(parser);
}

struct tlv_capture {
    unsigned count;
    struct g5sbi_signal last;
    size_t last_frame_len;
};

/**
 * 函数名称：test_g5sbi_util_capture_tlv
 * 函数功能：捕获测试中的 TLV 输出。
 * 参数说明：
 *   [输入/输出] user：回调上下文。
 *   [输入] signal：用户信令对象。
 *   [输入] frame：TLV 帧。
 *   [输入] frame_len：帧长度。
 */
static void test_g5sbi_util_capture_tlv(void *user, const struct g5sbi_signal *signal,
                                        const uint8_t *frame, size_t frame_len)
{
    struct tlv_capture *capture = user;

    (void)frame;
    capture->count++;
    capture->last = *signal;
    capture->last_frame_len = frame_len;
}

/**
 * 函数名称：test_g5sbi_util_observer_end_to_end
 * 函数功能：验证观察器端到端关联、漫游判定和用户聚合。
 * 参数说明：
 *   [输入/输出] state：cmocka 状态。
 */
static void test_g5sbi_util_observer_end_to_end(void **state)
{
    static const char path[] = "/nsmf-pdusession/v1/sm-contexts";
    static const char rsp[] = "{\"cause\":\"SUCCESS\"}";
    uint8_t request_headers[256];
    uint8_t stream[2048];
    size_t len;
    size_t pos = 0U;
    struct g5sbi_config config;
    struct g5sbi_observer *observer;
    struct tlv_capture capture = {0};
    const struct g5sbi_user_table *users;

    (void)state;
    request_headers[0] = 0x83;
    request_headers[1] = 0x04;
    request_headers[2] = (uint8_t)strlen(path);
    memcpy(request_headers + 3U, path, strlen(path));
    len = test_g5sbi_util_put_frame(stream, 0x1, 0x4, 1U, request_headers, 3U + strlen(path));
    pos += len;
    len =
        test_g5sbi_util_put_frame(stream + pos, 0x0, 0x1, 1U, (const uint8_t *)create_roam_out_json,
                                  strlen(create_roam_out_json));
    pos += len;

    g5sbi_util_config_init(&config, "46000");
    observer = g5sbi_h2_util_observer_new(&config, G5SBI_IF_N16, 4U, 4096U);
    assert_non_null(observer);
    assert_int_equal(g5sbi_h2_util_observer_feed(observer, stream, pos, G5SBI_H2_CLIENT_TO_SERVER,
                                                 1000U, test_g5sbi_util_capture_tlv, &capture),
                     0);
    assert_int_equal(capture.count, 1);
    assert_int_equal(capture.last.roaming, G5SBI_ROAMING_OUT);
    assert_true(capture.last_frame_len > G5SBI_TLVLOG_HEADER_SIZE);

    {
        static const char location[] =
            "https://h-smf.example/nsmf-pdusession/v1/pdu-sessions/abc123";
        uint8_t response_headers[256];

        response_headers[0] = 0x88;
        response_headers[1] = 0x0f;
        response_headers[2] = 0x1f;
        response_headers[3] = (uint8_t)strlen(location);
        memcpy(response_headers + 4U, location, strlen(location));
        pos = 0U;
        len = test_g5sbi_util_put_frame(stream, 0x1, 0x4, 1U, response_headers,
                                        4U + strlen(location));
        pos += len;
        len = test_g5sbi_util_put_frame(stream + pos, 0x0, 0x1, 1U, (const uint8_t *)rsp,
                                        strlen(rsp));
        pos += len;
    }
    assert_int_equal(g5sbi_h2_util_observer_feed(observer, stream, pos, G5SBI_H2_SERVER_TO_CLIENT,
                                                 2000U, test_g5sbi_util_capture_tlv, &capture),
                     0);
    assert_int_equal(capture.count, 2);
    assert_int_equal(capture.last.http_status, 200);
    assert_string_equal(capture.last.supi, "imsi-460001234567890");
    assert_string_equal(capture.last.sm_context_ref, "abc123");
    assert_int_equal(capture.last.roaming, G5SBI_ROAMING_OUT);

    {
        static const char update_path[] = "/nsmf-pdusession/v1/sm-contexts/abc123/modify";
        static const char empty_body[] = "{}";

        request_headers[0] = 0x83;
        request_headers[1] = 0x04;
        request_headers[2] = (uint8_t)strlen(update_path);
        memcpy(request_headers + 3U, update_path, strlen(update_path));
        pos = test_g5sbi_util_put_frame(stream, 0x1, 0x4, 3U, request_headers,
                                        3U + strlen(update_path));
        pos += test_g5sbi_util_put_frame(stream + pos, 0x0, 0x1, 3U, (const uint8_t *)empty_body,
                                         strlen(empty_body));
    }
    assert_int_equal(g5sbi_h2_util_observer_feed(observer, stream, pos, G5SBI_H2_CLIENT_TO_SERVER,
                                                 3000U, test_g5sbi_util_capture_tlv, &capture),
                     0);
    assert_int_equal(capture.count, 3);
    assert_int_equal(capture.last.procedure, G5SBI_PROC_UPDATE_SM_CONTEXT);
    assert_string_equal(capture.last.supi, "imsi-460001234567890");
    assert_string_equal(capture.last.user_key, "imsi-460001234567890");

    users = g5sbi_h2_util_observer_users(observer);
    assert_non_null(users);
    assert_int_equal(users->count, 1);
    assert_non_null(g5sbi_util_user_table_find(users, "imsi-460001234567890"));
    assert_non_null(g5sbi_util_user_table_find_context(users, "abc123"));
    g5sbi_h2_util_observer_free(observer);
}

/**
 * 函数名称：main（工具/框架固定入口，不能重命名）
 * 函数功能：注册并运行全部 G5SBI 单元测试。
 * 参数说明：无。
 */
int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_g5sbi_util_parse_create_roam_out),
        cmocka_unit_test(test_g5sbi_util_parse_create_roam_in),
        cmocka_unit_test(test_g5sbi_util_update_correlation_and_tlv),
        cmocka_unit_test(test_g5sbi_util_multipart_preamble_boundary),
        cmocka_unit_test(test_g5sbi_util_http2_message_extraction),
        cmocka_unit_test(test_g5sbi_util_observer_end_to_end),
        cmocka_unit_test(test_g5sbi_util_http2_huffman_headers_when_available),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
