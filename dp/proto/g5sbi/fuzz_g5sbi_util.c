#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "g5sbi_util.h"
#include "g5sbi_h2_util.h"

/**
 * 函数名称：g5sbi_fuzz_util_count_message
 * 函数功能：统计 fuzz 输入触发的 HTTP/2 消息数量。
 * 参数说明：
 *   [输入/输出] user：回调上下文。
 *   [输入] message：HTTP/2 消息。
 */
static void g5sbi_fuzz_util_count_message(void *user, const struct g5sbi_h2_message *message)
{
    unsigned *count = user;

    (void)message;
    (*count)++;
}

/**
 * 函数名称：LLVMFuzzerTestOneInput（工具/框架固定入口，不能重命名）
 * 函数功能：libFuzzer 固定入口， fuzz JSON、HTTP/2、用户节点和 TLV 编码路径。
 * 参数说明：[输入] data：fuzz 输入字节；[输入] size：输入长度。
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *paths[] = {
        "/nsmf-pdusession/v1/sm-contexts",
        "/nsmf-pdusession/v1/sm-contexts/abc123/modify",
        "/nsmf-pdusession/v1/sm-contexts/abc123/release",
        "/namf-comm/v1/ue-contexts/ue-1/n1-n2-messages",
    };
    struct g5sbi_config config;
    struct g5sbi_signal signal;
    struct g5sbi_h2_parser *parser;
    struct g5sbi_user_table table;
    uint8_t encoded[1024];
    size_t written = 0U;
    unsigned messages = 0U;
    uint8_t selector;

    if (data == NULL || size < 2U || size > 4096U) {
        return 0;
    }
    selector = data[0];
    g5sbi_util_config_init(&config, "46000");
    (void)g5sbi_util_parse_json(selector % 2U == 0U ? G5SBI_IF_N11 : G5SBI_IF_N16,
                                selector % 3U == 0U ? G5SBI_MSG_RESPONSE : G5SBI_MSG_REQUEST,
                                "POST", paths[selector % 4U], data + 1U, size - 1U, &config,
                                &signal);
    g5sbi_util_user_table_init(&table);
    (void)g5sbi_util_user_table_upsert(&table, &signal, size);
    (void)g5sbi_util_encode_tlvs(&signal, encoded, sizeof(encoded), &written);

    parser = g5sbi_h2_util_parser_new(2U, 1024U);
    if (parser != NULL) {
        (void)g5sbi_h2_util_parser_feed(parser, data + 1U, size - 1U,
                                        selector % 2U == 0U ? G5SBI_H2_CLIENT_TO_SERVER
                                                            : G5SBI_H2_SERVER_TO_CLIENT,
                                        g5sbi_fuzz_util_count_message, &messages);
        g5sbi_h2_util_parser_free(parser);
    }
    return 0;
}
