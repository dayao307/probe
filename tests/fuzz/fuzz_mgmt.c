/* T20 第 3 部分：管理协议帧解析 + 热切换配置文本解析 + 有界 JSON 输出。 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dp_cfgsw.h"
#include "dp_mgmt_proto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char response[DP_MGMT_MAX_RESPONSE];
    const char *cursor = (const char *)data;
    size_t left = size > DP_MGMT_MAX_REQUEST * 2U ? DP_MGMT_MAX_REQUEST * 2U : size;
    struct dp_config base;

    dp_cfgsw_defaults(&base);
    while (left > 0U) {
        struct dp_mgmt_request request;
        struct dp_mgmt_out out;
        char error[DP_CFGSW_ERR_MAX] = "";
        size_t consumed = 0U;
        enum dp_mgmt_parse result =
            dp_mgmt_parse_request(cursor, left, &request, &consumed, error, sizeof(error));

        dp_mgmt_out_init(&out, response, sizeof(response));
        if (result == DP_MGMT_PARSE_MORE || result == DP_MGMT_PARSE_FATAL) {
            dp_mgmt_out_printf(&out, "{\"ok\":false,\"error\":");
            dp_mgmt_out_json_string(&out, error);
            dp_mgmt_out_printf(&out, "}");
            dp_mgmt_out_finish(&out);
            break;
        }
        if (consumed == 0U || consumed > left) {
            __builtin_trap();
        }
        if (result == DP_MGMT_PARSE_OK && request.cmd == DP_MGMT_CMD_CONFIG_LOAD) {
            struct dp_config parsed;
            char cfg_error[DP_CFGSW_ERR_MAX] = "";

            if (request.payload_len > DP_MGMT_MAX_PAYLOAD ||
                request.payload + request.payload_len > cursor + consumed) {
                __builtin_trap();
            }
            if (dp_cfgsw_parse(&base, request.payload, request.payload_len, &parsed, cfg_error,
                               sizeof(cfg_error)) == 0 &&
                !dp_config_valid(&parsed)) {
                __builtin_trap();
            }
            dp_mgmt_out_printf(&out, "{\"error\":");
            dp_mgmt_out_json_string(&out, cfg_error);
            dp_mgmt_out_printf(&out, "}");
        }
        dp_mgmt_out_finish(&out);
        if (out.length == 0U || out.length >= sizeof(response) ||
            response[out.length - 1U] != '\n') {
            __builtin_trap();
        }
        cursor += consumed;
        left -= consumed;
    }
    return 0;
}
