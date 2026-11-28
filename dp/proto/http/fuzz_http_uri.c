/* URI 归一化 libFuzzer：首字节决定输出容量，校验长度与路径形态不变量。 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t out[HTTP_LINE_MAX];
    if (size < 2U || size > HTTP_LINE_MAX + 1U) {
        return 0;
    }
    const uint32_t cap = 2U + (uint32_t)(data[0] * 9U) % (HTTP_LINE_MAX - 1U);
    struct http_uri_norm res;
    if (!http_uri_normalize(data + 1, (uint32_t)(size - 1U), out, cap, &res)) {
        return 0;
    }
    if (res.length > cap || res.path_len > res.length || res.path_len == 0U ||
        res.rounds > HTTP_URI_DECODE_ROUNDS) {
        abort();
    }
    /* 绝对路径：结果不得含空段、"."/".." 段或反斜杠。 */
    if (out[0] == '/') {
        uint32_t seg = 1U;
        for (uint32_t i = 1U; i <= res.path_len; i++) {
            if (i < res.path_len && out[i] == '\\') {
                abort();
            }
            if (i == res.path_len || out[i] == '/') {
                const uint32_t n = i - seg;
                if ((n == 0U && i != res.path_len) || (n == 1U && out[seg] == '.') ||
                    (n == 2U && out[seg] == '.' && out[seg + 1U] == '.')) {
                    abort();
                }
                seg = i + 1U;
            }
        }
    }
    return 0;
}
