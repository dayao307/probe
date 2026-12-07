/* 沙箱返回值解析模糊测试。author : devin_ai */
#include "yara_internal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)yara_http_parse((const char *)data, size);
    return 0;
}
