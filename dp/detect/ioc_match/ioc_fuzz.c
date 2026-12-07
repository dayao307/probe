/* author : devin_ai */
#include <assert.h>
#include <stddef.h>

#include "ioc_key.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2U) {
        return 0;
    }
    /* 分支 0：模糊 PIOC v1 二进制快照解析与校验；其余分支：模糊外部文本键规范化与散列。 */
    if ((data[0] & 0x80U) != 0U) {
        struct ioc_limits limits;
        uint32_t count = 0U;
        (void)ioc_load_validate(data + 1U, size - 1U, &limits, &count);
        return 0;
    }
    if (size > IOC_URL_MAX + 2U) {
        return 0;
    }
    struct ioc_key key = {
        .data = data + 1U,
        .length = (uint32_t)(size - 1U),
        .kind = (enum ioc_kind)(IOC_DOMAIN + (data[0] % (IOC_CERT_SHA256 - IOC_DOMAIN + 1U))),
    };
    struct ioc_normalized norm;
    if (ioc_normalize(&key, &norm)) {
        assert(norm.length != 0U && norm.length <= IOC_URL_MAX);
        (void)ioc_xxh64(norm.data, norm.length);
        if (key.kind == IOC_DOMAIN || key.kind == IOC_DOMAIN_SUFFIX) {
            assert(norm.labels != 0U && norm.labels <= RTE_DIM(norm.label_end));
            assert(norm.label_end[norm.labels - 1U] == norm.length);
        }
    }
    return 0;
}
