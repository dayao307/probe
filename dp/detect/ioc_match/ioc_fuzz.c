/* author : devin_ai */
#include <assert.h>
#include <stddef.h>

#include "ioc_key.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2U || size > IOC_URL_MAX + 2U) {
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
