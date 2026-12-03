/* author : devin_ai */
#define _GNU_SOURCE
#include "basic_test.h"

#include "basic_seed.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool ready;
    if (!ready) {
        if (basic_test_eal() < 0) {
            return 0;
        }
        ready = true;
    }
    if (size == 0U) {
        return 0;
    }
    struct basic_config cfg;
    (void)basic_config_default(&cfg, UINT64_C(1000000000));
    cfg.buckets = 1U;
    struct basic_worker *w = basic_worker_create(&cfg);
    if (w != NULL) {
        (void)basic_seed(w, (enum basic_proto)(data[0] % BASIC_COUNT), data + 1U, size - 1U, 0U);
        basic_worker_destroy(w);
    }
    return 0;
}
