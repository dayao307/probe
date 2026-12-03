/* author : devin_ai */
#define _GNU_SOURCE
#include "basic_test.h"

#include <time.h>

#include "basic_seed.h"

static uint64_t ns(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void output(void *arg, const struct basic_record *r) { *(uint64_t *)arg += r->txn_seq; }

int main(int argc, char **argv)
{
    if (argc != 6 || basic_test_eal() < 0) {
        return 1;
    }
    uint64_t checksum = 0U;
    struct basic_config cfg;
    (void)basic_config_default(&cfg, UINT64_C(1000000000));
    cfg.emit = output;
    cfg.arg = &checksum;
    struct basic_worker *w = basic_worker_create(&cfg);
    bool ok = w != NULL;
    printf("Fixed session size: %zu B\n", basic_session_bytes());
    for (unsigned i = 0U; ok && i < BASIC_COUNT; ++i) {
        uint8_t seed[32768];
        FILE *f = fopen(argv[i + 1U], "rb");
        if (f == NULL) {
            ok = false;
            break;
        }
        const size_t n = fread(seed, 1U, sizeof(seed), f);
        ok = n > 1U && seed[0] == i && feof(f) != 0;
        (void)fclose(f);
        if (!ok) {
            break;
        }
        uint64_t packets = 0U;
        const uint64_t start = ns();
        for (unsigned j = 0U; j < 200000U; ++j) {
            packets += basic_seed(w, (enum basic_proto)i, seed + 1U, n - 1U,
                                  (uint64_t)j * cfg.timeout_ticks);
        }
        ok = packets != 0U;
        if (ok) {
            printf("%s: %.2f ns/packet\n", basic_registry[i].name,
                   (double)(ns() - start) / (double)packets);
        }
    }
    printf("Checksum: %" PRIu64 "\n", checksum);
    basic_worker_destroy(w);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
