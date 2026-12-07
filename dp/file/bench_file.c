/* 文件钩子热路径基准：单包借用缓冲复制并入队。author : devin_ai */
#define _GNU_SOURCE

#include "file_test_util.h"

#include <time.h>

#include "../proto/http/http.h"

static uint64_t ns(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

int main(void)
{
    if (smb_test_eal() < 0) {
        return 1;
    }
    const struct file_restore_config cfg = file_test_config();
    struct file_restore *r = file_restore_create(&cfg);
    if (r == NULL) {
        (void)rte_eal_cleanup();
        return 1;
    }
    static const uint8_t payload[1460] = {1U};
    const struct http_file_event e = {
        .type = HTTP_FILE_DATA, .file_id = 1U, .data = payload, .length = sizeof(payload)};
    uint64_t elapsed = 0U;
    for (unsigned i = 0U; i < 16000U; ++i) {
        const uint64_t start = ns();
        for (unsigned j = 0U; j < 64U; ++j) {
            (void)file_restore_http(r, &e);
        }
        elapsed += ns() - start;
        (void)file_restore_drain(r, 64U, 0U);
    }
    printf("file enqueue 1460 B: %.2f ns/packet\n", (double)elapsed / (16000U * 64U));
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    file_restore_destroy(r);
    (void)rte_eal_cleanup();
    return stats.queue_drops == 0U ? 0 : 1;
}
