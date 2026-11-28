/* HTTP 解析器 libFuzzer：输入首字节控制切分步长，按 0xFF 分隔符切换方向/注入缺口。 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"

static struct http_worker worker;
static struct http_session session;
static uint8_t event[64U * 1024U];

static void on_emit(void *arg, const struct http_txn_view *txn)
{
    (void)arg;
    uint32_t len = 0;
    (void)http_txn_encode(txn, 0U, event, sizeof(event), &len);
}

static void on_body(void *arg, const struct http_body_chunk *chunk)
{
    (void)arg;
    if (chunk->length != 0U) {
        event[0] ^= chunk->data[chunk->length - 1U];
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        const struct http_config cfg = {
            .max_output = 256U * 1024U, .tsc_hz = 1000U, .emit = on_emit, .body = on_body};
        if (!http_worker_init(&worker, &cfg)) {
            abort();
        }
        ready = 1;
    }
    if (size == 0U) {
        return 0;
    }
    const uint32_t step = (uint32_t)(data[0] % 64U) + 1U;
    http_session_init(&session, &worker, NULL, 1U);
    uint8_t dir = 0U;
    size_t pos = 1U;
    while (pos < size) {
        const uint8_t *sep = memchr(data + pos, 0xFF, size - pos);
        const size_t end = sep != NULL ? (size_t)(sep - data) : size;
        for (size_t off = pos; off < end; off += step) {
            const size_t n = end - off < step ? end - off : step;
            (void)http_session_parse(&session, data + off, (uint32_t)n, dir, off);
        }
        if (sep != NULL && end + 1U < size && (data[end + 1U] & 0x80U) != 0U) {
            http_session_gap(&session, dir, data[end + 1U] & 0x7FU);
        }
        dir ^= 1U;
        pos = end + 1U;
    }
    http_session_end(&session);
    if (worker.free_count != HTTP_INFLATE_SLOTS) {
        abort();
    }
    return 0;
}
