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

/* 触碰检测缓冲区与文件数据的每个字节：缓冲区指向失效内存时由 ASan 报告。 */
static void touch(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        event[1] ^= p[i];
    }
}

static void on_detect(void *arg, const struct http_detect_ctx *ctx)
{
    (void)arg;
    for (uint32_t i = 0; i < ctx->count; i++) {
        if (!detect_buf_valid(&ctx->bufs[i])) {
            abort();
        }
        touch(ctx->bufs[i].data, ctx->bufs[i].length);
    }
}

static uint64_t file_seq;

static uint64_t on_file(void *arg, const struct http_file_event *ev)
{
    (void)arg;
    if (ev->type == HTTP_FILE_BEGIN) {
        touch(ev->filename.data, ev->filename.length);
        touch(ev->content_type.data, ev->content_type.length);
        touch(ev->uri_path.data, ev->uri_path.length);
        touch(ev->host.data, ev->host.length);
        return (++file_seq & 1U) != 0U ? file_seq : 0U; /* 交替接收/放弃 */
    }
    touch(ev->data, ev->length);
    return 0U;
}

static void check_snapshot(void)
{
    struct detect_buf bufs[HTTP_BUF_SNAPSHOT_MAX];
    for (uint8_t d = 0; d < 2U; d++) {
        const uint32_t n = http_session_buffers(&session, d, bufs, HTTP_BUF_SNAPSHOT_MAX);
        for (uint32_t i = 0; i < n; i++) {
            touch(bufs[i].data, bufs[i].length);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        const struct http_config cfg = {.max_output = 256U * 1024U,
                                        .tsc_hz = 1000U,
                                        .emit = on_emit,
                                        .body = on_body,
                                        .detect = on_detect,
                                        .file = on_file,
                                        .body_detect_max = 4096U};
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
            check_snapshot();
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
