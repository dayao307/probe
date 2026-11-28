/*
 * gzip/deflate 流式解压。zlib-ng 原生 API 优先（HTTP_USE_ZLIB_NG），否则退回 zlib
 * 兼容 API。所有 zlib 内部分配来自槽位内的固定内存区（bump 分配），热路径无 malloc。
 * 每消息解压输出受 max_output 与 max_ratio 双重限制，超限即停止解码并计数。
 */
#include <stdalign.h>
#include <stdlib.h>
#include <string.h>

#include "http_internal.h"

#ifdef HTTP_USE_ZLIB_NG
#include <zlib-ng.h>
typedef zng_stream http_zstream;
#define HTTP_Z(name) zng_##name
#else
#include <zlib.h>
typedef z_stream http_zstream;
#define HTTP_Z(name) name
#endif

struct http_inflate_slot {
    http_zstream strm;
    uint64_t in_total;
    uint64_t out_total;
    uint32_t used;
    uint8_t encoding;
    uint8_t initialized;
    uint8_t finished;
    uint8_t stashed;
    uint8_t stash;
    alignas(64) uint8_t arena[HTTP_INFLATE_ARENA];
};

static void *slot_alloc(void *opaque, unsigned int items, unsigned int size)
{
    struct http_inflate_slot *slot = opaque;
    if (size != 0U && items > UINT32_MAX / size) {
        return NULL;
    }
    const uint32_t bytes = items * size;
    const uint32_t start = (slot->used + 63U) & ~63U;
    if (start < slot->used || start > HTTP_INFLATE_ARENA || bytes > HTTP_INFLATE_ARENA - start) {
        return NULL;
    }
    slot->used = start + bytes;
    return slot->arena + start;
}

static void slot_free(void *opaque, void *address)
{
    /* bump 分配：随槽位释放整体回收。 */
    (void)opaque;
    (void)address;
}

bool http_inflate_pool_init(struct http_worker *worker)
{
    worker->slots = aligned_alloc(64U, sizeof(*worker->slots) * HTTP_INFLATE_SLOTS);
    worker->out = aligned_alloc(64U, HTTP_INFLATE_CHUNK);
    if (worker->slots == NULL || worker->out == NULL) {
        http_inflate_pool_fini(worker);
        return false;
    }
    memset(worker->slots, 0, sizeof(*worker->slots) * HTTP_INFLATE_SLOTS);
    for (uint32_t i = 0; i < HTTP_INFLATE_SLOTS; i++) {
        worker->free_list[i] = (uint8_t)(HTTP_INFLATE_SLOTS - 1U - i);
    }
    worker->free_count = HTTP_INFLATE_SLOTS;
    return true;
}

void http_inflate_pool_fini(struct http_worker *worker)
{
    if (worker->slots != NULL) {
        for (uint32_t i = 0; i < HTTP_INFLATE_SLOTS; i++) {
            if (worker->slots[i].initialized != 0U) {
                (void)HTTP_Z(inflateEnd)(&worker->slots[i].strm);
            }
        }
    }
    free(worker->slots);
    free(worker->out);
    worker->slots = NULL;
    worker->out = NULL;
    worker->free_count = 0U;
}

int http_inflate_acquire(struct http_worker *worker, enum http_encoding encoding)
{
    if (worker->free_count == 0U || worker->slots == NULL) {
        worker->stats.decomp_no_slot++;
        return -1;
    }
    const uint8_t index = worker->free_list[--worker->free_count];
    struct http_inflate_slot *slot = &worker->slots[index];
    memset(&slot->strm, 0, sizeof(slot->strm));
    slot->strm.zalloc = slot_alloc;
    slot->strm.zfree = slot_free;
    slot->strm.opaque = slot;
    slot->in_total = 0U;
    slot->out_total = 0U;
    slot->used = 0U;
    slot->encoding = (uint8_t)encoding;
    slot->initialized = 0U;
    slot->finished = 0U;
    slot->stashed = 0U;
    worker->stats.decomp_messages++;
    return index;
}

void http_inflate_release(struct http_worker *worker, int slot)
{
    if (slot < 0 || (uint32_t)slot >= HTTP_INFLATE_SLOTS || worker->slots == NULL ||
        worker->free_count >= HTTP_INFLATE_SLOTS) {
        return;
    }
    struct http_inflate_slot *s = &worker->slots[slot];
    if (s->initialized != 0U) {
        (void)HTTP_Z(inflateEnd)(&s->strm);
        s->initialized = 0U;
    }
    worker->free_list[worker->free_count++] = (uint8_t)slot;
}

/* deflate 是否带 zlib 头（RFC 1950）：CM=8、CINFO<=7、FCHECK 校验通过且无预设字典。 */
static bool zlib_header(uint8_t cmf, uint8_t flg)
{
    return (cmf & 0x0FU) == 8U && (cmf >> 4U) <= 7U && (((uint32_t)cmf << 8U) | flg) % 31U == 0U &&
           (flg & 0x20U) == 0U;
}

static enum http_inflate_rc run(struct http_worker *worker, struct http_inflate_slot *s,
                                const uint8_t *data, uint32_t length, http_inflate_sink sink,
                                void *ctx)
{
    const struct http_config *cfg = &worker->config;
    s->strm.next_in = (void *)(uintptr_t)data;
    s->strm.avail_in = length;
    /* 每次调用最多产生 max_output 字节，循环次数有界。 */
    const uint32_t max_iter = cfg->max_output / HTTP_INFLATE_CHUNK + 4U;
    for (uint32_t iter = 0; iter < max_iter; iter++) {
        const uint32_t before_in = (uint32_t)s->strm.avail_in;
        s->strm.next_out = worker->out;
        s->strm.avail_out = HTTP_INFLATE_CHUNK;
        const int rc = HTTP_Z(inflate)(&s->strm, Z_NO_FLUSH);
        const uint32_t produced = HTTP_INFLATE_CHUNK - (uint32_t)s->strm.avail_out;
        s->in_total += before_in - (uint32_t)s->strm.avail_in;
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            return HTTP_INFLATE_ERROR;
        }
        const uint64_t ratio_cap = s->in_total * cfg->max_ratio + HTTP_INFLATE_SLACK;
        const uint64_t cap = ratio_cap < cfg->max_output ? ratio_cap : cfg->max_output;
        const uint64_t allowed = cap > s->out_total ? cap - s->out_total : 0U;
        const bool limited = produced > allowed;
        const uint32_t emit = limited ? (uint32_t)allowed : produced;
        if (emit != 0U) {
            sink(ctx, worker->out, emit);
            s->out_total += emit;
            worker->stats.decomp_bytes += emit;
        }
        if (limited) {
            worker->stats.decomp_limit++;
            s->finished = 1U;
            return HTTP_INFLATE_LIMIT;
        }
        if (rc == Z_STREAM_END) {
            /* 忽略 gzip 多成员与尾随数据。 */
            s->finished = 1U;
            return HTTP_INFLATE_END;
        }
        if (s->strm.avail_in == 0U && s->strm.avail_out != 0U) {
            return HTTP_INFLATE_OK;
        }
        if (rc == Z_BUF_ERROR && produced == 0U) {
            return HTTP_INFLATE_OK;
        }
    }
    worker->stats.decomp_limit++;
    s->finished = 1U;
    return HTTP_INFLATE_LIMIT;
}

enum http_inflate_rc http_inflate_feed(struct http_worker *worker, int slot, const uint8_t *data,
                                       uint32_t length, http_inflate_sink sink, void *ctx)
{
    if (slot < 0 || (uint32_t)slot >= HTTP_INFLATE_SLOTS || worker->slots == NULL) {
        return HTTP_INFLATE_ERROR;
    }
    struct http_inflate_slot *s = &worker->slots[slot];
    if (s->finished != 0U || length == 0U) {
        return s->finished != 0U ? HTTP_INFLATE_END : HTTP_INFLATE_OK;
    }
    bool first_call = false;
    if (s->initialized == 0U) {
        int bits = 16 + 15;
        if (s->encoding == HTTP_ENC_DEFLATE) {
            /* 判别 zlib 封装需要前两个字节，首次只到 1 字节时先暂存。 */
            if (s->stashed == 0U && length < 2U) {
                s->stash = data[0];
                s->stashed = 1U;
                return HTTP_INFLATE_OK;
            }
            const uint8_t b0 = s->stashed != 0U ? s->stash : data[0];
            const uint8_t b1 = s->stashed != 0U ? data[0] : data[1];
            bits = zlib_header(b0, b1) ? 15 : -15;
        }
        if (HTTP_Z(inflateInit2)(&s->strm, bits) != Z_OK) {
            worker->stats.decomp_error++;
            return HTTP_INFLATE_ERROR;
        }
        s->initialized = 1U;
        first_call = s->stashed == 0U && bits == 15;
        if (s->stashed != 0U) {
            const enum http_inflate_rc rc = run(worker, s, &s->stash, 1U, sink, ctx);
            if (rc != HTTP_INFLATE_OK) {
                worker->stats.decomp_error += rc == HTTP_INFLATE_ERROR ? 1U : 0U;
                return rc;
            }
        }
    }
    enum http_inflate_rc rc = run(worker, s, data, length, sink, ctx);
    if (rc == HTTP_INFLATE_ERROR && first_call && s->out_total == 0U &&
        HTTP_Z(inflateReset2)(&s->strm, -15) == Z_OK) {
        /* 头部校验碰巧通过的裸 deflate：按裸流重试一次。 */
        s->in_total = 0U;
        rc = run(worker, s, data, length, sink, ctx);
    }
    if (rc == HTTP_INFLATE_ERROR) {
        worker->stats.decomp_error++;
    }
    return rc;
}
