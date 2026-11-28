/* 测试与工具共用：按构建选择 zlib-ng 原生或 zlib 兼容 API 生成压缩数据。 */
#ifndef PROBE_PROTO_HTTP_ZCOMPAT_TEST_H
#define PROBE_PROTO_HTTP_ZCOMPAT_TEST_H

#include <stdint.h>
#include <string.h>

#ifdef HTTP_USE_ZLIB_NG
#include <zlib-ng.h>
typedef zng_stream test_zstream;
#define TEST_Z(name) zng_##name
#else
#include <zlib.h>
typedef z_stream test_zstream;
#define TEST_Z(name) name
#endif

/* window_bits：31 gzip，15 zlib 封装 deflate，-15 裸 deflate。返回输出长度，失败为 0。 */
static inline uint32_t test_compress(int window_bits, const uint8_t *in, uint32_t in_len,
                                     uint8_t *out, uint32_t cap)
{
    test_zstream z;
    memset(&z, 0, sizeof(z));
    if (TEST_Z(deflateInit2)(&z, 6, Z_DEFLATED, window_bits, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return 0U;
    }
    z.next_in = (void *)(uintptr_t)in;
    z.avail_in = in_len;
    z.next_out = out;
    z.avail_out = cap;
    const int rc = TEST_Z(deflate)(&z, Z_FINISH);
    const uint32_t n = cap - (uint32_t)z.avail_out;
    (void)TEST_Z(deflateEnd)(&z);
    return rc == Z_STREAM_END ? n : 0U;
}

#endif
