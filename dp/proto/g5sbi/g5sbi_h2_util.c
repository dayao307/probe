#include "g5sbi_h2_util.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

#define H2_FRAME_HEADER_LEN 9U
#define H2_MAX_FRAME_PAYLOAD 65535U
#define H2_MAX_HEADER_BLOCK 8192U
#define H2_PREFACE_LEN 24U
#define H2_TYPE_DATA 0x0U
#define H2_TYPE_HEADERS 0x1U
#define H2_TYPE_CONTINUATION 0x9U
#define H2_FLAG_END_STREAM 0x1U
#define H2_FLAG_END_HEADERS 0x4U
#define H2_FLAG_PADDED 0x8U
#define H2_FLAG_PRIORITY 0x20U
#define H2_STATIC_TABLE_LEN 61U
#define H2_DYNAMIC_ENTRIES 64U
#define H2_NAME_MAX 80U
#define H2_VALUE_MAX 512U

struct h2_static_entry {
    const char *name;
    const char *value;
};

static const struct h2_static_entry h2_static_table[H2_STATIC_TABLE_LEN + 1U] = {
    {NULL, NULL},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};

struct h2_dynamic_entry {
    char name[H2_NAME_MAX];
    char value[H2_VALUE_MAX];
};

struct h2_dynamic_table {
    struct h2_dynamic_entry entries[H2_DYNAMIC_ENTRIES];
    size_t count;
};

struct nghttp2_nv_compat {
    uint8_t *name;
    uint8_t *value;
    size_t namelen;
    size_t valuelen;
    uint8_t flags;
};

typedef int (*nghttp2_inflate_new_fn)(void **inflater);
typedef void (*nghttp2_inflate_del_fn)(void *inflater);
typedef ssize_t (*nghttp2_inflate_hd2_fn)(void *inflater, struct nghttp2_nv_compat *nv,
                                          int *inflate_flags, const uint8_t *in, size_t inlen,
                                          int in_final);
typedef int (*nghttp2_inflate_end_headers_fn)(void *inflater);

struct nghttp2_runtime {
    void *handle;
    nghttp2_inflate_new_fn inflate_new;
    nghttp2_inflate_del_fn inflate_del;
    nghttp2_inflate_hd2_fn inflate_hd2;
    nghttp2_inflate_end_headers_fn inflate_end_headers;
};

struct h2_stream_state {
    bool used;
    uint32_t stream_id;
    bool request_done;
    bool response_done;
    bool body_truncated;
    uint16_t status;
    uint8_t *body;
    size_t body_len;
    char method[8];
    char path[G5SBI_MAX_PATH];
    char location[G5SBI_MAX_URI];
    uint8_t header_block[H2_MAX_HEADER_BLOCK];
    size_t header_block_len;
    bool continuation;
    bool end_stream;
};

struct g5sbi_h2_parser {
    size_t max_streams;
    size_t max_body;
    struct h2_stream_state *streams;
    uint8_t frame_header[H2_FRAME_HEADER_LEN];
    size_t frame_header_len;
    uint8_t payload[H2_MAX_FRAME_PAYLOAD + 1U];
    size_t payload_len;
    size_t payload_pos;
    uint32_t frame_payload_len;
    uint8_t frame_type;
    uint8_t frame_flags;
    uint32_t frame_stream_id;
    bool in_payload;
    bool preface_seen[2];
    size_t preface_len[2];
    struct h2_dynamic_table dynamic[2];
    struct nghttp2_runtime ng;
    void *inflater[2];
    bool huffman_ready;
};

/**
 * 函数名称：g5sbi_h2_util_copy_text
 * 函数功能：按显式长度复制文本并保证 NUL 终止。
 * 参数说明：
 *   [输出] dst：目标缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 *   [输入] src：源字符串。
 *   [输入] src_len：源字符串长度。
 */
static void g5sbi_h2_util_copy_text(char *dst, size_t capacity, const char *src, size_t src_len)
{
    size_t len = src_len;

    if (dst == NULL || capacity == 0U || src == NULL) {
        return;
    }
    if (len >= capacity) {
        len = capacity - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/**
 * 函数名称：g5sbi_h2_util_read_u24_be
 * 函数功能：读取 24 位大端无符号整数。
 * 参数说明：
 *   [输入] input：输入字节。
 */
static uint32_t g5sbi_h2_util_read_u24_be(const uint8_t *input)
{
    return ((uint32_t)input[0] << 16U) | ((uint32_t)input[1] << 8U) | input[2];
}

/**
 * 函数名称：g5sbi_h2_util_read_u31_be
 * 函数功能：读取 HTTP/2 31 位大端流标识。
 * 参数说明：
 *   [输入] input：输入字节。
 */
static uint32_t g5sbi_h2_util_read_u31_be(const uint8_t *input)
{
    return (((uint32_t)input[0] & 0x7fU) << 24U) | ((uint32_t)input[1] << 16U) |
           ((uint32_t)input[2] << 8U) | input[3];
}

/**
 * 函数名称：g5sbi_h2_util_load_sym
 * 函数功能：从动态库句柄解析符号并复制函数指针值。
 * 参数说明：
 *   [输入] handle：动态库句柄。
 *   [输入] name：符号或头部名称。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] output_size：输出存储大小。
 */
static void g5sbi_h2_util_load_sym(void *handle, const char *name, void *output, size_t output_size)
{
    void *symbol = dlsym(handle, name);

    if (symbol != NULL) {
        memcpy(output, &symbol, output_size);
    }
}

/**
 * 函数名称：g5sbi_h2_util_nghttp2_runtime_load
 * 函数功能：运行时加载 nghttp2 并解析 HPACK 解码符号。
 * 参数说明：
 *   [输入/输出] rt：nghttp2 运行时状态。
 */
static bool g5sbi_h2_util_nghttp2_runtime_load(struct nghttp2_runtime *rt)
{
    static const char *candidates[] = {"libnghttp2.so.14", "libnghttp2.so"};
    size_t i;

    memset(rt, 0, sizeof(*rt));
    for (i = 0U; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        rt->handle = dlopen(candidates[i], RTLD_NOW | RTLD_LOCAL);
        if (rt->handle != NULL) {
            break;
        }
    }
    if (rt->handle == NULL) {
        return false;
    }
    g5sbi_h2_util_load_sym(rt->handle, "nghttp2_hd_inflate_new", &rt->inflate_new,
                           sizeof(rt->inflate_new));
    g5sbi_h2_util_load_sym(rt->handle, "nghttp2_hd_inflate_del", &rt->inflate_del,
                           sizeof(rt->inflate_del));
    g5sbi_h2_util_load_sym(rt->handle, "nghttp2_hd_inflate_hd2", &rt->inflate_hd2,
                           sizeof(rt->inflate_hd2));
    g5sbi_h2_util_load_sym(rt->handle, "nghttp2_hd_inflate_end_headers", &rt->inflate_end_headers,
                           sizeof(rt->inflate_end_headers));
    if (rt->inflate_new == NULL || rt->inflate_del == NULL || rt->inflate_hd2 == NULL ||
        rt->inflate_end_headers == NULL) {
        (void)dlclose(rt->handle);
        memset(rt, 0, sizeof(*rt));
        return false;
    }
    return true;
}

/**
 * 函数名称：g5sbi_h2_util_hpack_int_decode
 * 函数功能：解码 HPACK 前缀整数。
 * 参数说明：
 *   [输入] input：输入字节。
 *   [输入] length：长度或数据长度。
 *   [输出] pos：当前解析位置。
 *   [输入] prefix_bits：HPACK 整数前缀位数。
 *   [输入] value：JSON 标量值。
 */
static bool g5sbi_h2_util_hpack_int_decode(const uint8_t *input, size_t length, size_t *pos,
                                           uint8_t prefix_bits, uint32_t *value)
{
    uint32_t mask = (1U << prefix_bits) - 1U;
    uint32_t result;
    uint32_t shift = 0U;

    if (*pos >= length) {
        return false;
    }
    result = input[(*pos)++] & mask;
    if (result < mask) {
        *value = result;
        return true;
    }
    while (*pos < length && shift <= 28U) {
        uint8_t byte = input[(*pos)++];
        result += (uint32_t)(byte & 0x7fU) << shift;
        shift += 7U;
        if ((byte & 0x80U) == 0U) {
            *value = result;
            return true;
        }
    }
    return false;
}

/**
 * 函数名称：g5sbi_h2_util_hpack_string_decode_raw
 * 函数功能：解码未 Huffman 编码的 HPACK 字符串。
 * 参数说明：
 *   [输入] input：输入字节。
 *   [输入] length：长度或数据长度。
 *   [输出] pos：当前解析位置。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 *   [输出] huffman：是否为 Huffman 编码字符串。
 */
static bool g5sbi_h2_util_hpack_string_decode_raw(const uint8_t *input, size_t length, size_t *pos,
                                                  char *output, size_t capacity, bool *huffman)
{
    uint32_t value_len;
    size_t start;
    size_t length_pos = *pos;

    if (!g5sbi_h2_util_hpack_int_decode(input, length, pos, 7U, &value_len) ||
        value_len > length - *pos) {
        return false;
    }
    start = *pos;
    *pos += value_len;
    if (huffman != NULL) {
        *huffman = (input[length_pos] & 0x80U) != 0U;
    }
    g5sbi_h2_util_copy_text(output, capacity, (const char *)input + start, value_len);
    return true;
}

/**
 * 函数名称：g5sbi_h2_util_hpack_lookup
 * 函数功能：查询 HPACK 静态表或简化动态表条目。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] direction：字节流方向。
 *   [输入] index：HPACK 表索引。
 *   [输入] name：符号或头部名称。
 *   [输入] value：JSON 标量值。
 */
static bool g5sbi_h2_util_hpack_lookup(struct g5sbi_h2_parser *parser, uint8_t direction,
                                       uint32_t index, const char **name, const char **value)
{
    const struct h2_dynamic_entry *entry;

    if (index > 0U && index <= H2_STATIC_TABLE_LEN) {
        *name = h2_static_table[index].name;
        *value = h2_static_table[index].value;
        return *name != NULL;
    }
    index -= H2_STATIC_TABLE_LEN + 1U;
    if (index < parser->dynamic[direction].count) {
        entry = &parser->dynamic[direction].entries[index];
        *name = entry->name;
        *value = entry->value;
        return true;
    }
    return false;
}

/**
 * 函数名称：g5sbi_h2_util_hpack_dynamic_insert
 * 函数功能：向简化 HPACK 动态表插入条目。
 * 参数说明：
 *   [输入/输出] table：用户节点表。
 *   [输入] name：符号或头部名称。
 *   [输入] value：JSON 标量值。
 */
static void g5sbi_h2_util_hpack_dynamic_insert(struct h2_dynamic_table *table, const char *name,
                                               const char *value)
{
    if (table->count == H2_DYNAMIC_ENTRIES) {
        table->count--;
    }
    if (table->count != 0U) {
        memmove(&table->entries[1], &table->entries[0], table->count * sizeof(table->entries[0]));
    }
    g5sbi_h2_util_copy_text(table->entries[0].name, sizeof(table->entries[0].name), name,
                            strlen(name));
    g5sbi_h2_util_copy_text(table->entries[0].value, sizeof(table->entries[0].value), value,
                            strlen(value));
    table->count++;
}

struct header_capture {
    char method[8];
    char path[G5SBI_MAX_PATH];
    char location[G5SBI_MAX_URI];
    uint16_t status;
};

/**
 * 函数名称：g5sbi_h2_util_capture_header
 * 函数功能：保存方法、路径、状态码和 Location 头。
 * 参数说明：
 *   [输出] capture：头部提取结果。
 *   [输入] name：符号或头部名称。
 *   [输入] name_len：名称长度。
 *   [输入] value：JSON 标量值。
 *   [输入] value_len：值长度。
 */
static void g5sbi_h2_util_capture_header(struct header_capture *capture, const char *name,
                                         size_t name_len, const char *value, size_t value_len)
{
    if (name_len == 7U && memcmp(name, ":method", 7U) == 0) {
        g5sbi_h2_util_copy_text(capture->method, sizeof(capture->method), value, value_len);
    } else if (name_len == 5U && memcmp(name, ":path", 5U) == 0) {
        g5sbi_h2_util_copy_text(capture->path, sizeof(capture->path), value, value_len);
    } else if (name_len == 7U && memcmp(name, ":status", 7U) == 0) {
        char status_text[8] = {0};
        g5sbi_h2_util_copy_text(status_text, sizeof(status_text), value, value_len);
        capture->status = (uint16_t)strtoul(status_text, NULL, 10);
    } else if (name_len == 8U && memcmp(name, "location", 8U) == 0) {
        g5sbi_h2_util_copy_text(capture->location, sizeof(capture->location), value, value_len);
    }
}

/**
 * 函数名称：g5sbi_h2_util_hpack_decode_fallback
 * 函数功能：使用内部受限解码器解析非 Huffman HPACK 块。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] direction：字节流方向。
 *   [输入] input：输入字节。
 *   [输入] length：长度或数据长度。
 *   [输出] capture：头部提取结果。
 */
static int g5sbi_h2_util_hpack_decode_fallback(struct g5sbi_h2_parser *parser, uint8_t direction,
                                               const uint8_t *input, size_t length,
                                               struct header_capture *capture)
{
    size_t pos = 0U;
    bool saw_huffman = false;

    while (pos < length) {
        uint8_t first = input[pos];
        uint32_t index;
        const char *name = NULL;
        const char *value = NULL;
        char name_buf[H2_NAME_MAX] = {0};
        char value_buf[H2_VALUE_MAX] = {0};
        bool incremental = false;

        if ((first & 0x80U) != 0U) {
            if (!g5sbi_h2_util_hpack_int_decode(input, length, &pos, 7U, &index) ||
                !g5sbi_h2_util_hpack_lookup(parser, direction, index, &name, &value)) {
                return -1;
            }
            g5sbi_h2_util_copy_text(name_buf, sizeof(name_buf), name, strlen(name));
            g5sbi_h2_util_copy_text(value_buf, sizeof(value_buf), value, strlen(value));
        } else {
            uint8_t prefix;
            if ((first & 0x40U) != 0U) {
                prefix = 6U;
                incremental = true;
            } else if ((first & 0xe0U) == 0x20U) {
                uint32_t ignored;
                if (!g5sbi_h2_util_hpack_int_decode(input, length, &pos, 5U, &ignored)) {
                    return -1;
                }
                continue;
            } else {
                prefix = 4U;
            }
            if (!g5sbi_h2_util_hpack_int_decode(input, length, &pos, prefix, &index)) {
                return -1;
            }
            if (index == 0U) {
                bool huffman = false;
                if (!g5sbi_h2_util_hpack_string_decode_raw(input, length, &pos, name_buf,
                                                           sizeof(name_buf), &huffman)) {
                    return -1;
                }
                saw_huffman = saw_huffman || huffman;
                name = name_buf;
            } else {
                const char *ignored_value;
                if (!g5sbi_h2_util_hpack_lookup(parser, direction, index, &name, &ignored_value)) {
                    return -1;
                }
                g5sbi_h2_util_copy_text(name_buf, sizeof(name_buf), name, strlen(name));
                name = name_buf;
            }
            {
                bool huffman = false;
                if (!g5sbi_h2_util_hpack_string_decode_raw(input, length, &pos, value_buf,
                                                           sizeof(value_buf), &huffman)) {
                    return -1;
                }
                saw_huffman = saw_huffman || huffman;
                value = value_buf;
            }
            if (incremental && name != NULL && value != NULL) {
                g5sbi_h2_util_hpack_dynamic_insert(&parser->dynamic[direction], name, value);
            }
        }
        if (!saw_huffman || value_buf[0] == '\0') {
            g5sbi_h2_util_capture_header(capture, name_buf, strlen(name_buf), value_buf,
                                         strlen(value_buf));
        }
    }
    return saw_huffman ? -2 : 0;
}

/**
 * 函数名称：g5sbi_h2_util_hpack_decode_nghttp2
 * 函数功能：使用 nghttp2 完整解析 HPACK 块。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] direction：字节流方向。
 *   [输入] input：输入字节。
 *   [输入] length：长度或数据长度。
 *   [输出] capture：头部提取结果。
 */
static int g5sbi_h2_util_hpack_decode_nghttp2(struct g5sbi_h2_parser *parser, uint8_t direction,
                                              const uint8_t *input, size_t length,
                                              struct header_capture *capture)
{
    void *inflater = parser->inflater[direction];
    size_t pos = 0U;

    if (inflater == NULL) {
        return -1;
    }
    while (pos < length) {
        struct nghttp2_nv_compat nv;
        int flags = 0;
        ssize_t consumed =
            parser->ng.inflate_hd2(inflater, &nv, &flags, input + pos, length - pos, 1);
        if (consumed < 0) {
            return -1;
        }
        if (consumed == 0 && (flags & 0x2) == 0) {
            break;
        }
        pos += (size_t)consumed;
        if ((flags & 0x2) != 0) {
            g5sbi_h2_util_capture_header(capture, (const char *)nv.name, nv.namelen,
                                         (const char *)nv.value, nv.valuelen);
        }
        if (consumed == 0) {
            break;
        }
    }
    if (parser->ng.inflate_end_headers(inflater) != 0) {
        return -1;
    }
    return 0;
}

/**
 * 函数名称：g5sbi_h2_util_decode_headers
 * 函数功能：按可用后端解码 HTTP/2 头部块。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] direction：字节流方向。
 *   [输入] input：输入字节。
 *   [输入] length：长度或数据长度。
 *   [输出] capture：头部提取结果。
 */
static int g5sbi_h2_util_decode_headers(struct g5sbi_h2_parser *parser, uint8_t direction,
                                        const uint8_t *input, size_t length,
                                        struct header_capture *capture)
{
    memset(capture, 0, sizeof(*capture));
    if (parser->huffman_ready) {
        if (g5sbi_h2_util_hpack_decode_nghttp2(parser, direction, input, length, capture) == 0) {
            return 0;
        }
    }
    return g5sbi_h2_util_hpack_decode_fallback(parser, direction, input, length, capture);
}

/**
 * 函数名称：g5sbi_h2_util_stream_get
 * 函数功能：查找或创建 HTTP/2 stream 状态槽。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] stream_id：HTTP/2 stream 标识。
 *   [输入] create：不存在时是否创建 stream 状态。
 */
static struct h2_stream_state *g5sbi_h2_util_stream_get(struct g5sbi_h2_parser *parser,
                                                        uint32_t stream_id, bool create)
{
    size_t i;
    struct h2_stream_state *empty = NULL;

    for (i = 0U; i < parser->max_streams; i++) {
        if (parser->streams[i].used && parser->streams[i].stream_id == stream_id) {
            return &parser->streams[i];
        }
        if (!parser->streams[i].used && empty == NULL) {
            empty = &parser->streams[i];
        }
    }
    if (!create || empty == NULL) {
        return NULL;
    }
    memset(empty, 0, sizeof(*empty));
    empty->used = true;
    empty->stream_id = stream_id;
    empty->body = calloc(1U, parser->max_body);
    if (empty->body == NULL) {
        empty->used = false;
        return NULL;
    }
    return empty;
}

/**
 * 函数名称：g5sbi_h2_util_stream_release
 * 函数功能：释放 HTTP/2 stream 状态槽和消息体缓存。
 * 参数说明：
 *   [输入/输出] stream：HTTP/2 stream 状态。
 */
static void g5sbi_h2_util_stream_release(struct h2_stream_state *stream)
{
    if (stream == NULL) {
        return;
    }
    free(stream->body);
    memset(stream, 0, sizeof(*stream));
}

/**
 * 函数名称：g5sbi_h2_util_emit_message
 * 函数功能：向上层提交完整请求或响应并释放 stream 槽。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入/输出] stream：HTTP/2 stream 状态。
 *   [输入] direction：字节流方向。
 *   [输入] callback：消息或 TLV 回调。
 *   [输入] user：回调用户上下文。
 */
static void g5sbi_h2_util_emit_message(struct g5sbi_h2_parser *parser,
                                       struct h2_stream_state *stream, uint8_t direction,
                                       g5sbi_h2_message_cb callback, void *user)
{
    struct g5sbi_h2_message message;

    if (callback == NULL || stream == NULL) {
        return;
    }
    memset(&message, 0, sizeof(message));
    message.stream_id = stream->stream_id;
    message.direction = direction;
    message.status = stream->status;
    message.body_truncated = stream->body_truncated;
    message.body = stream->body;
    message.body_len = stream->body_len;
    g5sbi_h2_util_copy_text(message.method, sizeof(message.method), stream->method,
                            strlen(stream->method));
    g5sbi_h2_util_copy_text(message.path, sizeof(message.path), stream->path, strlen(stream->path));
    g5sbi_h2_util_copy_text(message.location, sizeof(message.location), stream->location,
                            strlen(stream->location));
    callback(user, &message);
    if (direction == G5SBI_H2_CLIENT_TO_SERVER) {
        stream->request_done = true;
    } else {
        stream->response_done = true;
    }
    stream->body_len = 0U;
    stream->body_truncated = false;
    g5sbi_h2_util_stream_release(stream);
    (void)parser;
}

/**
 * 函数名称：g5sbi_h2_util_apply_headers
 * 函数功能：把解码出的头部字段应用到 stream 状态。
 * 参数说明：
 *   [输入/输出] stream：HTTP/2 stream 状态。
 *   [输入] direction：字节流方向。
 *   [输入] capture：头部提取结果。
 */
static void g5sbi_h2_util_apply_headers(struct h2_stream_state *stream, uint8_t direction,
                                        const struct header_capture *capture)
{
    if (direction == G5SBI_H2_CLIENT_TO_SERVER) {
        g5sbi_h2_util_copy_text(stream->method, sizeof(stream->method), capture->method,
                                strlen(capture->method));
        g5sbi_h2_util_copy_text(stream->path, sizeof(stream->path), capture->path,
                                strlen(capture->path));
    }
    if (capture->status != 0U) {
        stream->status = capture->status;
    }
    if (capture->location[0] != '\0') {
        g5sbi_h2_util_copy_text(stream->location, sizeof(stream->location), capture->location,
                                strlen(capture->location));
    }
}

/**
 * 函数名称：g5sbi_h2_util_append_body
 * 函数功能：追加 DATA 帧负载并标记截断。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入/输出] stream：HTTP/2 stream 状态。
 *   [输入] payload：帧负载。
 *   [输入] length：长度或数据长度。
 */
static int g5sbi_h2_util_append_body(struct g5sbi_h2_parser *parser, struct h2_stream_state *stream,
                                     const uint8_t *payload, size_t length)
{
    size_t space;

    if (length == 0U) {
        return 0;
    }
    if (stream->body_len >= parser->max_body) {
        stream->body_truncated = true;
        return 0;
    }
    space = parser->max_body - stream->body_len;
    if (length > space) {
        length = space;
        stream->body_truncated = true;
    }
    memcpy(stream->body + stream->body_len, payload, length);
    stream->body_len += length;
    return 0;
}

/**
 * 函数名称：g5sbi_h2_util_process_headers
 * 函数功能：处理 HEADERS 帧、填充、优先级和分片状态。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] direction：字节流方向。
 *   [输入] stream_id：HTTP/2 stream 标识。
 *   [输入] flags：HTTP/2 帧标志。
 *   [输入] payload：帧负载。
 *   [输入] length：长度或数据长度。
 *   [输入] callback：消息或 TLV 回调。
 *   [输入] user：回调用户上下文。
 */
static int g5sbi_h2_util_process_headers(struct g5sbi_h2_parser *parser, uint8_t direction,
                                         uint32_t stream_id, uint8_t flags, const uint8_t *payload,
                                         size_t length, g5sbi_h2_message_cb callback, void *user)
{
    struct h2_stream_state *stream = g5sbi_h2_util_stream_get(parser, stream_id, true);
    size_t offset = 0U;
    size_t block_len = length;
    struct header_capture capture;

    if (stream == NULL || stream_id == 0U) {
        return -1;
    }
    if ((flags & H2_FLAG_PADDED) != 0U) {
        uint8_t pad_len;
        if (length == 0U) {
            return -1;
        }
        pad_len = payload[0];
        if ((size_t)pad_len + 1U > length) {
            return -1;
        }
        offset = 1U;
        block_len -= (size_t)pad_len + 1U;
    }
    if ((flags & H2_FLAG_PRIORITY) != 0U) {
        if (block_len < 5U) {
            return -1;
        }
        offset += 5U;
        block_len -= 5U;
    }
    if (block_len > H2_MAX_HEADER_BLOCK - stream->header_block_len) {
        return -1;
    }
    memcpy(stream->header_block + stream->header_block_len, payload + offset, block_len);
    stream->header_block_len += block_len;
    if ((flags & H2_FLAG_END_STREAM) != 0U) {
        stream->end_stream = true;
    }
    if ((flags & H2_FLAG_END_HEADERS) == 0U) {
        stream->continuation = true;
        return 0;
    }
    if (g5sbi_h2_util_decode_headers(parser, direction, stream->header_block,
                                     stream->header_block_len, &capture) != 0) {
        stream->header_block_len = 0U;
        stream->continuation = false;
        return -1;
    }
    g5sbi_h2_util_apply_headers(stream, direction, &capture);
    stream->header_block_len = 0U;
    stream->continuation = false;
    if (stream->end_stream) {
        g5sbi_h2_util_emit_message(parser, stream, direction, callback, user);
    }
    return 0;
}

/**
 * 函数名称：g5sbi_h2_util_process_frame
 * 函数功能：按帧类型分发 DATA、HEADERS 和 CONTINUATION 处理。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] direction：字节流方向。
 *   [输入] callback：消息或 TLV 回调。
 *   [输入] user：回调用户上下文。
 */
static int g5sbi_h2_util_process_frame(struct g5sbi_h2_parser *parser, uint8_t direction,
                                       g5sbi_h2_message_cb callback, void *user)
{
    struct h2_stream_state *stream;

    if (parser->frame_type == H2_TYPE_DATA) {
        const uint8_t *body = parser->payload;
        size_t body_len = parser->frame_payload_len;

        stream = g5sbi_h2_util_stream_get(parser, parser->frame_stream_id, true);
        if (stream == NULL || parser->frame_stream_id == 0U) {
            return -1;
        }
        if ((parser->frame_flags & H2_FLAG_PADDED) != 0U) {
            uint8_t pad_len;
            if (body_len == 0U) {
                return -1;
            }
            pad_len = body[0];
            if ((size_t)pad_len + 1U > body_len) {
                return -1;
            }
            body++;
            body_len -= (size_t)pad_len + 1U;
        }
        if (g5sbi_h2_util_append_body(parser, stream, body, body_len) != 0) {
            return -1;
        }
        if ((parser->frame_flags & H2_FLAG_END_STREAM) != 0U) {
            g5sbi_h2_util_emit_message(parser, stream, direction, callback, user);
        }
        return 0;
    }
    if (parser->frame_type == H2_TYPE_HEADERS) {
        return g5sbi_h2_util_process_headers(parser, direction, parser->frame_stream_id,
                                             parser->frame_flags, parser->payload,
                                             parser->frame_payload_len, callback, user);
    }
    if (parser->frame_type == H2_TYPE_CONTINUATION) {
        stream = g5sbi_h2_util_stream_get(parser, parser->frame_stream_id, false);
        if (stream == NULL || !stream->continuation ||
            parser->frame_payload_len > H2_MAX_HEADER_BLOCK - stream->header_block_len) {
            return -1;
        }
        memcpy(stream->header_block + stream->header_block_len, parser->payload,
               parser->frame_payload_len);
        stream->header_block_len += parser->frame_payload_len;
        if ((parser->frame_flags & H2_FLAG_END_HEADERS) != 0U) {
            struct header_capture capture;
            if (g5sbi_h2_util_decode_headers(parser, direction, stream->header_block,
                                             stream->header_block_len, &capture) != 0) {
                stream->header_block_len = 0U;
                stream->continuation = false;
                return -1;
            }
            g5sbi_h2_util_apply_headers(stream, direction, &capture);
            stream->header_block_len = 0U;
            stream->continuation = false;
            if (stream->end_stream) {
                g5sbi_h2_util_emit_message(parser, stream, direction, callback, user);
            }
        }
        return 0;
    }
    return 0;
}

struct observer_stream_corr {
    bool used;
    uint32_t stream_id;
    struct g5sbi_signal request;
};

struct g5sbi_observer {
    struct g5sbi_h2_parser *parser;
    struct g5sbi_config config;
    enum g5sbi_interface interface_type;
    struct g5sbi_user_table users;
    struct observer_stream_corr *streams;
    size_t *stream_hash;
    size_t hash_capacity;
    size_t empty_hint;
    size_t max_streams;
};

struct observer_callback_ctx {
    struct g5sbi_observer *observer;
    uint64_t ts_ns;
    g5sbi_tlv_log_cb callback;
    void *user;
};

/**
 * 函数名称：g5sbi_h2_util_hash_position
 * 函数功能：计算 stream 标识在开放寻址哈希表中的起始槽位。
 * 参数说明：
 *   [输入] stream_id：HTTP/2 stream 标识。
 *   [输入] capacity：哈希表容量。
 */
static size_t g5sbi_h2_util_hash_position(uint32_t stream_id, size_t capacity)
{
    return ((size_t)stream_id * UINT32_C(2654435761)) & (capacity - 1U);
}

/**
 * 函数名称：g5sbi_h2_util_hash_put
 * 函数功能：向开放寻址哈希表写入 stream 到关联槽位的映射。
 * 参数说明：
 *   [输出] hash：stream 哈希表。
 *   [输入] capacity：哈希表容量。
 *   [输入] stream_id：HTTP/2 stream 标识。
 *   [输入] index：关联表索引。
 */
static bool g5sbi_h2_util_hash_put(size_t *hash, size_t capacity, uint32_t stream_id, size_t index)
{
    size_t step;

    for (step = 0U; step < capacity; step++) {
        size_t pos = (g5sbi_h2_util_hash_position(stream_id, capacity) + step) & (capacity - 1U);
        if (hash[pos] == 0U || hash[pos] == SIZE_MAX || hash[pos] == index + 1U) {
            hash[pos] = index + 1U;
            return true;
        }
    }
    return false;
}

/**
 * 函数名称：g5sbi_h2_util_observer_hash_rebuild
 * 函数功能：按关联表容量重建 stream 哈希索引。
 * 参数说明：
 *   [输入/输出] observer：信令观察器。
 */
static int g5sbi_h2_util_observer_hash_rebuild(struct g5sbi_observer *observer)
{
    size_t capacity = 16U;
    size_t *hash;
    size_t i;

    while (capacity < observer->max_streams * 2U) {
        if (capacity > SIZE_MAX / 2U) {
            return -1;
        }
        capacity *= 2U;
    }
    hash = calloc(capacity, sizeof(*hash));
    if (hash == NULL) {
        return -1;
    }
    for (i = 0U; i < observer->max_streams; i++) {
        if (observer->streams[i].used) {
            g5sbi_h2_util_hash_put(hash, capacity, observer->streams[i].stream_id, i);
        }
    }
    free(observer->stream_hash);
    observer->stream_hash = hash;
    observer->hash_capacity = capacity;
    return 0;
}

/**
 * 函数名称：g5sbi_h2_util_observer_hash_delete
 * 函数功能：删除已完成的 stream 映射并保留开放寻址探测链。
 * 参数说明：
 *   [输入/输出] observer：信令观察器。
 *   [输入] stream_id：HTTP/2 stream 标识。
 */
static void g5sbi_h2_util_observer_hash_delete(struct g5sbi_observer *observer, uint32_t stream_id)
{
    size_t step;

    if (observer->stream_hash == NULL || observer->hash_capacity == 0U) {
        return;
    }
    for (step = 0U; step < observer->hash_capacity; step++) {
        size_t pos = (g5sbi_h2_util_hash_position(stream_id, observer->hash_capacity) + step) &
                     (observer->hash_capacity - 1U);
        size_t value = observer->stream_hash[pos];
        size_t i;
        if (value == 0U) {
            return;
        }
        if (value == SIZE_MAX) {
            continue;
        }
        i = value - 1U;
        if (i < observer->max_streams && observer->streams[i].stream_id == stream_id) {
            observer->stream_hash[pos] = SIZE_MAX;
            return;
        }
    }
}

/**
 * 函数名称：g5sbi_h2_util_observer_hash_find
 * 函数功能：按 stream 标识快速查找请求关联槽位。
 * 参数说明：
 *   [输入] observer：信令观察器。
 *   [输入] stream_id：HTTP/2 stream 标识。
 *   [输出] index：关联表索引。
 */
static bool g5sbi_h2_util_observer_hash_find(const struct g5sbi_observer *observer,
                                             uint32_t stream_id, size_t *index)
{
    size_t step;

    if (observer->stream_hash == NULL || observer->hash_capacity == 0U) {
        return false;
    }
    for (step = 0U; step < observer->hash_capacity; step++) {
        size_t pos = (g5sbi_h2_util_hash_position(stream_id, observer->hash_capacity) + step) &
                     (observer->hash_capacity - 1U);
        size_t value = observer->stream_hash[pos];
        size_t i;
        if (value == 0U) {
            return false;
        }
        if (value == SIZE_MAX) {
            continue;
        }
        i = value - 1U;
        if (i < observer->max_streams && observer->streams[i].used &&
            observer->streams[i].stream_id == stream_id) {
            *index = i;
            return true;
        }
    }
    return false;
}

/**
 * 函数名称：g5sbi_h2_util_copy_missing_text
 * 函数功能：仅在目标为空时复制文本。
 * 参数说明：
 *   [输出] dst：目标缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 *   [输入] src：源字符串。
 */
static void g5sbi_h2_util_copy_missing_text(char *dst, size_t capacity, const char *src)
{
    if (dst != NULL && capacity != 0U && dst[0] == '\0' && src != NULL && src[0] != '\0') {
        g5sbi_h2_util_copy_text(dst, capacity, src, strlen(src));
    }
}

/**
 * 函数名称：g5sbi_h2_util_extract_ref_from_location
 * 函数功能：从响应 Location URI 提取会话引用。
 * 参数说明：
 *   [输入] location：响应 Location URI。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static void g5sbi_h2_util_extract_ref_from_location(const char *location, char *output,
                                                    size_t capacity)
{
    const char *anchor;
    const char *end;

    if (location == NULL || output == NULL || capacity == 0U || output[0] != '\0') {
        return;
    }
    anchor = strstr(location, "/sm-contexts/");
    if (anchor != NULL) {
        anchor += strlen("/sm-contexts/");
    } else {
        anchor = strstr(location, "/pdu-sessions/");
        if (anchor == NULL) {
            return;
        }
        anchor += strlen("/pdu-sessions/");
    }
    end = strchr(anchor, '/');
    if (end == NULL) {
        end = anchor + strlen(anchor);
    }
    if (end > anchor) {
        size_t len = (size_t)(end - anchor);
        if (len >= capacity) {
            len = capacity - 1U;
        }
        memcpy(output, anchor, len);
        output[len] = '\0';
    }
}

/**
 * 函数名称：g5sbi_h2_util_observer_merge_request
 * 函数功能：把同 stream 请求的上下文合并到响应。
 * 参数说明：
 *   [输入/输出] signal：用户信令关联对象。
 *   [输入] request：同 stream 请求信令。
 */
static void g5sbi_h2_util_observer_merge_request(struct g5sbi_signal *signal,
                                                 const struct g5sbi_signal *request)
{
    if (request == NULL) {
        return;
    }
    g5sbi_h2_util_copy_missing_text(signal->supi, sizeof(signal->supi), request->supi);
    g5sbi_h2_util_copy_missing_text(signal->gpsi, sizeof(signal->gpsi), request->gpsi);
    g5sbi_h2_util_copy_missing_text(signal->pei, sizeof(signal->pei), request->pei);
    g5sbi_h2_util_copy_missing_text(signal->home_plmn, sizeof(signal->home_plmn),
                                    request->home_plmn);
    g5sbi_h2_util_copy_missing_text(signal->serving_plmn, sizeof(signal->serving_plmn),
                                    request->serving_plmn);
    g5sbi_h2_util_copy_missing_text(signal->guami, sizeof(signal->guami), request->guami);
    g5sbi_h2_util_copy_missing_text(signal->dnn, sizeof(signal->dnn), request->dnn);
    g5sbi_h2_util_copy_missing_text(signal->snssai_sst, sizeof(signal->snssai_sst),
                                    request->snssai_sst);
    g5sbi_h2_util_copy_missing_text(signal->snssai_sd, sizeof(signal->snssai_sd),
                                    request->snssai_sd);
    g5sbi_h2_util_copy_missing_text(signal->sm_context_ref, sizeof(signal->sm_context_ref),
                                    request->sm_context_ref);
    g5sbi_h2_util_copy_missing_text(signal->ue_location, sizeof(signal->ue_location),
                                    request->ue_location);
    g5sbi_h2_util_copy_missing_text(signal->ue_ip, sizeof(signal->ue_ip), request->ue_ip);
    g5sbi_h2_util_copy_missing_text(signal->ue_ipv6_prefix, sizeof(signal->ue_ipv6_prefix),
                                    request->ue_ipv6_prefix);
    g5sbi_h2_util_copy_missing_text(signal->request_type, sizeof(signal->request_type),
                                    request->request_type);
    g5sbi_h2_util_copy_missing_text(signal->rat_type, sizeof(signal->rat_type), request->rat_type);
    g5sbi_h2_util_copy_missing_text(signal->access_type, sizeof(signal->access_type),
                                    request->access_type);
    g5sbi_h2_util_copy_missing_text(signal->serving_nf_id, sizeof(signal->serving_nf_id),
                                    request->serving_nf_id);
    g5sbi_h2_util_copy_missing_text(signal->smf_uri, sizeof(signal->smf_uri), request->smf_uri);
    g5sbi_h2_util_copy_missing_text(signal->method, sizeof(signal->method), request->method);
    g5sbi_h2_util_copy_missing_text(signal->path, sizeof(signal->path), request->path);
    g5sbi_h2_util_copy_missing_text(signal->user_key, sizeof(signal->user_key), request->user_key);
    g5sbi_h2_util_copy_missing_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                                    request->roaming_basis);
    if (signal->procedure == G5SBI_PROC_UNKNOWN) {
        signal->procedure = request->procedure;
    }
    if (!signal->has_pdu_session_id && request->has_pdu_session_id) {
        signal->pdu_session_id = request->pdu_session_id;
        signal->has_pdu_session_id = true;
    }
    if (signal->roaming == G5SBI_ROAMING_UNKNOWN) {
        signal->roaming = request->roaming;
    }
}

/**
 * 函数名称：g5sbi_h2_util_observer_merge_node
 * 函数功能：把既有用户节点身份合并到当前信令。
 * 参数说明：
 *   [输入/输出] signal：用户信令关联对象。
 *   [输入] node：既有用户节点。
 */
static void g5sbi_h2_util_observer_merge_node(struct g5sbi_signal *signal,
                                              const struct g5sbi_user_node *node)
{
    if (node == NULL) {
        return;
    }
    g5sbi_h2_util_copy_missing_text(signal->supi, sizeof(signal->supi), node->supi);
    g5sbi_h2_util_copy_missing_text(signal->gpsi, sizeof(signal->gpsi), node->gpsi);
    g5sbi_h2_util_copy_missing_text(signal->pei, sizeof(signal->pei), node->pei);
    g5sbi_h2_util_copy_missing_text(signal->home_plmn, sizeof(signal->home_plmn), node->home_plmn);
    g5sbi_h2_util_copy_missing_text(signal->serving_plmn, sizeof(signal->serving_plmn),
                                    node->serving_plmn);
    g5sbi_h2_util_copy_missing_text(signal->guami, sizeof(signal->guami), node->guami);
    g5sbi_h2_util_copy_missing_text(signal->dnn, sizeof(signal->dnn), node->dnn);
    g5sbi_h2_util_copy_missing_text(signal->ue_ip, sizeof(signal->ue_ip), node->ue_ip);
    g5sbi_h2_util_copy_missing_text(signal->ue_ipv6_prefix, sizeof(signal->ue_ipv6_prefix),
                                    node->ue_ipv6_prefix);
    if (!signal->has_pdu_session_id && node->has_pdu_session_id) {
        signal->pdu_session_id = node->pdu_session_id;
        signal->has_pdu_session_id = true;
    }
    if (signal->roaming == G5SBI_ROAMING_UNKNOWN) {
        signal->roaming = node->roaming;
    }
    if (node->key[0] != '\0' &&
        (signal->user_key[0] == '\0' ||
         (strncmp(signal->user_key, "smctx:", 6U) == 0 && strncmp(node->key, "smctx:", 6U) != 0))) {
        g5sbi_h2_util_copy_text(signal->user_key, sizeof(signal->user_key), node->key,
                                strlen(node->key));
    }
}

/**
 * 函数名称：g5sbi_h2_util_observer_streams_grow
 * 函数功能：扩容 stream 请求关联表以覆盖长回放中的全部未完成请求。
 * 参数说明：
 *   [输入/输出] observer：信令观察器。
 */
static int g5sbi_h2_util_observer_streams_grow(struct g5sbi_observer *observer)
{
    struct observer_stream_corr *entries;
    size_t old_capacity = observer->max_streams;
    size_t new_capacity = old_capacity == 0U ? 1U : old_capacity * 2U;

    if (new_capacity < old_capacity || new_capacity > SIZE_MAX / sizeof(*entries)) {
        return -1;
    }
    entries = realloc(observer->streams, new_capacity * sizeof(*entries));
    if (entries == NULL) {
        return -1;
    }
    memset(entries + old_capacity, 0, (new_capacity - old_capacity) * sizeof(*entries));
    observer->streams = entries;
    observer->max_streams = new_capacity;
    return g5sbi_h2_util_observer_hash_rebuild(observer);
}

/**
 * 函数名称：g5sbi_h2_util_observer_message
 * 函数功能：解析完整 HTTP/2 消息、关联用户节点并输出 TLV。
 * 参数说明：
 *   [输入] user：回调用户上下文。
 *   [输入] message：完整 HTTP/2 消息。
 */
static void g5sbi_h2_util_observer_message(void *user, const struct g5sbi_h2_message *message)
{
    struct observer_callback_ctx *ctx = user;
    struct g5sbi_observer *observer = ctx->observer;
    enum g5sbi_message_type type =
        message->direction == G5SBI_H2_CLIENT_TO_SERVER ? G5SBI_MSG_REQUEST : G5SBI_MSG_RESPONSE;
    struct g5sbi_signal signal;
    const struct g5sbi_signal *request = NULL;
    struct observer_stream_corr *corr = NULL;
    uint8_t frame[DP_EVENT_MAX_BYTES];
    size_t corr_index = SIZE_MAX;
    size_t frame_len = 0U;

    {
        static const uint8_t empty_json[] = "{}";
        const uint8_t *body = message->body_len == 0U ? empty_json : message->body;
        size_t body_len = message->body_len == 0U ? 2U : message->body_len;

        if (g5sbi_util_parse_json(observer->interface_type, type, message->method, message->path,
                                  body, body_len, &observer->config, &signal) != 0) {
            return;
        }
    }
    signal.http_status = message->status;
    g5sbi_h2_util_extract_ref_from_location(message->location, signal.sm_context_ref,
                                            sizeof(signal.sm_context_ref));

    if (g5sbi_h2_util_observer_hash_find(observer, message->stream_id, &corr_index)) {
        corr = &observer->streams[corr_index];
        request = &corr->request;
    }
    if (type == G5SBI_MSG_RESPONSE) {
        g5sbi_h2_util_observer_merge_request(&signal, request);
        if (corr != NULL) {
            corr->used = false;
            g5sbi_h2_util_observer_hash_delete(observer, message->stream_id);
            if (corr_index < observer->empty_hint) {
                observer->empty_hint = corr_index;
            }
        }
    }
    if (signal.sm_context_ref[0] != '\0') {
        g5sbi_h2_util_observer_merge_node(
            &signal, g5sbi_util_user_table_find_context(&observer->users, signal.sm_context_ref));
    }
    if (type == G5SBI_MSG_REQUEST) {
        while (observer->empty_hint < observer->max_streams &&
               observer->streams[observer->empty_hint].used) {
            observer->empty_hint++;
        }
        if (corr == NULL && observer->empty_hint == observer->max_streams) {
            if (g5sbi_h2_util_observer_streams_grow(observer) != 0) {
                return;
            }
        }
        if (corr == NULL && observer->empty_hint < observer->max_streams) {
            corr = &observer->streams[observer->empty_hint];
        }
        if (corr != NULL) {
            corr_index = (size_t)(corr - observer->streams);
            corr->used = true;
            corr->stream_id = message->stream_id;
            corr->request = signal;
            if (!g5sbi_h2_util_hash_put(observer->stream_hash, observer->hash_capacity,
                                        message->stream_id, corr_index) &&
                (g5sbi_h2_util_observer_hash_rebuild(observer) != 0 ||
                 !g5sbi_h2_util_hash_put(observer->stream_hash, observer->hash_capacity,
                                         message->stream_id, corr_index))) {
                corr->used = false;
                return;
            }
            while (observer->empty_hint < observer->max_streams &&
                   observer->streams[observer->empty_hint].used) {
                observer->empty_hint++;
            }
        }
    }
    if (signal.user_key[0] == '\0') {
        return;
    }
    (void)g5sbi_util_user_table_upsert(&observer->users, &signal, ctx->ts_ns);
    if (ctx->callback != NULL &&
        g5sbi_util_encode_tlv_frame(&signal, ctx->ts_ns, frame, sizeof(frame), &frame_len) == 0) {
        ctx->callback(ctx->user, &signal, frame, frame_len);
    }
}

/**
 * 函数名称：g5sbi_h2_util_observer_new
 * 函数功能：创建 HTTP/2 信令观察器和用户节点表。
 * 参数说明：
 *   [输入] config：解析配置。
 *   [输入] interface_type：N11/N16 接口类型。
 *   [输入] max_streams：最大并发 stream 数。
 *   [输入] max_body：最大消息体字节数。
 */
struct g5sbi_observer *g5sbi_h2_util_observer_new(const struct g5sbi_config *config,
                                                  enum g5sbi_interface interface_type,
                                                  size_t max_streams, size_t max_body)
{
    struct g5sbi_observer *observer = calloc(1U, sizeof(*observer));

    if (observer == NULL) {
        return NULL;
    }
    observer->max_streams = max_streams;
    observer->parser = g5sbi_h2_util_parser_new(max_streams, max_body);
    observer->streams = calloc(max_streams, sizeof(*observer->streams));
    if (observer->parser == NULL || observer->streams == NULL ||
        g5sbi_h2_util_observer_hash_rebuild(observer) != 0) {
        g5sbi_h2_util_observer_free(observer);
        return NULL;
    }
    if (config != NULL) {
        observer->config = *config;
    } else {
        g5sbi_util_config_init(&observer->config, NULL);
    }
    observer->interface_type = interface_type;
    g5sbi_util_user_table_init(&observer->users);
    return observer;
}

/**
 * 函数名称：g5sbi_h2_util_observer_free
 * 函数功能：释放观察器、HTTP/2 解析器和关联状态。
 * 参数说明：
 *   [输入/输出] observer：信令观察器。
 */
void g5sbi_h2_util_observer_free(struct g5sbi_observer *observer)
{
    if (observer == NULL) {
        return;
    }
    g5sbi_h2_util_parser_free(observer->parser);
    free(observer->stream_hash);
    free(observer->streams);
    free(observer);
}

/**
 * 函数名称：g5sbi_h2_util_observer_feed
 * 函数功能：向观察器送入单方向 HTTP/2 字节流。
 * 参数说明：
 *   [输入/输出] observer：信令观察器。
 *   [输入] data：输入字节流。
 *   [输入] length：长度或数据长度。
 *   [输入] direction：字节流方向。
 *   [输入] ts_ns：纳秒时间戳。
 *   [输入] callback：消息或 TLV 回调。
 *   [输入] user：回调用户上下文。
 */
int g5sbi_h2_util_observer_feed(struct g5sbi_observer *observer, const uint8_t *data, size_t length,
                                enum g5sbi_h2_direction direction, uint64_t ts_ns,
                                g5sbi_tlv_log_cb callback, void *user)
{
    struct observer_callback_ctx ctx;

    if (observer == NULL) {
        return -1;
    }
    ctx.observer = observer;
    ctx.ts_ns = ts_ns;
    ctx.callback = callback;
    ctx.user = user;
    return g5sbi_h2_util_parser_feed(observer->parser, data, length, direction,
                                     g5sbi_h2_util_observer_message, &ctx);
}

/**
 * 函数名称：g5sbi_h2_util_observer_users
 * 函数功能：读取观察器当前用户节点表。
 * 参数说明：
 *   [输入] observer：信令观察器。
 */
const struct g5sbi_user_table *g5sbi_h2_util_observer_users(const struct g5sbi_observer *observer)
{
    return observer == NULL ? NULL : &observer->users;
}

/**
 * 函数名称：g5sbi_h2_util_parser_new
 * 函数功能：创建 HTTP/2 帧与 HPACK 解析器。
 * 参数说明：
 *   [输入] max_streams：最大并发 stream 数。
 *   [输入] max_body：最大消息体字节数。
 */
struct g5sbi_h2_parser *g5sbi_h2_util_parser_new(size_t max_streams, size_t max_body)
{
    struct g5sbi_h2_parser *parser;

    if (max_streams == 0U || max_streams > 1024U || max_body == 0U || max_body > 1024U * 1024U) {
        return NULL;
    }
    parser = calloc(1U, sizeof(*parser));
    if (parser == NULL) {
        return NULL;
    }
    parser->max_streams = max_streams;
    parser->max_body = max_body;
    parser->streams = calloc(max_streams, sizeof(*parser->streams));
    if (parser->streams == NULL) {
        free(parser);
        return NULL;
    }
    if (g5sbi_h2_util_nghttp2_runtime_load(&parser->ng)) {
        int i;
        bool ok = true;
        for (i = 0; i < 2; i++) {
            if (parser->ng.inflate_new(&parser->inflater[i]) != 0) {
                ok = false;
            }
        }
        parser->huffman_ready = ok;
    }
    return parser;
}

/**
 * 函数名称：g5sbi_h2_util_parser_free
 * 函数功能：释放 HTTP/2 解析器及动态库资源。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 */
void g5sbi_h2_util_parser_free(struct g5sbi_h2_parser *parser)
{
    size_t i;

    if (parser == NULL) {
        return;
    }
    for (i = 0U; i < parser->max_streams; i++) {
        free(parser->streams[i].body);
    }
    free(parser->streams);
    for (i = 0U; i < 2U; i++) {
        if (parser->inflater[i] != NULL && parser->ng.inflate_del != NULL) {
            parser->ng.inflate_del(parser->inflater[i]);
        }
    }
    if (parser->ng.handle != NULL) {
        (void)dlclose(parser->ng.handle);
    }
    free(parser);
}

/**
 * 函数名称：g5sbi_h2_util_parser_has_hpack_huffman
 * 函数功能：查询是否具备完整 HPACK Huffman 解码能力。
 * 参数说明：
 *   [输入] parser：HTTP/2 解析器。
 */
bool g5sbi_h2_util_parser_has_hpack_huffman(const struct g5sbi_h2_parser *parser)
{
    return parser != NULL && parser->huffman_ready;
}

/**
 * 函数名称：g5sbi_h2_util_consume_preface
 * 函数功能：按方向消费可分片到达的 HTTP/2 客户端前言。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] data：输入字节流。
 *   [输入/输出] length：长度或数据长度。
 *   [输入] direction：字节流方向。
 */
static int g5sbi_h2_util_consume_preface(struct g5sbi_h2_parser *parser, const uint8_t **data,
                                         size_t *length, uint8_t direction)
{
    static const char preface[H2_PREFACE_LEN] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    if (parser->preface_seen[direction]) {
        return 1;
    }
    if (direction != G5SBI_H2_CLIENT_TO_SERVER) {
        parser->preface_seen[direction] = true;
        return 1;
    }
    while (*length > 0U && parser->preface_len[direction] < H2_PREFACE_LEN) {
        size_t pos = parser->preface_len[direction];
        if ((*data)[0] != (uint8_t)preface[pos]) {
            if (pos == 0U) {
                parser->preface_seen[direction] = true;
                return 1;
            }
            return -1;
        }
        parser->preface_len[direction]++;
        (*data)++;
        (*length)--;
    }
    if (parser->preface_len[direction] == H2_PREFACE_LEN) {
        parser->preface_seen[direction] = true;
    }
    return parser->preface_seen[direction] ? 1 : 0;
}

/**
 * 函数名称：g5sbi_h2_util_parser_feed
 * 函数功能：解析一段 HTTP/2 字节流并回调完整消息。
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 *   [输入] data：输入字节流。
 *   [输入] length：长度或数据长度。
 *   [输入] direction：字节流方向。
 *   [输入] callback：消息或 TLV 回调。
 *   [输入] user：回调用户上下文。
 */
int g5sbi_h2_util_parser_feed(struct g5sbi_h2_parser *parser, const uint8_t *data, size_t length,
                              enum g5sbi_h2_direction direction, g5sbi_h2_message_cb callback,
                              void *user)
{
    size_t pos = 0U;

    if (parser == NULL || data == NULL || direction > G5SBI_H2_SERVER_TO_CLIENT) {
        return -1;
    }
    {
        int preface_rc = g5sbi_h2_util_consume_preface(parser, &data, &length, (uint8_t)direction);
        if (preface_rc < 0) {
            return -1;
        }
    }
    while (pos < length) {
        if (!parser->in_payload) {
            size_t need = H2_FRAME_HEADER_LEN - parser->frame_header_len;
            size_t take = length - pos < need ? length - pos : need;
            memcpy(parser->frame_header + parser->frame_header_len, data + pos, take);
            parser->frame_header_len += take;
            pos += take;
            if (parser->frame_header_len < H2_FRAME_HEADER_LEN) {
                continue;
            }
            parser->frame_payload_len = g5sbi_h2_util_read_u24_be(parser->frame_header);
            parser->frame_type = parser->frame_header[3];
            parser->frame_flags = parser->frame_header[4];
            parser->frame_stream_id = g5sbi_h2_util_read_u31_be(parser->frame_header + 5U);
            if (parser->frame_payload_len > H2_MAX_FRAME_PAYLOAD) {
                return -1;
            }
            parser->payload_len = parser->frame_payload_len;
            parser->payload_pos = 0U;
            parser->frame_header_len = 0U;
            parser->in_payload = true;
            if (parser->payload_len == 0U) {
                if (g5sbi_h2_util_process_frame(parser, (uint8_t)direction, callback, user) != 0) {
                    return -1;
                }
                parser->in_payload = false;
            }
        } else {
            size_t need = parser->payload_len - parser->payload_pos;
            size_t take = length - pos < need ? length - pos : need;
            memcpy(parser->payload + parser->payload_pos, data + pos, take);
            parser->payload_pos += take;
            pos += take;
            if (parser->payload_pos == parser->payload_len) {
                if (g5sbi_h2_util_process_frame(parser, (uint8_t)direction, callback, user) != 0) {
                    return -1;
                }
                parser->in_payload = false;
                parser->payload_pos = 0U;
            }
        }
    }
    return 0;
}
