#ifndef PROBE_G5SBI_H2_UTIL_H
#define PROBE_G5SBI_H2_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "g5sbi_util.h"

/* HTTP/2 字节流方向；输入须是 TCP/TLS 解封装后的单连接字节流。 / HTTP/2 byte-stream direction;
 * input is a decrypted single-connection byte stream. */
enum g5sbi_h2_direction {
    G5SBI_H2_CLIENT_TO_SERVER = 0,
    G5SBI_H2_SERVER_TO_CLIENT = 1,
};

/* 完整 HTTP/2 请求或响应消息。 / Complete HTTP/2 request or response message. */
struct g5sbi_h2_message {
    uint32_t stream_id;
    uint8_t direction;
    uint16_t status;
    bool body_truncated;
    const uint8_t *body;
    size_t body_len;
    char method[8];
    char path[G5SBI_MAX_PATH];
    char location[G5SBI_MAX_URI];
};

struct g5sbi_h2_parser;
struct g5sbi_observer;

typedef void (*g5sbi_h2_message_cb)(void *user, const struct g5sbi_h2_message *message);

/**
 * 函数名称：g5sbi_h2_util_parser_new
 * 函数功能：创建 HTTP/2 帧与 HPACK 解析器。
 * Function: Creates an HTTP/2 frame and HPACK parser.
 * 参数说明：
 *   [输入] max_streams：最大并发 stream 数。
 *   [输入] max_body：最大消息体字节数。
 */
struct g5sbi_h2_parser *g5sbi_h2_util_parser_new(size_t max_streams, size_t max_body);
/**
 * 函数名称：g5sbi_h2_util_parser_free
 * 函数功能：释放 HTTP/2 解析器及动态库资源。
 * Function: Releases an HTTP/2 parser and runtime resources.
 * 参数说明：
 *   [输入/输出] parser：HTTP/2 解析器。
 */
void g5sbi_h2_util_parser_free(struct g5sbi_h2_parser *parser);
/**
 * 函数名称：g5sbi_h2_util_parser_feed
 * 函数功能：解析一段 HTTP/2 字节流并回调完整消息。
 * Function: Feeds one HTTP/2 byte-stream segment and emits complete messages.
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
                              void *user);
/**
 * 函数名称：g5sbi_h2_util_parser_has_hpack_huffman
 * 函数功能：查询是否具备完整 HPACK Huffman 解码能力。
 * Function: Reports whether full HPACK Huffman decoding is available.
 * 参数说明：
 *   [输入] parser：HTTP/2 解析器。
 */
bool g5sbi_h2_util_parser_has_hpack_huffman(const struct g5sbi_h2_parser *parser);

/* TLV 日志输出回调；frame 可直接追加写入二进制日志文件。 / TLV-log callback; frame may be appended
 * directly to a binary log file. */
typedef void (*g5sbi_tlv_log_cb)(void *user, const struct g5sbi_signal *signal,
                                 const uint8_t *frame, size_t frame_len);

/**
 * 函数名称：g5sbi_h2_util_observer_new
 * 函数功能：创建 HTTP/2 信令观察器和用户节点表。
 * Function: Creates an HTTP/2 signalling observer and user-node table.
 * 参数说明：
 *   [输入] config：解析配置。
 *   [输入] interface_type：N11/N16 接口类型。
 *   [输入] max_streams：最大并发 stream 数。
 *   [输入] max_body：最大消息体字节数。
 */
struct g5sbi_observer *g5sbi_h2_util_observer_new(const struct g5sbi_config *config,
                                                  enum g5sbi_interface interface_type,
                                                  size_t max_streams, size_t max_body);
/**
 * 函数名称：g5sbi_h2_util_observer_free
 * 函数功能：释放观察器、HTTP/2 解析器和关联状态。
 * Function: Releases an observer and its correlation state.
 * 参数说明：
 *   [输入/输出] observer：信令观察器。
 */
void g5sbi_h2_util_observer_free(struct g5sbi_observer *observer);
/**
 * 函数名称：g5sbi_h2_util_observer_feed
 * 函数功能：向观察器送入单方向 HTTP/2 字节流。
 * Function: Feeds directional HTTP/2 bytes into the observer.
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
                                g5sbi_tlv_log_cb callback, void *user);
/**
 * 函数名称：g5sbi_h2_util_observer_users
 * 函数功能：读取观察器当前用户节点表。
 * Function: Returns the observer user-node table.
 * 参数说明：
 *   [输入] observer：信令观察器。
 */
const struct g5sbi_user_table *g5sbi_h2_util_observer_users(const struct g5sbi_observer *observer);

#endif
