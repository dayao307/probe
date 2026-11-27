#ifndef PROBE_G5SBI_H2_H
#define PROBE_G5SBI_H2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "g5sbi.h"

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

struct g5sbi_h2_parser *g5sbi_h2_parser_new(size_t max_streams, size_t max_body);
void g5sbi_h2_parser_free(struct g5sbi_h2_parser *parser);
int g5sbi_h2_parser_feed(struct g5sbi_h2_parser *parser, const uint8_t *data, size_t length,
                         enum g5sbi_h2_direction direction, g5sbi_h2_message_cb callback,
                         void *user);
bool g5sbi_h2_parser_has_hpack_huffman(const struct g5sbi_h2_parser *parser);

/* TLV 日志输出回调；frame 可直接追加写入二进制日志文件。 / TLV-log callback; frame may be appended
 * directly to a binary log file. */
typedef void (*g5sbi_tlv_log_cb)(void *user, const struct g5sbi_signal *signal,
                                 const uint8_t *frame, size_t frame_len);

struct g5sbi_observer *g5sbi_observer_new(const struct g5sbi_config *config,
                                          enum g5sbi_interface interface_type, size_t max_streams,
                                          size_t max_body);
void g5sbi_observer_free(struct g5sbi_observer *observer);
int g5sbi_observer_feed(struct g5sbi_observer *observer, const uint8_t *data, size_t length,
                        enum g5sbi_h2_direction direction, uint64_t ts_ns,
                        g5sbi_tlv_log_cb callback, void *user);
const struct g5sbi_user_table *g5sbi_observer_users(const struct g5sbi_observer *observer);

#endif
