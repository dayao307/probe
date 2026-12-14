#ifndef PROBE_RULE_H
#define PROBE_RULE_H

/* author : devin_ai */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RULE_MAX_BYTES 16384U
#define RULE_MAX_VALUE 4096U
#define RULE_MAX_OPTIONS 128U
#define RULE_MAX_CONTENTS 64U
#define RULE_MAX_LIST_NODES 64U
#define RULE_MAX_LIST_DEPTH 8U
#define RULE_MAX_METADATA 128U
#define RULE_MAX_NAME 64U

/* 对象内的半开字节范围；内容可以含零字节，不保证以 NUL 终止。 */
struct rule_span {
    uint16_t offset;
    uint16_t length;
};

enum rule_action {
    RULE_ALERT,
    RULE_DROP,
    RULE_PASS,
    RULE_REJECT,
    RULE_REJECT_SRC,
    RULE_REJECT_DST,
    RULE_REJECT_BOTH,
};

enum rule_direction { RULE_FORWARD, RULE_BIDIRECTIONAL };
enum rule_term_kind { RULE_ANY, RULE_VARIABLE, RULE_IPV4, RULE_IPV6, RULE_PORT, RULE_LIST };

struct rule_term {
    enum rule_term_kind kind;
    bool negated;
    /* 前序存储，下一个同层节点的索引；列表子节点紧随本节点。 */
    uint8_t next;
    union {
        struct rule_span variable;
        struct {
            uint8_t bytes[16];
            uint8_t prefix;
        } address;
        struct {
            uint16_t first;
            uint16_t last;
        } port;
    } data;
};

struct rule_expression {
    uint8_t count;
    struct rule_term terms[RULE_MAX_LIST_NODES];
};

enum rule_buffer {
    RULE_BUFFER_PAYLOAD,
    RULE_BUFFER_HTTP_URI,
    RULE_BUFFER_HTTP_METHOD,
    RULE_BUFFER_HTTP_HEADER,
    RULE_BUFFER_HTTP_HOST,
    RULE_BUFFER_HTTP_USER_AGENT,
    RULE_BUFFER_HTTP_REQUEST_BODY,
    RULE_BUFFER_HTTP_STAT_CODE,
    RULE_BUFFER_DNS_QUERY,
    RULE_BUFFER_TLS_SNI,
    RULE_BUFFER_TLS_CERT_SUBJECT,
    RULE_BUFFER_JA3_HASH,
    RULE_BUFFER_FILE_DATA,
    RULE_BUFFER_HTTP_RESPONSE_BODY,
    RULE_BUFFER_FTP_COMMAND,
    RULE_BUFFER_FTP_REPLY,
    RULE_BUFFER_FTP_FILENAME,
    RULE_BUFFER_FTP_DATA,
    RULE_BUFFER_SMB_USER,
    RULE_BUFFER_SMB_DOMAIN,
    RULE_BUFFER_SMB_HOST,
    RULE_BUFFER_SMB_SHARE,
    RULE_BUFFER_SMB_FILENAME,
    RULE_BUFFER_SMB_DATA,
    RULE_BUFFER_REMOTE_CLIENT_VER,
    RULE_BUFFER_REMOTE_SERVER_VER,
    RULE_BUFFER_REMOTE_HASSH,
    RULE_BUFFER_REMOTE_HASSH_SERVER,
    RULE_BUFFER_REMOTE_USER,
    RULE_BUFFER_REMOTE_SECURITY,
    RULE_BUFFER_DB_USER,
    RULE_BUFFER_DB_NAME,
    RULE_BUFFER_DB_SQL,
    RULE_BUFFER_AUTH_USER,
    RULE_BUFFER_AUTH_DOMAIN,
    RULE_BUFFER_AUTH_SERVICE,
    RULE_BUFFER_AUTH_CALLING,
    RULE_BUFFER_COUNT,
};

enum rule_keyword {
    RULE_KW_UNSUPPORTED,
    RULE_KW_CONTENT,
    RULE_KW_NOCASE,
    RULE_KW_OFFSET,
    RULE_KW_DEPTH,
    RULE_KW_DISTANCE,
    RULE_KW_WITHIN,
    RULE_KW_FAST_PATTERN,
    RULE_KW_PCRE,
    RULE_KW_FLOW,
    RULE_KW_FLOWBITS,
    RULE_KW_THRESHOLD,
    RULE_KW_SID,
    RULE_KW_REV,
    RULE_KW_MSG,
    RULE_KW_CLASSTYPE,
    RULE_KW_REFERENCE,
    RULE_KW_METADATA,
    RULE_KW_BUFFER,
    RULE_KW_LEGACY_BUFFER,
    RULE_KW_FLAGS,
};

enum rule_flow_flag {
    RULE_FLOW_ESTABLISHED = 1U << 0,
    RULE_FLOW_NOT_ESTABLISHED = 1U << 1,
    RULE_FLOW_STATELESS = 1U << 2,
    RULE_FLOW_TO_SERVER = 1U << 3,
    RULE_FLOW_TO_CLIENT = 1U << 4,
    RULE_FLOW_ONLY_STREAM = 1U << 5,
    RULE_FLOW_NO_STREAM = 1U << 6,
    RULE_FLOW_ONLY_FRAG = 1U << 7,
    RULE_FLOW_NO_FRAG = 1U << 8,
};

enum rule_flowbit_op {
    RULE_FLOWBIT_SET,
    RULE_FLOWBIT_ISSET,
    RULE_FLOWBIT_ISNOTSET,
    RULE_FLOWBIT_UNSET,
    RULE_FLOWBIT_TOGGLE,
    RULE_FLOWBIT_NOALERT,
};

enum rule_threshold_mode { RULE_THRESHOLD_LIMIT, RULE_THRESHOLD_THRESHOLD, RULE_THRESHOLD_BOTH };
enum rule_threshold_track { RULE_TRACK_SRC, RULE_TRACK_DST, RULE_TRACK_RULE, RULE_TRACK_BOTH };

struct rule_pair {
    struct rule_span key;
    struct rule_span value;
};

struct rule_option {
    enum rule_keyword kind;
    struct rule_span name;
    /* 修饰符指向所修饰的 content；其余选项为 UINT8_MAX。 */
    uint8_t target;
    union {
        struct {
            struct rule_span bytes;
            enum rule_buffer buffer;
            bool negated;
        } content;
        struct {
            struct rule_span pattern;
            struct rule_span flags;
            enum rule_buffer buffer;
            bool negated;
        } pcre;
        struct {
            int32_t number;
            struct rule_span variable;
        } position;
        struct {
            uint16_t offset;
            uint16_t length;
            bool only;
        } fast_pattern;
        struct {
            enum rule_flowbit_op operation;
            struct rule_span names;
        } flowbits;
        struct {
            enum rule_threshold_mode mode;
            enum rule_threshold_track track;
            uint32_t count;
            uint32_t seconds;
        } threshold;
        struct {
            uint16_t first;
            uint16_t count;
        } metadata;
        struct rule_pair reference;
        struct rule_span text;
        enum rule_buffer buffer;
        uint32_t number;
    } data;
};

/* 建议导入级别 / Recommended import tier. */
enum rule_tier { RULE_T1 = 1, RULE_T2, RULE_T3 };

struct rule {
    enum rule_action action;
    enum rule_direction direction;
    struct rule_span protocol;
    struct rule_expression src_addr, src_port, dst_addr, dst_port;
    uint32_t sid;
    uint32_t rev;
    enum rule_tier tier;
    uint8_t option_count;
    uint8_t metadata_count;
    bool has_unsupported;
    struct rule_option options[RULE_MAX_OPTIONS];
    struct rule_pair metadata[RULE_MAX_METADATA];
    uint8_t bytes[];
};

enum rule_status { RULE_OK, RULE_INVALID, RULE_LIMIT, RULE_NOMEM };

struct rule_error {
    size_t offset;
    const char *reason;
};

/* 解析一条规则。成功时由调用方 rule_free；失败时 *out 为 NULL。error 可为 NULL。 */
enum rule_status rule_parse(const uint8_t *input, size_t length, struct rule **out,
                            struct rule_error *error);
void rule_free(struct rule *rule);

#endif
