#ifndef PROBE_DP_XDR_H
#define PROBE_DP_XDR_H

#include "output.h"

#define DP_XDR_MAX_RULES 128U
#define DP_XDR_SAMPLE_SCALE 1000000U
#define DP_XDR_BOOT_LENGTH 32U
#define DP_XDR_EVENT_ALERT_ASSOCIATED UINT16_C(0x8000)
#define DP_XDR_EVENT_REMOTE_SNAPSHOT UINT16_C(0x4000)
#define DP_XDR_EVENT_FILE_IOC UINT16_C(0x1000)

enum dp_xdr_kind {
    DP_XDR_SESSION,
    DP_XDR_HTTP,
    DP_XDR_DNS,
    DP_XDR_TLS,
    DP_XDR_QUIC,
    DP_XDR_MAIL,
    DP_XDR_FTP,
    DP_XDR_SMB,
    DP_XDR_REMOTE,
    DP_XDR_DB,
    DP_XDR_AUTH,
    DP_XDR_DHCP,
    DP_XDR_BASIC,
    DP_XDR_FILE,
    DP_XDR_ALERT,
    DP_XDR_KIND_COUNT,
};
#define DP_XDR_ALL_KINDS ((UINT32_C(1) << DP_XDR_KIND_COUNT) - 1U)

enum dp_xdr_direction { DP_XDR_IN, DP_XDR_OUT, DP_XDR_LATERAL, DP_XDR_EXTERNAL };
enum dp_xdr_action { DP_XDR_KEEP, DP_XDR_DROP, DP_XDR_MASK };

struct dp_xdr_network {
    uint8_t address[16];
    uint8_t version;
    uint8_t prefix;
};

struct dp_xdr_field_rule {
    const char *name;
    uint32_t kinds;
    enum dp_xdr_action action;
    uint16_t truncate; /* 文本字节数；0 不缩短。 / Text bytes; zero leaves schema limit. */
};

/* 各维度为允许列表，维度间 AND，两端地址或端口命中任意一个即匹配。
 * Allow lists AND across dimensions, with either endpoint matching within a dimension. */
struct dp_xdr_policy {
    uint32_t kinds;
    uint32_t sample_per_million;
    uint32_t direction_mask; /* 0 不限制。 / Zero disables this filter. */
    uint32_t quality_period; /* 0 使用 1000。 / Zero selects 1000. */
    const struct dp_xdr_network *networks;
    size_t network_count;
    const uint16_t *ports;
    size_t port_count;
    const char *const *apps;
    size_t app_count;
    const struct dp_xdr_field_rule *fields;
    size_t field_count;
};

enum dp_xdr_table_kind {
    DP_XDR_INTERNAL_NET,
    DP_XDR_GEOGRAPHY,
    DP_XDR_ASSET,
    DP_XDR_ACCOUNT,
    DP_XDR_APPLICATION,
    DP_XDR_TABLE_COUNT,
};

/* 地理/资产为 T12 JSON 对象文本；账号和应用分类为普通文本，账号时间为 UTC 纳秒。
 * Geography/assets use T12 JSON object text; account/category are plain text; expiry is UTC ns. */
struct dp_xdr_row {
    enum dp_xdr_table_kind kind;
    struct dp_xdr_network network;
    const char *app;
    const char *value;
    uint64_t expires_ns;
};

struct dp_xdr_tables;

enum dp_xdr_load_result {
    DP_XDR_LOAD_OK,
    DP_XDR_LOAD_INVALID,
    DP_XDR_LOAD_LIMIT,
    DP_XDR_LOAD_BUSY,
    DP_XDR_LOAD_NOMEM
};

/* 单写者发布全量快照，每个输出通道使用不同 reader_slot；停止读写后销毁。
 * Single writer publishes complete snapshots; give each output channel a distinct reader slot.
 * Destroy only after all readers and the writer stop. */
struct dp_xdr_tables *dp_xdr_tables_create(uint16_t readers);
enum dp_xdr_load_result dp_xdr_tables_load(struct dp_xdr_tables *tables,
                                           const struct dp_xdr_row *rows, size_t count);
uint64_t dp_xdr_tables_limit_count(const struct dp_xdr_tables *tables);
void dp_xdr_tables_destroy(struct dp_xdr_tables *tables);

struct dp_xdr_identity {
    char device_id[129];
    char boot_id[DP_XDR_BOOT_LENGTH + 1U];
};

/* 每个进程生成一次随机纪元，再供所有通道复用。 / Generate once per process, share across channels.
 */
bool dp_xdr_identity_init(struct dp_xdr_identity *identity, const char *device_id);

/* 解析阶段独占计数器，初值 0；成功时事务序号自 1 开始，不回绕。
 * Parser-owned counter initialized to zero; transactions start at one and never wrap. */
bool dp_xdr_txn_next(uint32_t *counter);

struct dp_xdr_stats {
    uint64_t generated, output, disabled, filtered, sampled, invalid, sequence_full, sink_error;
    uint64_t quality_samples, key_filled;
};

/* write 仅在输出线程调用，临时 JSON 不带换行；失败仍消耗序号。
 * Output-thread-only write receives borrowed JSON without newline; failure consumes a sequence. */
typedef bool (*dp_xdr_write_fn)(void *arg, enum dp_xdr_kind kind, const char *json, size_t length);

struct dp_xdr;

/* 每通道一实例；策略配置和表句柄在 stop/destroy 前保持有效。
 * One instance per channel; keep policy buffers and table handle alive through stop/destroy. */
struct dp_xdr *dp_xdr_create(const struct dp_xdr_identity *identity,
                             const struct dp_xdr_policy *policy, struct dp_xdr_tables *tables,
                             uint16_t reader_slot, dp_xdr_write_fn write, void *arg);
struct dp_output_prepare dp_xdr_prepare(struct dp_xdr *xdr);
void dp_xdr_destroy(struct dp_xdr *xdr);

/* 停止输出后读取快照；未归类错误不计入各协议。 / Read once output stops; unclassified errors
 * are separate from per-kind counters. */
bool dp_xdr_get_stats(const struct dp_xdr *xdr, enum dp_xdr_kind kind, struct dp_xdr_stats *stats);
uint64_t dp_xdr_final_count(const struct dp_xdr *xdr);
uint64_t dp_xdr_invalid_count(const struct dp_xdr *xdr);

/* 返回记录类型规范名及最近一次分配的通道序号。 / Canonical kind name and last assigned sequence. */
const char *dp_xdr_kind_name(enum dp_xdr_kind kind);
uint64_t dp_xdr_last_seq(const struct dp_xdr *xdr);

#endif
