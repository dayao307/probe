#ifndef PROBE_APP_SIG_H
#define PROBE_APP_SIG_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pkt_meta.h"
#include "rcu.h"

/* 应用 ID 命名空间（与 nDPI 1..32767 隔离，均可无损写入 pkt_meta.app_proto_id）。
 * Application ID namespaces isolated from nDPI (1..32767), all fitting uint16_t. */
#define APP_ID_UNKNOWN 0U
#define APP_ID_SIG_BASE 0x8000U
#define APP_ID_SIG_MAX 0xBFFFU
#define APP_ID_CUSTOM_BASE 0xC000U
#define APP_ID_CUSTOM_MAX 0xFFFEU

/* 特征库容量上限，防止冷热路径无界增长。 / Bounded signature table limits. */
#define APP_SIG_MAX_APPS 4096U
#define APP_SIG_MAX_DOMAINS 16384U
#define APP_SIG_MAX_IP_PREFIXES 16384U
#define APP_SIG_MAX_CUSTOM_RULES 2048U
#define APP_SIG_MAX_NAME 64U
#define APP_SIG_MAX_CATEGORY 32U
#define APP_SIG_MAX_DOMAIN_LEN 253U
#define APP_SIG_MAX_PAYLOAD_LEN 128U
#define APP_SIG_MAX_PAYLOAD_SCAN 2048U
#define APP_SIG_RETIRE_SLOTS 16U
#define APP_SIG_MAX_JSON_BYTES (16U * 1024U * 1024U)
#define APP_SIG_ERR_MAX 256U

/* 识别依据，用于话单与调试溯源。 / Classification basis for session records and tracing. */
enum app_match_basis {
    APP_BASIS_UNKNOWN = 0,
    APP_BASIS_NDPI,
    APP_BASIS_SIG_DOMAIN,
    APP_BASIS_SIG_SNI,
    APP_BASIS_SIG_IP,
    APP_BASIS_CUSTOM,
};

/* 报文域名提取来源。 / Source of extracted domain name from packet payload. */
enum app_domain_source {
    APP_DOMAIN_NONE = 0,
    APP_DOMAIN_TLS_SNI,
    APP_DOMAIN_HTTP_HOST,
    APP_DOMAIN_DNS_QNAME,
};

/* 地址或端口匹配方向。 / Side selector for IP prefix and port matching. */
enum app_addr_match {
    APP_MATCH_DST = 0,
    APP_MATCH_SRC = 1,
    APP_MATCH_ANY = 2,
};

/* 特征库构建、加载与热切换状态码。 / Status codes for signature build, load, and swap. */
enum app_sig_load_status {
    APP_SIG_OK = 0,
    APP_SIG_ERR_ARG,
    APP_SIG_ERR_LIMIT,
    APP_SIG_ERR_FORMAT,
    APP_SIG_ERR_DUPLICATE,
    APP_SIG_ERR_NOMEM,
    APP_SIG_ERR_BUSY,
    APP_SIG_ERR_IO,
};

/* 应用元数据定义（ID -> 名称、分类）。 / Application metadata definition. */
struct app_sig_app_def {
    uint16_t app_id;
    char name[APP_SIG_MAX_NAME];
    char category[APP_SIG_MAX_CATEGORY];
};

/* 域名/SNI 特征定义。 / Domain or TLS SNI signature entry definition. */
struct app_sig_domain_def {
    uint16_t app_id;
    uint16_t priority;
    bool wildcard;
    char domain[APP_SIG_MAX_DOMAIN_LEN + 1U];
};

/* IPv4/IPv6 CIDR 前缀特征定义。 / IPv4/IPv6 CIDR prefix signature entry definition. */
struct app_sig_ip_def {
    uint16_t app_id;
    uint16_t priority;
    uint8_t ip_version; /* 4 或 6 / 4 or 6 */
    uint8_t prefix_len; /* IPv4: 0..32, IPv6: 0..128 */
    uint8_t match_side; /* enum app_addr_match */
    uint8_t l4_proto;   /* 0 表示任意协议 / 0 matches any L4 protocol */
    uint8_t addr[16];   /* 网络字节序；IPv4 使用前 4 字节 / Network byte order */
};

/* 用户自定义应用规则（多条件 AND 组合，按 priority 升序匹配）。
 * User-defined custom application rule (AND-combined predicates, ascending priority). */
struct app_sig_custom_def {
    uint32_t rule_id;
    uint16_t app_id;
    uint16_t priority;
    uint8_t l4_proto;      /* 0 表示任意协议 / 0 matches any L4 protocol */
    uint8_t ip_version;    /* 0 表示不限 IP，4 或 6 表示限定 CIDR / 0=any, 4, or 6 */
    uint8_t prefix_len;    /* ip_version != 0 时有效 / Valid when ip_version != 0 */
    uint8_t ip_match_side; /* enum app_addr_match */
    uint8_t addr[16];      /* 网络字节序 / Network byte order */
    uint16_t port_min; /* 主机序；port_min==0 且 port_max==0 表示不限端口 / Host order */
    uint16_t port_max;
    uint8_t port_match_side; /* enum app_addr_match */
    bool has_domain;
    bool domain_wildcard;
    char domain[APP_SIG_MAX_DOMAIN_LEN + 1U];
    bool has_payload;
    bool payload_caseless;
    uint16_t payload_offset; /* 载荷起始偏移 / Start offset in payload */
    uint16_t payload_depth;  /* 0 表示扫到 APP_SIG_MAX_PAYLOAD_SCAN / 0=default max scan */
    uint16_t payload_len;
    uint8_t payload[APP_SIG_MAX_PAYLOAD_LEN];
};

/* 一次原子构建快照的输入集合。 / Input bundle for building an immutable snapshot. */
struct app_sig_bundle {
    uint64_t version;
    const struct app_sig_app_def *apps;
    size_t app_count;
    const struct app_sig_domain_def *domains;
    size_t domain_count;
    const struct app_sig_ip_def *ip_prefixes;
    size_t ip_prefix_count;
    const struct app_sig_custom_def *custom_rules;
    size_t custom_rule_count;
};

/* 单次特征库匹配结果。 / Result of a signature or custom application lookup. */
struct app_sig_match {
    uint16_t app_id;
    enum app_match_basis basis;
    uint32_t rule_id;
};

struct app_sig_snapshot;

/* RCU 退役快照槽位。 / Retired snapshot slot awaiting RCU grace period. */
struct app_sig_retired_slot {
    struct app_sig_snapshot *snapshot;
    uint64_t retire_epoch;
    bool occupied;
};

/* RCU 热更新管理器统计快照。 / Manager statistics snapshot. */
struct app_sig_manager_stats {
    uint64_t version;
    uint64_t swaps_ok;
    uint64_t swaps_failed;
    uint64_t reclaimed;
    uint64_t limit_rejected;
    uint32_t retired_pending;
};

/* 特征库 RCU 管理器：单写多读，热路径无锁。
 * Signature RCU manager: single writer, lock-free multi-reader hot path. */
struct app_sig_manager {
    _Atomic(const struct app_sig_snapshot *) active;
    struct dp_rcu_domain rcu;
    struct app_sig_retired_slot retired[APP_SIG_RETIRE_SLOTS];
    uint64_t next_version;
    uint64_t swaps_ok;
    uint64_t swaps_failed;
    uint64_t reclaimed;
    _Atomic uint64_t limit_rejected;
};

/* 管理器生命周期（冷路径单线程调用）。 / Manager lifecycle (cold-path single writer). */
bool app_sig_manager_init(struct app_sig_manager *mgr, uint16_t reader_count);
void app_sig_manager_destroy(struct app_sig_manager *mgr);

/* 构建不可变特征库快照。 / Build immutable signature snapshots. */
enum app_sig_load_status app_sig_snapshot_build(const struct app_sig_bundle *bundle,
                                                struct app_sig_snapshot **out, char *err,
                                                size_t err_cap);
enum app_sig_load_status app_sig_snapshot_from_json(const char *json, size_t json_len,
                                                    struct app_sig_snapshot **out, char *err,
                                                    size_t err_cap);
enum app_sig_load_status app_sig_snapshot_from_file(const char *path, struct app_sig_snapshot **out,
                                                    char *err, size_t err_cap);
enum app_sig_load_status app_sig_snapshot_builtin(struct app_sig_snapshot **out, char *err,
                                                  size_t err_cap);
void app_sig_snapshot_destroy(struct app_sig_snapshot *snap);
uint64_t app_sig_snapshot_version(const struct app_sig_snapshot *snap);

/* 原子热切换与宽限期回收（冷路径单写者调用）。 / Atomic swap and RCU reclaim (single writer). */
enum app_sig_load_status app_sig_manager_swap(struct app_sig_manager *mgr,
                                              struct app_sig_snapshot *next, uint64_t *elapsed_ns,
                                              char *err, size_t err_cap);
enum app_sig_load_status app_sig_manager_reload_json(struct app_sig_manager *mgr, const char *json,
                                                     size_t json_len, uint64_t *elapsed_ns,
                                                     char *err, size_t err_cap);
enum app_sig_load_status app_sig_manager_reload_file(struct app_sig_manager *mgr, const char *path,
                                                     uint64_t *elapsed_ns, char *err,
                                                     size_t err_cap);
uint32_t app_sig_manager_reclaim(struct app_sig_manager *mgr);
void app_sig_manager_get_stats(const struct app_sig_manager *mgr,
                               struct app_sig_manager_stats *out);

/* 热路径 RCU 读锁获取与释放。 / Hot-path RCU snapshot acquire and release. */
const struct app_sig_snapshot *app_sig_manager_acquire(struct app_sig_manager *mgr,
                                                       struct dp_rcu_reader *reader, uint16_t slot);
void app_sig_manager_release(struct app_sig_manager *mgr, struct dp_rcu_reader *reader);

/* 热路径无分配域名提取（TLS SNI / HTTP Host / DNS QNAME）。
 * Allocation-free hot-path domain extraction from packet payload. */
enum app_domain_source app_sig_extract_domain(uint8_t l4_proto, const uint8_t *payload,
                                              uint32_t payload_len, char *out, size_t out_cap,
                                              size_t *out_len);

/* 热路径只读查询接口（需在 RCU 读锁内使用快照）。 / Read-only hot-path matching helpers. */
bool app_sig_snapshot_has_custom(const struct app_sig_snapshot *snap);
bool app_sig_snapshot_has_domains(const struct app_sig_snapshot *snap);
bool app_sig_snapshot_has_ips(const struct app_sig_snapshot *snap);
bool app_sig_match_custom(const struct app_sig_snapshot *snap, const struct pkt_flow_key *key,
                          const char *domain, size_t domain_len, const uint8_t *payload,
                          uint32_t payload_len, struct app_sig_match *out);
bool app_sig_match_domain(const struct app_sig_snapshot *snap, const char *domain,
                          size_t domain_len, enum app_domain_source source,
                          struct app_sig_match *out);
bool app_sig_match_ip(const struct app_sig_snapshot *snap, const struct pkt_flow_key *key,
                      struct app_sig_match *out);
bool app_sig_lookup_app(const struct app_sig_snapshot *snap, uint16_t app_id, const char **name,
                        const char **category);
const char *app_match_basis_name(enum app_match_basis basis);

#endif
