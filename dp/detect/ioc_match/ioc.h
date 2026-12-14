/* author : devin_ai */
#ifndef PROBE_IOC_H
#define PROBE_IOC_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dp_stage.h"
#include "pkt_meta.h"
#include "rcu.h"

#define IOC_ID_MAX UINT32_C(0x00ffffff)
#define IOC_URL_MAX 4096U
#define IOC_DOMAIN_MAX 253U
#define IOC_BURST_KEYS_MAX 8U
#define IOC_SNAPSHOT_MAGIC UINT32_C(0x434f4950)
#define IOC_SNAPSHOT_VERSION 1U
#define IOC_SNAPSHOT_HEADER_SIZE 64U
#define IOC_SNAPSHOT_RECORD_HEADER_SIZE 8U
#define IOC_RETIRE_SLOTS 8U

enum ioc_kind {
    IOC_IPV4,
    IOC_IPV6,
    IOC_DOMAIN,
    IOC_DOMAIN_SUFFIX,
    IOC_URL,
    IOC_FILE_MD5,
    IOC_FILE_SHA1,
    IOC_FILE_SHA256,
    IOC_TLS_JA3,
    IOC_CERT_SHA1,
    IOC_CERT_SHA256,
};

/* 名称与摘要输入均非 NUL 终止；IP 为网络序字节。 Text uses spans; IP uses wire bytes. */
struct ioc_key {
    const uint8_t *data;
    uint32_t length;
    enum ioc_kind kind;
};

/* 创建时固定分配；0 条规则关闭相应的表。 Fixed capacities; zero disables a table. */
struct ioc_limits {
    uint32_t ipv4_rules;
    uint32_t ipv4_tbl8;
    uint32_t ipv6_rules;
    uint32_t ipv6_tbl8;
    uint32_t text_rules;
    uint32_t text_bytes;
};

/* 情报表条数与内存统计。 Table entry counts and allocated memory stats. */
struct ioc_table_stats {
    uint32_t ipv4_rules;
    uint32_t ipv6_rules;
    uint32_t text_rules;
    uint32_t text_bytes;
    uint64_t rejected;
    uint64_t memory_bytes;
};

/* 二进制快照加载统计。 Bulk binary snapshot load statistics. */
struct ioc_load_stats {
    uint32_t record_count;
    uint32_t loaded;
    uint32_t rejected;
    uint64_t payload_bytes;
    uint64_t memory_bytes;
    uint64_t load_ns;
};

struct ioc_table;

/* 控制面独占构建，封存后只读。 Build privately, then seal for read-only sharing. */
struct ioc_table *ioc_create(const struct ioc_limits *limits, int socket_id);
void ioc_destroy(struct ioc_table *table);
int ioc_add(struct ioc_table *table, const struct ioc_key *key, uint8_t depth, uint32_t id);
uint64_t ioc_rejected_capacity(const struct ioc_table *table);
void ioc_table_get_stats(const struct ioc_table *table, struct ioc_table_stats *out);
void ioc_seal(struct ioc_table *table);
bool ioc_is_sealed(const struct ioc_table *table);

/* PIOC v1 二进制快照校验与整表构建。 Validate and bulk-load PIOC v1 binary snapshots. */
int ioc_load_validate(const uint8_t *buf, size_t len, struct ioc_limits *limits_out,
                      uint32_t *count_out);
int ioc_load_buffer(const uint8_t *buf, size_t len, int socket_id, struct ioc_table **out,
                    struct ioc_load_stats *stats);
int ioc_load_file(const char *path, int socket_id, struct ioc_table **out,
                  struct ioc_load_stats *stats);

/* 0 未命中；布尔输出区分输入非法。 Zero is a miss; invalid keys are reported separately. */
uint32_t ioc_match(const struct ioc_table *table, const struct ioc_key *key, bool *invalid);

/* RCU 退役情报表槽位。 Retired IOC table slot awaiting RCU grace period. */
struct ioc_retired_slot {
    struct ioc_table *table;
    uint64_t retire_epoch;
    bool occupied;
};

/* RCU 管理器统计快照。 IOC RCU manager statistics snapshot. */
struct ioc_manager_stats {
    uint64_t generation;
    uint64_t swaps_ok;
    uint64_t swaps_failed;
    uint64_t reclaimed;
    uint32_t retired_pending;
};

/* 整表 RCU 替换管理器：单写多读，热路径无锁。
 * Whole-table RCU manager: single writer, lock-free multi-reader hot path. */
struct ioc_manager {
    _Atomic(const struct ioc_table *) active;
    struct dp_rcu_domain rcu;
    struct ioc_retired_slot retired[IOC_RETIRE_SLOTS];
    uint64_t generation;
    uint64_t swaps_ok;
    uint64_t swaps_failed;
    uint64_t reclaimed;
} __rte_cache_aligned;

bool ioc_manager_init(struct ioc_manager *mgr, uint16_t reader_count);
void ioc_manager_destroy(struct ioc_manager *mgr);
int ioc_manager_publish(struct ioc_manager *mgr, struct ioc_table *next, uint64_t *generation_out);
uint32_t ioc_manager_reclaim(struct ioc_manager *mgr);
const struct ioc_table *ioc_manager_acquire(struct ioc_manager *mgr, struct dp_rcu_reader *reader,
                                            uint16_t slot);
void ioc_manager_release(struct ioc_manager *mgr, struct dp_rcu_reader *reader);
void ioc_manager_get_stats(const struct ioc_manager *mgr, struct ioc_manager_stats *out);
int ioc_manager_reload_buffer(struct ioc_manager *mgr, const uint8_t *buf, size_t len,
                              int socket_id, struct ioc_load_stats *stats);
int ioc_manager_reload_file(struct ioc_manager *mgr, const char *path, int socket_id,
                            struct ioc_load_stats *stats);

enum ioc_hit_site {
    IOC_HIT_SRC_IP,
    IOC_HIT_DST_IP,
    IOC_HIT_FIELD,
};

/* 只在当前处理调用内借用，截断数据不得传入。 Borrowed for this call; omit truncated fields. */
struct ioc_inputs {
    struct ioc_key keys[IOC_BURST_KEYS_MAX];
    uint32_t count;
    bool new_flow;
};

/* 每工作核私有；回调不阻塞，也不保留输入指针。 Worker-local, nonblocking callbacks. */
struct ioc_worker {
    const struct ioc_table *table;
    struct ioc_manager *manager;
    void (*inputs)(void *user, const struct pkt_meta *meta, struct ioc_inputs *out);
    void (*hit)(void *user, const struct pkt_meta *meta, enum ioc_hit_site site, enum ioc_kind kind,
                uint32_t id);
    void (*hit_key)(void *user, const struct pkt_meta *meta, enum ioc_hit_site site,
                    const struct ioc_key *key, uint32_t id);
    void *user;
    uint64_t hits;
    uint64_t invalid_keys;
    uint64_t dropped_keys;
    uint16_t rcu_slot;
} __rte_cache_aligned;

void ioc_worker_match(struct ioc_worker *worker, const struct pkt_meta *meta,
                      const struct ioc_inputs *inputs);

extern const struct dp_stage ioc_stage;

#endif
