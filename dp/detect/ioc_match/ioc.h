/* author : devin_ai */
#ifndef PROBE_IOC_H
#define PROBE_IOC_H

#include <stdbool.h>
#include <stdint.h>

#include "dp_stage.h"
#include "pkt_meta.h"

#define IOC_ID_MAX UINT32_C(0x00ffffff)
#define IOC_URL_MAX 4096U
#define IOC_DOMAIN_MAX 253U
#define IOC_BURST_KEYS_MAX 8U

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

struct ioc_table;

/* 控制面独占构建，封存后只读。 Build privately, then seal for read-only sharing. */
struct ioc_table *ioc_create(const struct ioc_limits *limits, int socket_id);
void ioc_destroy(struct ioc_table *table);
int ioc_add(struct ioc_table *table, const struct ioc_key *key, uint8_t depth, uint32_t id);
uint64_t ioc_rejected_capacity(const struct ioc_table *table);
void ioc_seal(struct ioc_table *table);
bool ioc_is_sealed(const struct ioc_table *table);

/* 0 未命中；布尔输出区分输入非法。 Zero is a miss; invalid keys are reported separately. */
uint32_t ioc_match(const struct ioc_table *table, const struct ioc_key *key, bool *invalid);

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
    void (*inputs)(void *user, const struct pkt_meta *meta, struct ioc_inputs *out);
    void (*hit)(void *user, const struct pkt_meta *meta, enum ioc_hit_site site, enum ioc_kind kind,
                uint32_t id);
    void *user;
    uint64_t hits;
    uint64_t invalid_keys;
    uint64_t dropped_keys;
} __rte_cache_aligned;

extern const struct dp_stage ioc_stage;

#endif
