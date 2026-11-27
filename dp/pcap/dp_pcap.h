#ifndef PROBE_DP_PCAP_H
#define PROBE_DP_PCAP_H

/*
 * T26 第 1 部分：策略存储（DP-PCAP）。
 * - Worker 侧 dp_pcap_stage：每会话预触发缓存（最近 N 个报文的 mbuf 引用）与存储策略判定
 *   （告警触发 / IOC 命中 / 指定 IP·端口会话 / 过滤规则存储 / 会话前 N 包）；
 * - 写盘线程 dp_pcap_writer：经每 Worker SPSC 环接收报文引用，批量写入 PCAPNG 分片（O_DIRECT +
 *   预分配），每片附带二进制索引文件。环满即丢弃并计数，Worker 永不阻塞。
 * T26 part 1: policy-driven packet storage. The worker-side stage keeps per-session pre-trigger
 * caches of mbuf references and evaluates storage policies; a writer thread drains per-worker SPSC
 * rings into PCAPNG shards (O_DIRECT + preallocation) with a binary index per shard. A full ring
 * drops and counts; workers never block.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <pthread.h>
#include <rte_common.h>
#include <rte_mbuf.h>
#include <rte_ring.h>

#include "dp_stage.h"
#include "flow.h"
#include "pkt_meta.h"
#include "rcu.h"

/* dp_flow.cl3.pcap_policy_flags 位定义（检测阶段写，本阶段只读；见接口变更申请）。
 * Bits of dp_flow.cl3.pcap_policy_flags (written by detect, read-only here). */
#define DP_PCAP_FLOW_ALERT (1U << 0)    /* 告警会话 / alert session */
#define DP_PCAP_FLOW_IOC (1U << 1)      /* IOC 命中 / IOC hit */
#define DP_PCAP_FLOW_PIN (1U << 2)      /* 指定会话 / pinned session */
#define DP_PCAP_FLOW_SUPPRESS (1U << 3) /* 禁止存储 / never store */

/* 存储原因（索引记录与计数）。 / Storage reasons (index records and counters). */
enum dp_pcap_reason {
    DP_PCAP_REASON_NONE = 0,
    DP_PCAP_REASON_FIRST_N,     /* 会话前 N 包 / first N packets */
    DP_PCAP_REASON_ALERT,       /* 告警触发（含触发前缓存回放） / alert trigger */
    DP_PCAP_REASON_IOC,         /* IOC 命中 / IOC hit */
    DP_PCAP_REASON_SESSION,     /* 指定 IP/端口会话或 PIN / specified session */
    DP_PCAP_REASON_RULE,        /* 过滤动作 detect_store / filter detect_store */
    DP_PCAP_REASON_PRE_TRIGGER, /* 触发前缓存回放 / replay of pre-trigger cache */
    DP_PCAP_REASON_COUNT,
};

#define DP_PCAP_MAX_PRE_PACKETS 256U
#define DP_PCAP_MAX_FIRST_N 1024U
#define DP_PCAP_MAX_SESSION_RULES 64U
#define DP_PCAP_MAX_SESSIONS (1U << 20)
#define DP_PCAP_MAX_WORKERS 64U
#define DP_PCAP_MIN_SNAPLEN 64U
#define DP_PCAP_MAX_SNAPLEN 65535U
#define DP_PCAP_RING_MAX 65536U

/* 指定会话规则：任一端点命中前缀与端口（0 表示任意）。 / Specified-session rule: either endpoint
 * matches prefix and port (0 = any). Address bytes are network order; port is host order. */
struct dp_pcap_session_rule {
    uint8_t addr[16];   /* IPv4 用前 4 字节 / IPv4 uses the first 4 bytes */
    uint8_t ip_version; /* 4 或 6 / 4 or 6 */
    uint8_t prefix_len; /* 前缀长度（位）/ prefix length in bits */
    uint8_t l4_proto;   /* 0 表示任意 / 0 = any */
    uint8_t reserved;
    uint16_t port; /* 0 表示任意 / 0 = any */
};

/* 不可变策略快照；发布后只读。 / Immutable policy snapshot, read-only once published. */
struct dp_pcap_policy {
    uint32_t version;     /* 版本号（每次发布递增）/ version, bumped per publish */
    uint32_t enable_mask; /* 启用的原因位 (1U << reason) / enabled reasons */
    uint16_t first_n;     /* 会话前 N 包（默认 16）/ first N packets (default 16) */
    uint16_t pre_packets; /* 触发前缓存深度 / pre-trigger depth */
    uint32_t snaplen;     /* 截断长度（字节）/ snap length in bytes */
    uint32_t post_packets; /* 触发后最多写入包数，0 为不限 / post-trigger cap, 0 = unlimited */
    uint64_t session_max_bytes; /* 单会话写入上限（字节，含前 N 包与回放），0 为不限 */
    uint16_t rule_count; /* 指定会话规则数 / specified-session rule count */
    struct dp_pcap_session_rule rules[DP_PCAP_MAX_SESSION_RULES];
};

/* 策略存储：原子指针 acquire/release 发布；回收由调用方配合 dp_rcu 宽限期完成。
 * Policy store: atomic pointer publish; the caller reclaims after an RCU grace period. */
struct dp_pcap_policy_store {
    _Atomic(const struct dp_pcap_policy *) current;
};

void dp_pcap_policy_default(struct dp_pcap_policy *policy);
bool dp_pcap_policy_valid(const struct dp_pcap_policy *policy, uint16_t pre_capacity);
void dp_pcap_policy_store_init(struct dp_pcap_policy_store *store,
                               const struct dp_pcap_policy *initial);
const struct dp_pcap_policy *dp_pcap_policy_load(const struct dp_pcap_policy_store *store);
/* 返回旧快照，由调用方在宽限期后回收。 / Returns the old snapshot for deferred reclamation. */
const struct dp_pcap_policy *dp_pcap_policy_publish(struct dp_pcap_policy_store *store,
                                                    const struct dp_pcap_policy *replacement);
/* 指定会话规则匹配（键为网络序）。 / Match specified-session rules (network-order key). */
bool dp_pcap_policy_match(const struct dp_pcap_policy *policy, const struct pkt_flow_key *key);
/* 解析文本策略（冷路径，管理面输入）。 / Parse a text policy (cold path, management input). */
bool dp_pcap_policy_parse(const char *text, size_t length, struct dp_pcap_policy *policy,
                          char *error, size_t error_capacity);

/* Worker → 写线程请求；写线程从 mbuf 私有区读取时间戳与五元组。
 * Worker-to-writer request; the writer reads timestamp and tuple from the mbuf private area. */
struct dp_pcap_req {
    struct rte_mbuf *mbuf; /* 持有一个引用 / holds one reference */
    uint64_t session_id; /* 会话标识（flow 未分配时为 0）/ session id, 0 if unassigned */
    uint32_t reason;     /* enum dp_pcap_reason */
    uint32_t snaplen;    /* 截断长度 / snap length */
};

_Static_assert(sizeof(struct dp_pcap_req) % 4U == 0U, "rte_ring element size must be 4-aligned");

/* Worker 计数：仅所属 Worker relaxed 写，其他线程 relaxed 读。 / Worker counters. */
struct dp_pcap_worker_stats {
    uint64_t packets; /* 处理报文 / packets seen */
    uint64_t queued;  /* 送写盘报文 / packets queued to the writer */
    uint64_t by_reason[DP_PCAP_REASON_COUNT];
    uint64_t cached;             /* 进入预触发缓存 / packets cached */
    uint64_t cache_evicted;      /* 缓存满挤出最旧 / oldest evicted on full cache */
    uint64_t cache_budget_drop;  /* 全局引用预算不足 / held-reference budget exhausted */
    uint64_t session_table_full; /* 会话表满未跟踪 / session table full */
    uint64_t sessions_created;
    uint64_t sessions_expired;
    uint64_t ring_full_drop;   /* 写盘慢丢弃 / dropped because the writer ring is full */
    uint64_t session_cap_drop; /* 单会话上限截止 / per-session cap reached */
    uint64_t suppressed;       /* SUPPRESS 位跳过 / skipped by SUPPRESS */
    uint64_t invalid;          /* 非法报文 / invalid packet */
};

/* 会话条目：热字段在首行。 / Session entry, hot fields in the first line. */
struct dp_pcap_session {
    uint64_t first_tsc; /* 键：会话首包 TSC / key: first-packet TSC */
    uintptr_t flow; /* 键：会话指针，仅作标识不解引用 / key: flow pointer, never dereferenced */
    uint64_t last_tsc;       /* 最近报文 TSC / last packet TSC */
    uint64_t written_bytes;  /* 已写字节 / bytes written */
    uint32_t written_post;   /* 触发后已写包数 / packets written after trigger */
    uint32_t triggered;      /* 触发原因，0 未触发 / trigger reason, 0 = none */
    uint32_t policy_version; /* 规则匹配缓存版本 / cached rule-match version */
    uint16_t head;           /* 环形缓存写位置 / ring write index */
    uint16_t count;          /* 已缓存数 / cached count */
    uint8_t rule_match;      /* 指定会话规则命中缓存 / cached rule match */
    uint8_t in_use;
    uint32_t seen; /* 本阶段已见包数（判定前 N 包）/ packets seen here, for first-N */
    uint8_t reserved[10];
} __rte_cache_aligned;

struct dp_pcap_writer;

/* Worker 参数（冷路径）。 / Worker parameters (cold path). */
struct dp_pcap_worker_params {
    uint32_t sessions;     /* 会话表容量（2 的幂）/ session capacity (power of two) */
    uint16_t pre_capacity; /* 每会话缓存槽位 / per-session slots */
    uint32_t held_budget;  /* 预触发缓存最多持有 mbuf 引用数 / max held mbuf refs */
    uint64_t idle_tsc;     /* 会话空闲回收（TSC）/ idle expiry in TSC */
    uint32_t sweep_budget; /* 每次 timer 最多检查条目 / entries checked per timer call */
    int socket_id;
};

struct dp_pcap_worker {
    /* 热字段 / hot fields */
    const struct dp_pcap_policy_store *policies;
    struct rte_ring *ring; /* 写线程 SPSC 环 / writer SPSC ring */
    struct rte_hash *table;
    struct dp_pcap_session *sessions;
    struct rte_mbuf **slots; /* sessions × pre_capacity / session-major slots */
    struct dp_rcu_domain *rcu;
    uint32_t capacity;
    uint32_t held;
    uint32_t held_budget;
    uint16_t pre_capacity;
    uint16_t rcu_slot;
    uint64_t idle_tsc;
    uint32_t sweep_budget;
    uint32_t sweep_cursor;
    struct dp_pcap_worker_stats stats __rte_cache_aligned;
} __rte_cache_aligned;

bool dp_pcap_worker_init(struct dp_pcap_worker *worker, const char *name,
                         const struct dp_pcap_worker_params *params,
                         const struct dp_pcap_policy_store *policies, struct rte_ring *ring);
/* 设置可选 RCU 读者槽；每批报文进入/退出读侧。 / Optional RCU reader slot used per burst. */
void dp_pcap_worker_set_rcu(struct dp_pcap_worker *worker, struct dp_rcu_domain *rcu,
                            uint16_t slot);
/* 释放全部缓存引用与资源（调度停止后）。 / Release cached refs and resources after stop. */
void dp_pcap_worker_destroy(struct dp_pcap_worker *worker);
/* 批量处理：只读 pkt_meta 与会话；入环成功时为 mbuf 增加引用。
 * Burst processing: reads pkt_meta and the flow; adds an mbuf reference per queued packet. */
void dp_pcap_worker_process(struct dp_pcap_worker *worker, struct rte_mbuf **packets,
                            uint16_t count);
/* 周期回收空闲会话（有界）。 / Bounded idle-session sweep. */
void dp_pcap_worker_tick(struct dp_pcap_worker *worker, uint64_t now_tsc);
void dp_pcap_worker_stats_read(const struct dp_pcap_worker *worker,
                               struct dp_pcap_worker_stats *out);

/* ctx->user_data 指向 dp_pcap_worker；报文始终 CONTINUE。 / user_data is a dp_pcap_worker. */
extern const struct dp_stage dp_pcap_stage;

/* ---- PCAPNG 编码（RFC draft-ietf-opsawg-pcapng）/ PCAPNG encoding ---- */
#define DP_PCAPNG_SHB_TYPE UINT32_C(0x0A0D0D0A)
#define DP_PCAPNG_IDB_TYPE UINT32_C(0x00000001)
#define DP_PCAPNG_EPB_TYPE UINT32_C(0x00000006)
#define DP_PCAPNG_BYTE_ORDER_MAGIC UINT32_C(0x1A2B3C4D)
#define DP_PCAPNG_LINKTYPE_ETHERNET 1U
#define DP_PCAPNG_EPB_OVERHEAD 32U
#define DP_PCAPNG_MAX_BLOCK (DP_PCAPNG_EPB_OVERHEAD + DP_PCAP_MAX_SNAPLEN + 3U)

size_t dp_pcapng_shb(uint8_t *out, size_t capacity, const char *application);
size_t dp_pcapng_idb(uint8_t *out, size_t capacity, uint32_t snaplen, const char *name);
/* data 为已截断的报文内容。 / data holds the already-truncated bytes. */
size_t dp_pcapng_epb(uint8_t *out, size_t capacity, uint32_t interface_id, uint64_t ts_ns,
                     const uint8_t *data, uint32_t caplen, uint32_t orig_len);
/* EPB 尺寸 / EPB size for a caplen. */
static inline size_t dp_pcapng_epb_size(uint32_t caplen)
{
    return DP_PCAPNG_EPB_OVERHEAD + (((size_t)caplen + 3U) & ~(size_t)3U);
}

struct dp_pcapng_summary {
    uint32_t sections;
    uint32_t interfaces;
    uint64_t packets;
    uint64_t bytes;
};
/* 校验完整文件的块链（外部输入，有界）。 / Validate a whole file's block chain (bounded). */
bool dp_pcapng_validate(const uint8_t *data, size_t length, struct dp_pcapng_summary *summary);

/* ---- 分片索引 / Shard index ---- */
#define DP_PCAP_INDEX_MAGIC "PRBPIDX1"
#define DP_PCAP_INDEX_HEADER_SIZE 64U
#define DP_PCAP_INDEX_RECORD_SIZE 80U
#define DP_PCAP_INDEX_REASON_MASK_VALID (UINT32_C(1) << 31)

/* 小端定长记录：一包一条。 / Little-endian fixed record, one per packet. */
struct dp_pcap_index_record {
    uint64_t ts_ns;      /* 报文时间（ns，UNIX 纪元）/ packet time, ns since epoch */
    uint64_t session_id; /* 会话标识 / session id */
    uint64_t offset;     /* EPB 在分片内偏移 / EPB offset in the shard */
    uint32_t block_len;  /* EPB 总长 / EPB length */
    uint32_t orig_len;   /* 原始报文长 / original length */
    uint8_t src[16];     /* 网络序地址 / network-order address */
    uint8_t dst[16];
    uint16_t src_port; /* 主机序 / host order */
    uint16_t dst_port;
    uint8_t ip_version;
    uint8_t l4_proto;
    uint8_t direction;
    uint8_t reason;
    uint16_t worker;
    uint16_t port_id;
    uint32_t caplen;
};

_Static_assert(sizeof(struct dp_pcap_index_record) == DP_PCAP_INDEX_RECORD_SIZE,
               "index record must be 80 bytes");

/* ---- 写盘线程 / Writer thread ---- */
struct dp_pcap_writer_params {
    const char *directory;  /* 热区目录 / hot-zone directory */
    uint64_t shard_bytes;   /* 分片上限（默认 256 MiB）/ shard size */
    uint32_t buffer_bytes;  /* 对齐写缓冲（默认 1 MiB）/ aligned write buffer */
    uint32_t ring_size;     /* 每 Worker 环容量 / per-worker ring size */
    uint32_t flush_ms;      /* 空闲刷盘间隔 / idle flush interval */
    uint32_t shard_seconds; /* 分片最长打开时间，0 不限 / max shard age, 0 = unlimited */
    uint64_t tsc_hz;        /* TSC 频率 / TSC frequency */
    uint64_t base_tsc;      /* 基准 TSC / reference TSC */
    uint64_t base_ns;       /* 基准 TSC 对应 UNIX ns / UNIX ns at base_tsc */
    uint16_t instance_id;
    bool direct_io; /* 尝试 O_DIRECT / try O_DIRECT */
    bool fsync_on_close;
};

struct dp_pcap_writer_stats {
    uint64_t packets;
    uint64_t bytes;  /* 写入的 EPB 字节 / EPB bytes */
    uint64_t shards; /* 已关闭分片 / closed shards */
    uint64_t write_errors;
    uint64_t error_drops;     /* 写错误期间丢弃 / dropped while in error state */
    uint64_t direct_fallback; /* O_DIRECT 不可用退回缓冲 I/O / buffered fallback */
    uint64_t index_records;
};

struct dp_pcap_writer {
    struct dp_pcap_writer_params params;
    struct rte_ring *rings[DP_PCAP_MAX_WORKERS];
    uint16_t ring_count;
    _Atomic bool stop;
    bool running;
    pthread_t thread;
    /* 以下仅写线程访问 / writer-thread private */
    uint8_t *buffer;
    size_t buffer_used;
    uint64_t file_offset; /* 已落盘字节 / bytes on disk */
    uint64_t disk_extent; /* 已 pwrite 的最大文件末端 / max written file end */
    uint64_t shard_used;  /* 分片逻辑长度 / logical shard length */
    uint64_t shard_open_ns;
    uint32_t shard_seq;
    uint32_t shard_reason_mask;
    int fd;
    int index_fd;
    bool direct;
    bool error_state;
    uint64_t retry_ns;
    uint64_t last_flush_ns;
    struct dp_pcap_index_record *index_pending;
    uint32_t index_count;
    uint32_t index_capacity;
    char path[512];
    char index_path[512];
    _Atomic uint64_t counters[7];
};

void dp_pcap_writer_params_default(struct dp_pcap_writer_params *params);
bool dp_pcap_writer_init(struct dp_pcap_writer *writer, const struct dp_pcap_writer_params *params,
                         uint16_t workers, int socket_id);
struct rte_ring *dp_pcap_writer_ring(struct dp_pcap_writer *writer, uint16_t worker);
/* 启动后台线程 / start the background thread */
bool dp_pcap_writer_start(struct dp_pcap_writer *writer);
/* 同步轮询一次（测试或无线程模式），返回处理数。 / Poll once synchronously. */
uint32_t dp_pcap_writer_poll(struct dp_pcap_writer *writer);
/* 停止线程、排空环、关闭当前分片。 / Stop, drain rings and close the open shard. */
void dp_pcap_writer_stop(struct dp_pcap_writer *writer);
void dp_pcap_writer_destroy(struct dp_pcap_writer *writer);
void dp_pcap_writer_stats_read(const struct dp_pcap_writer *writer,
                               struct dp_pcap_writer_stats *out);

#endif
