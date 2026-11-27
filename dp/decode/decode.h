#ifndef PROBE_DECODE_H
#define PROBE_DECODE_H

#include <stdbool.h>
#include <stdint.h>

#include "dp_stage.h"
#include "pkt_meta.h"

#define DP_DECODE_MAX_VLANS 8U
#define DP_DECODE_MAX_MPLS 8U
#define DP_DECODE_MAX_IPV6_EXT 16U
#define DP_DECODE_MAX_SEGS 64U
#define DP_DECODE_MAX_FRAME (UINT16_MAX + 256U)
#define DP_DECODE_DEDUP_MAX_ENTRIES 65536U
#define DP_DECODE_DEDUP_WAYS 4U
#define DP_DECODE_DEDUP_DEFAULT_MS 10U
#define DP_DECODE_MAX_TUNNELS 8U
#define DP_DECODE_REASM_MAX_ENTRIES 65536U
#define DP_DECODE_REASM_MAX_FRAGS 64U
#define DP_DECODE_REASM_WAYS 4U
#define DP_DECODE_REASM_DEFAULT_MS 2000U
#define DP_DECODE_REASM_MAX_MS 30000U
#define DP_DECODE_REDIST_MAX_WORKERS 64U

/* pkt_meta.tunnel_type 取值（最外层隧道）。 / pkt_meta.tunnel_type values (outermost tunnel). */
enum dp_decode_tunnel_type {
    DP_TUNNEL_NONE = 0,
    DP_TUNNEL_GRE,
    DP_TUNNEL_ERSPAN,
    DP_TUNNEL_VXLAN,
    DP_TUNNEL_GTPU,
    DP_TUNNEL_IPIP,
    DP_TUNNEL_IP6IP,
    DP_TUNNEL_GENEVE,
    DP_TUNNEL_COUNT,
};

/* 模块内的丢弃原因；暂不占用公共枚举。 / Decode-local drop reasons, not a public enum. */
enum dp_decode_drop {
    DP_DECODE_OK = 0,
    DP_DECODE_DROP_TRUNCATED,
    DP_DECODE_DROP_L2,
    DP_DECODE_DROP_IPV4,
    DP_DECODE_DROP_IPV6,
    DP_DECODE_DROP_L4,
    DP_DECODE_DROP_LIMIT,
    DP_DECODE_DROP_CHECKSUM,
    DP_DECODE_DROP_DUPLICATE,
    DP_DECODE_DROP_TUNNEL,
    DP_DECODE_DROP_FRAGMENT,
    /* 分片已由重组表接管，不是丢弃。 / Fragment held by the reassembly table, not a drop. */
    DP_DECODE_FRAG_HELD,
    /* 已转交其他 Worker，不是丢弃。 / Handed to another worker, not a drop. */
    DP_DECODE_REDIRECTED,
    DP_DECODE_DROP_COUNT,
};

/* 本地逐包 L2 信息。 / Local per-packet L2 details. */
struct dp_decode_l2 {
    uint16_t vlan_id[DP_DECODE_MAX_VLANS];
    uint8_t vlan_count;
    uint8_t mpls_count;
};

/* 一层隧道：类型、标识与隧道头偏移。 / One tunnel layer: type, id and header offset. */
struct dp_decode_tunnel {
    uint32_t id;
    uint16_t offset;
    uint8_t type;
    uint8_t has_id;
};

/* 第一处真分片所在 IP 层。 / The first IP layer carrying a real fragment. */
struct dp_decode_frag_info {
    uint32_t ident;
    /* 按隧道栈计算的上下文哈希，区分不同隧道内的同名分片。 / Tunnel-stack context hash. */
    uint32_t context;
    uint32_t offset;
    uint32_t data_offset;
    uint32_t data_length;
    uint16_t l3_offset;
    uint8_t more;
    uint8_t version;
};

/* 可选的逐包详细结果。 / Optional per-packet details. */
struct dp_decode_detail {
    struct dp_decode_l2 l2;
    struct dp_decode_tunnel tunnels[DP_DECODE_MAX_TUNNELS];
    uint8_t tunnel_count;
    /* 逐层隧道（外层地址、类型、ID）的累积哈希。 / Running hash of outer addresses, types, IDs. */
    uint32_t context;
    bool fragmented;
    struct dp_decode_frag_info frag;
};

/* 重组后再解码：l3_offset 处 IP 层的有效数据延伸到 end。 /
 * Re-decode after reassembly: the IP layer at l3_offset extends to end. */
struct dp_decode_resume {
    uint32_t end;
    uint16_t l3_offset;
};

/* 调用方在冷路径按 NUMA 预分配槽位。 / Caller preallocates slots on the worker's NUMA node. */
struct dp_decode_dedup_entry {
    uint64_t timestamp;
    uint64_t fingerprint;
    uint32_t crc;
    uint32_t length;
};

/* Worker 独占计数，停机或经所有权转交后读取。 / Worker-local counters; read after stop or handoff.
 */
struct dp_decode_counters {
    uint64_t packets;
    uint64_t checksum_errors;
    uint64_t dedup_evictions;
    uint64_t dropped[DP_DECODE_DROP_COUNT];
    uint64_t tunnels[DP_TUNNEL_COUNT];
    uint64_t reasm_held;
    uint64_t reasm_completed;
    uint64_t reasm_timeouts;
    uint64_t reasm_evictions;
    uint64_t reasm_limits;
    uint64_t reasm_nested;
    uint64_t escape_events;
    uint64_t escape_lost;
    uint64_t redirected;
    uint64_t redist_full;
    uint64_t redist_received;
};

/* 分片重叠逃逸事件类型。 / Fragment evasion event kinds. */
enum dp_decode_escape_kind {
    DP_ESCAPE_NONE = 0,
    /* 重叠且内容一致。 / Overlap with identical bytes. */
    DP_ESCAPE_FRAG_OVERLAP,
    /* 重叠且内容不同（典型逃逸）。 / Overlap with different bytes (typical evasion). */
    DP_ESCAPE_FRAG_CONFLICT,
    /* 末片长度与已收片矛盾。 / Last-fragment length contradicts received fragments. */
    DP_ESCAPE_FRAG_LENGTH,
};

/* Worker 本地逃逸事件，由同一 Worker 取出转告警。 / Worker-local evasion event. */
struct dp_decode_escape {
    uint64_t tsc;
    uint8_t src[16];
    uint8_t dst[16];
    uint32_t ident;
    uint32_t offset;
    uint32_t length;
    uint32_t overlap_offset;
    uint32_t overlap_length;
    uint16_t port_id;
    uint8_t version;
    uint8_t proto;
    uint8_t kind;
    uint8_t tunnel_depth;
};

/* 重组表中一个已收分片。 / One held fragment. */
struct dp_decode_frag {
    struct rte_mbuf *mbuf;
    uint32_t offset;
    uint32_t length;
    uint32_t data_offset;
};

/* 一个待重组数据报；分片槽位于 frags[index * max_frags]。 / One pending datagram. */
struct dp_decode_reasm_entry {
    uint8_t src[16];
    uint8_t dst[16];
    uint32_t ident;
    uint32_t context;
    uint64_t first_tsc;
    uint32_t total;
    uint32_t received;
    uint16_t segs;
    uint16_t l3_offset;
    uint8_t version;
    uint8_t proto;
    uint8_t count;
    uint8_t used;
};

/* 重组配置；数组由调用方在冷路径按 NUMA 分配。 / Reassembly configuration. */
struct dp_decode_reasm_config {
    struct dp_decode_reasm_entry *entries;
    /* entry_count * max_frags 项。 / entry_count * max_frags slots. */
    struct dp_decode_frag *frags;
    /* 2 的幂，4..65536。 / Power of two, 4..65536. */
    uint32_t entry_count;
    /* 2..64。 */
    uint16_t max_frags;
    /* 1..30000 ms。 */
    uint16_t timeout_ms;
    /* 0 或 2 的幂；0 只计数不保存事件。 / Zero or a power of two; zero only counts. */
    struct dp_decode_escape *escapes;
    uint32_t escape_capacity;
};

/* Worker 独占的重组表状态。 / Worker-owned reassembly state. */
struct dp_decode_reasm {
    struct dp_decode_reasm_entry *entries;
    struct dp_decode_frag *frags;
    struct dp_decode_escape *escapes;
    uint64_t timeout_tsc;
    uint32_t buckets;
    uint32_t cursor;
    uint32_t escape_mask;
    uint32_t escape_head;
    uint32_t escape_tail;
    uint16_t max_frags;
};

/* N×N 单生产者单消费者 ring 矩阵：rings[from * workers + to]。 / N x N SPSC ring matrix. */
struct dp_decode_redist {
    struct rte_ring **rings;
    uint16_t workers;
};

/* 每个阶段实例一个 Worker 状态。 / One worker state per stage instance. */
struct dp_decode_worker {
    struct dp_decode_dedup_entry *entries;
    uint64_t window_tsc;
    uint32_t buckets;
    bool drop_bad_checksum;
    uint16_t index;
    uint16_t poll_from;
    struct dp_decode_redist *redist;
    struct dp_decode_reasm reasm;
    struct dp_decode_counters counters;
} __rte_cache_aligned;

/* 初始化及清零，entries 必须有 entry_count 项；0 项/0 ms 关闭去重。 /
 * Initialize and clear entry_count slots; zero entries/zero ms disables deduplication. */
bool dp_decode_worker_init(struct dp_decode_worker *worker, struct dp_decode_dedup_entry *entries,
                           uint32_t entry_count, uint16_t window_ms, uint64_t tsc_hz,
                           bool drop_bad_checksum);

/* 解码只读 mbuf；meta 和 l2 由调用方提供，l2 可为空。 /
 * Decode a read-only mbuf into caller-provided metadata and optional L2 details. */
enum dp_decode_drop dp_decode_packet(const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                                     struct dp_decode_l2 *l2);

/* 解码并返回隧道栈与分片详情；resume 仅供重组后重解码，可为空。 /
 * Decode with tunnel/fragment details; resume is only for re-decoding a reassembled packet. */
enum dp_decode_drop dp_decode_packet_detail(const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                                            struct dp_decode_detail *detail,
                                            const struct dp_decode_resume *resume);

/* 启用分片重组；须在 dp_decode_worker_init 之后调用。 / Enable reassembly after worker init. */
bool dp_decode_reasm_attach(struct dp_decode_worker *worker,
                            const struct dp_decode_reasm_config *config, uint64_t tsc_hz);

/* 最多检查 budget 个表项并回收超时数据报。 / Expire at most budget entries. */
void dp_decode_reasm_expire(struct dp_decode_worker *worker, uint64_t now_tsc, uint32_t budget);

/* 释放重组表持有的全部分片，停机前调用。 / Free all held fragments before shutdown. */
void dp_decode_worker_flush(struct dp_decode_worker *worker);

/* 取出一条逃逸事件；只能由所属 Worker 调用。 / Pop one evasion event on the owner worker. */
bool dp_decode_escape_pop(struct dp_decode_worker *worker, struct dp_decode_escape *event);

/* 冷路径创建 workers×workers 个 SPSC ring；ring_size 为 2 的幂。 / Create the ring matrix. */
int dp_decode_redist_init(struct dp_decode_redist *redist, const char *prefix, uint16_t workers,
                          uint32_t ring_size, int socket_id);

/* 释放 ring 及其中剩余报文。 / Free rings and drain packets left in them. */
void dp_decode_redist_free(struct dp_decode_redist *redist);

/* 把 Worker 接到重分发矩阵的第 index 行。 / Attach the worker as row index of the matrix. */
bool dp_decode_worker_redist(struct dp_decode_worker *worker, struct dp_decode_redist *redist,
                             uint16_t index);

/* 取回其他 Worker 转来的已解码报文，调用方继续执行解码之后的阶段。 /
 * Receive decoded packets from peers; the caller runs the stages after decode. */
uint16_t dp_decode_redist_poll(struct dp_decode_worker *worker, struct rte_mbuf **packets,
                               uint16_t max);

/* 内层对称哈希到目标 Worker 的映射。 / Map an inner symmetric hash to a worker. */
static inline uint16_t dp_decode_redist_target(uint32_t hash, uint16_t workers)
{
    return (uint16_t)(((uint64_t)hash * workers) >> 32);
}

/* ctx->user_data 必须指向已初始化的 Worker；阶段可能替换 packets[i]（重组/转交后置空），
 * 因此必须是阶段数组的第一项。 / ctx->user_data is an initialized worker; the stage may
 * replace packets[i] (NULL when held or redirected), so it must be the first stage. */
extern const struct dp_stage dp_decode_stage;

#endif
