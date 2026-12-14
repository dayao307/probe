#ifndef PROBE_FLOW_TABLE_H
#define PROBE_FLOW_TABLE_H

#include "dp_stage.h"
#include "flow.h"
#include "pkt_meta.h"

#define FLOW_TIMEOUT_MAX 3600U
#define FLOW_TCP_SYN_TIMEOUT_DEFAULT 30U
#define FLOW_TCP_CLOSE_TIMEOUT_DEFAULT 5U
#define FLOW_INTERIM_INTERVAL_DEFAULT 300U
#define FLOW_INTERIM_INTERVAL_MAX 86400U
#define FLOW_INTERIM_DISABLED UINT32_MAX

/* 话单结束原因，取值顺序与 schema end_reason 一致。 / End reasons in schema end_reason order. */
enum flow_end_reason {
    FLOW_END_FIN = 0,
    FLOW_END_RST,
    FLOW_END_TIMEOUT,
    FLOW_END_FLOW_FULL,
    FLOW_END_SHUTDOWN,
    FLOW_END_INTERIM,
};

/* 话单 TCP 状态，取值顺序与 schema tcp_state 一致；NONE 表示非 TCP。
 * Record TCP states in schema tcp_state order; NONE means non-TCP. */
enum flow_tcp_record_state {
    FLOW_TCP_ESTABLISHED = 0,
    FLOW_TCP_HALF_OPEN,
    FLOW_TCP_SYN_ONLY,
    FLOW_TCP_CLOSED,
    FLOW_TCP_MIDSTREAM,
    FLOW_TCP_NONE,
};

enum flow_rule_tcp_state {
    FLOW_RULE_TCP_UNKNOWN,
    FLOW_RULE_TCP_PENDING,
    FLOW_RULE_TCP_ESTABLISHED,
};

/* 逐包输入：wire_len 为报文长度；tcp_valid 时其余 TCP 头字段有效（主机序）。
 * Per-packet input: wire length plus host-order TCP header fields when tcp_valid is set. */
struct flow_packet {
    uint32_t wire_len;
    uint32_t seq;
    uint32_t ack;
    uint16_t window;
    uint8_t tcp_flags;
    uint8_t tcp_valid;
};

/* 会话话单内容（主机序、累计或增量计数），由 flow 阶段在会话核生成。
 * Session record content in host order, produced by the flow stage on the session core.
 * 客户端为 TCP 主动方或首包发送方；IP/端口为网络字节序原值。
 * The client is the TCP initiator or the first sender; IPs/ports keep network byte order. */
struct flow_session_record {
    uint64_t session_id;     /* 会话标识 / session identifier */
    uint64_t start_tsc;      /* 首包 TSC / first-packet TSC */
    uint64_t end_tsc;        /* 末包 TSC / last-packet TSC */
    uint64_t duration_ms;    /* 持续时间（毫秒）/ duration in milliseconds */
    uint64_t pkts[2];        /* 上/下行包数 / up/down packets */
    uint64_t bytes[2];       /* 上/下行字节 / up/down bytes */
    uint64_t payload[2];     /* 上/下行载荷字节 / up/down payload bytes */
    uint64_t rtt_client_us;  /* 客户端侧 RTT（微秒）/ client-side RTT in us */
    uint64_t rtt_server_us;  /* 服务端侧 RTT（微秒）/ server-side RTT in us */
    uint64_t first_resp_ms;  /* 首包时延（毫秒）/ first-response delay in ms */
    struct pkt_flow_key key; /* 客户端方向五元组 / client-oriented tuple */
    uint32_t retrans_pkts;   /* 重传包数 / retransmitted packets */
    uint32_t ooo_pkts;       /* 乱序包数 / out-of-order packets */
    uint32_t zero_win_cnt;   /* 零窗口次数 / zero-window count */
    uint32_t interim_seq;  /* 中间话单序号；最终话单为最后序号 / interim sequence */
    uint32_t app_id;       /* 应用 ID，仅最终话单 / app ID, final only */
    uint32_t txn_count;    /* 协议话单数，仅最终话单 / protocol records, final only */
    uint32_t alert_count;  /* 告警数，仅最终话单 / alerts, final only */
    uint16_t ingress_port; /* 入接口 / ingress port */
    uint16_t tcp_flags;    /* TCP 标志集合 / OR of TCP flags */
    uint8_t end_reason;    /* enum flow_end_reason */
    uint8_t tcp_state;     /* enum flow_tcp_record_state */
    uint8_t is_final;      /* 1 为最终话单 / 1 for the final record */
    uint8_t counter_delta; /* 1 为本周期增量口径 / 1 for delta counters */
    uint8_t first_resp_valid; /* 首包时延有效 / first_resp_ms is valid */
    uint8_t rtt_valid; /* 位 0 客户端、位 1 服务端 RTT 有效 / bit0 client, bit1 server */
};

/* TSC 与墙钟纳秒的锚点，由 sink owner 提供。 / TSC-to-wall-nanosecond anchor supplied by the sink
 * owner. */
struct flow_clock {
    uint64_t tsc0;
    uint64_t ns0;
    uint64_t hz;
};

/* 话单出口：ready 为空表示总可接收；ready 返回 true 后紧接的 emit 必须成功。
 * Record sink: NULL ready means always ready; emit right after a true ready must succeed. */
struct flow_record_sink {
    bool (*ready)(void *arg);
    bool (*emit)(void *arg, const struct flow_session_record *record);
    void *arg;
};

struct dp_reclaim_queue;
struct flow_worker;

/* 各 Worker 在同一 NUMA 内独占其容量份额。 / Each worker owns its NUMA capacity share. */
struct flow_worker_params {
    uint64_t tsc_hz;
    uint32_t capacity;
    uint32_t source_buckets;
    uint32_t source_rate;
    uint32_t source_burst;
    uint16_t tcp_timeout;
    uint16_t udp_timeout;
    uint16_t icmp_timeout;
    uint16_t other_timeout;
    uint16_t tcp_syn_timeout;   /* 半开/仅 SYN；0 取默认 / half-open; 0 uses default */
    uint16_t tcp_close_timeout; /* FIN/RST 后；0 取默认 / after FIN/RST; 0 uses default */
    uint32_t interim_interval; /* 中间话单周期秒；0 默认，DISABLED 关闭 / interim seconds */
    bool interim_delta;        /* 中间与最终话单输出增量 / delta counters for records */
    uint8_t instance_id;       /* session_id 实例号 0..3 / instance number */
    uint8_t lcore_index;       /* session_id lcore 序号 / lcore index */
    uint64_t boot_tsc;         /* 进程启动 TSC / process start TSC */
    struct flow_record_sink sink;
    /* 会话关闭提交后、生成最终话单前调用。业务状态与流表须由同一核拥有。
     * Runs after close commits, before the final record; caller must co-locate stage owners. */
    void (*close)(void *arg, struct dp_flow *flow, enum flow_end_reason reason);
    void *close_arg;
    int socket_id;
    struct dp_reclaim_queue *reclaim;
};

/* 只可由所属 Worker 读取，或停机后汇总。 / Read on the owner worker or after stopping. */
struct flow_worker_stats {
    uint64_t created;
    uint64_t expired;
    uint64_t evicted;
    uint64_t flushed;
    uint64_t not_created_full;
    uint64_t not_created_expired_busy;
    uint64_t rate_limited;
    uint64_t source_table_full;
    uint64_t invalid_key;
    uint64_t counter_saturated;
    uint64_t closed_fin;      /* FIN 关闭后释放 / released after FIN close */
    uint64_t closed_rst;      /* RST 关闭后释放 / released after RST */
    uint64_t final_records;   /* 已交付最终话单 / final records emitted */
    uint64_t final_dropped;   /* 无出口或停机时出口不可用 / final records lost */
    uint64_t interim_records; /* 已交付中间话单 / interim records emitted */
    uint64_t interim_dropped; /* 出口不可用而跳过的中间话单 / interim records skipped */
    uint64_t sink_deferred; /* 出口不可用而推迟的释放 / releases postponed by the sink */
    uint64_t session_id_borrowed; /* 本秒序号耗尽借用后续秒 / seconds borrowed for IDs */
    uint64_t half_open_evicted;   /* 半开优先淘汰 / half-open evictions */
    uint32_t active;
    uint32_t retired;
};

/* 冷路径；name 在进程内唯一，reclaim 是可选的专用队列。 / Cold path; unique name and
 * optional dedicated reclaim queue. */
struct flow_worker *flow_worker_create(const char *name, const struct flow_worker_params *params);
/* 调度已停止且级间引用已排空后使用。 / Call after scheduling stops and references drain. */
void flow_worker_flush(struct flow_worker *worker);
/* 仍有活跃或待回收会话时返回 false，不释放。 / Refuses to free active or retired flows. */
bool flow_worker_destroy(struct flow_worker *worker);
const struct flow_worker_stats *flow_worker_stats(const struct flow_worker *worker);
/* 只在归属核读取该 Worker 仍持有的会话。 */
bool flow_worker_origin_key(const struct flow_worker *worker, const struct dp_flow *flow,
                            struct pkt_flow_key *key);
/* 调用方持有该 Worker 的会话引用。 */
uint32_t flow_worker_index(const struct flow_worker *worker, const struct dp_flow *flow);

/* 输入为已解码五元组（网络字节序），输出在原位。 / Consume decoded tuples
 * (network byte order); write results in place. */
void flow_worker_process(struct flow_worker *worker, struct pkt_meta *const *metas,
                         const uint32_t *lengths, uint16_t count);
/* 带 TCP 头信息的逐包入口。 / Per-packet entry with TCP header data. */
void flow_worker_process_ex(struct flow_worker *worker, struct pkt_meta *const *metas,
                            const struct flow_packet *packets, uint16_t count);
void flow_worker_tick(struct flow_worker *worker, uint64_t now_tsc, uint32_t budget);
uint16_t flow_stage_process_state(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                  uint16_t count, uint8_t *next, uint64_t *created,
                                  uint8_t *tcp_states);

/* 规范键的方向为源端点是否排在后面；会话方向以观察到的首包为准。
 * Canonical direction means source sorts last; session direction uses the first packet. */
bool flow_key_normalize(const struct pkt_flow_key *key, struct pkt_flow_key *canonical,
                        uint8_t *direction);

/* 有界读取 mbuf 中的 TCP 头。 / Bounded read of the TCP header from the mbuf. */
bool flow_packet_from_mbuf(const struct rte_mbuf *mbuf, const struct pkt_meta *meta,
                           struct flow_packet *packet);

/* 编码为 DP_EVENT_SESSION 事件（头 + TLV），返回写入字节，失败返回 0。
 * Encode as a DP_EVENT_SESSION event (header + TLVs); returns bytes written or 0. */
size_t flow_record_encode(const struct flow_session_record *record, const struct flow_clock *clock,
                          uint16_t lcore_id, uint8_t *output, size_t capacity);

/* 阶段 ctx->user_data 指向所属 flow_worker。 / Stage context holds its owner flow_worker. */
extern const struct dp_stage flow_table_stage;

#endif
