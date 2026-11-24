#ifndef PROBE_FLOW_H
#define PROBE_FLOW_H

#include <stdbool.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include <rte_common.h>

#include "dp_common.h"

#define DP_FLOW_SIZE 256U
#define DP_FLOW_COUNTER48_MAX UINT64_C(0x0000ffffffffffff)
#define DP_SESSION_SEQUENCE_MAX UINT32_C(0x003fffff)
#define DP_FLOW_INFLIGHT_CLOSED UINT32_MAX
#define DP_FLOW_INFLIGHT_MAX (UINT32_MAX - 1U)

enum dp_flow_state {
    DP_FLOW_STATE_NEW = 0,
    DP_FLOW_STATE_ACTIVE,
    DP_FLOW_STATE_CLOSING,
};

#define DP_FLOW_F_PCAP (1U << 0)
#define DP_FLOW_F_ALERT (1U << 1)
#define DP_FLOW_F_LARGE (1U << 2)

struct dp_flow_cl0 {
    uint32_t hash_position; /* rte_hash 位置；单位：槽；flow 阶段写，下游经队列读取。 */
    uint8_t state; /* 生命周期状态；单位：枚举；flow 阶段写，下游经队列读取。 */
    uint8_t reserved0; /* 保留；单位：字节；不跨核解释。 */
    uint16_t flags;    /* 会话标志；单位：位；flow 阶段写，下游经队列读取。 */
    uint64_t first_tsc; /* 首包 TSC；单位：周期；flow 阶段写，下游经队列读取。 */
    uint64_t last_tsc; /* 末包 TSC；单位：周期；flow 阶段写，下游经队列读取。 */
    uint8_t packets[2][6]; /* 双向包数，低 48 位小端；单位：包；flow 阶段独占写。 */
    uint8_t bytes[2][6]; /* 双向字节数，低 48 位小端；单位：字节；flow 阶段独占写。 */
    _Atomic uint32_t inflight; /* 在途报文数，CLOSED 为关闭哨兵；多阶段原子读写。 */
    uint32_t interim_seq; /* 中间话单序号；单位：条；flow 阶段写，下游经队列读取。 */
    uint64_t session_id; /* 会话标识；无单位；flow 阶段写，下游经队列读取。 */
};

struct dp_flow_cl1 {
    uint32_t tcp_seq[2]; /* 双向 TCP 序号；单位：字节序号；reasm 阶段独占写。 */
    uint32_t tcp_ack[2]; /* 双向 TCP 确认号；单位：字节序号；reasm 阶段独占写。 */
    uint16_t tcp_window[2];   /* 双向通告窗口；单位：字节；reasm 阶段独占写。 */
    uint16_t retransmits[2];  /* 双向重传计数；单位：包；reasm 阶段独占写。 */
    uint16_t out_of_order[2]; /* 双向乱序计数；单位：包；reasm 阶段独占写。 */
    uint16_t zero_window[2];  /* 双向零窗口计数；单位：次；reasm 阶段独占写。 */
    uint64_t rtt_tsc[2];      /* 双向 RTT；单位：TSC 周期；reasm 阶段独占写。 */
    void *reassembly_handle; /* 重组缓存句柄；reasm 阶段拥有，下游仅经队列读取。 */
    uint8_t reserved[8];     /* 扩展字段；单位：字节；不跨核解释。 */
};

struct dp_flow_cl2 {
    uint32_t app_id; /* 应用协议 ID；单位：枚举；app/parse 阶段独占写。 */
    uint32_t recognition_state; /* 识别状态；单位：枚举；app/parse 阶段独占写。 */
    void *parser_state;   /* 解析器状态句柄；app/parse 阶段拥有，下游只读。 */
    uint32_t txn_seq;     /* 协议事务序号；单位：条；app/parse 阶段独占写。 */
    uint32_t reserved0;   /* 保留；单位：字节；不跨核解释。 */
    void *file_handle;    /* 文件还原句柄；app/parse 阶段拥有，下游只读。 */
    uint8_t reserved[32]; /* 扩展字段；单位：字节；不跨核解释。 */
};

struct dp_flow_cl3 {
    void *detect_state;    /* 检测状态句柄；detect 阶段拥有，下游只读。 */
    void *flowbits_handle; /* flowbits 句柄；detect 阶段拥有，下游只读。 */
    uint32_t alert_count;  /* 告警数；单位：条；detect 阶段独占写。 */
    uint32_t pcap_policy_flags; /* PCAP 策略标志；单位：位；detect 阶段写，输出阶段只读。 */
    uint8_t reserved[40]; /* 扩展字段；单位：字节；不跨核解释。 */
};

struct dp_flow {
    struct dp_flow_cl0 cl0;
    struct dp_flow_cl1 cl1;
    struct dp_flow_cl2 cl2;
    struct dp_flow_cl3 cl3;
} __rte_cache_aligned;

_Static_assert(sizeof(struct dp_flow_cl0) == DP_LAYOUT_LINE,
               "flow CL0 must occupy one layout line");
_Static_assert(sizeof(struct dp_flow_cl1) == DP_LAYOUT_LINE,
               "flow CL1 must occupy one layout line");
_Static_assert(sizeof(struct dp_flow_cl2) == DP_LAYOUT_LINE,
               "flow CL2 must occupy one layout line");
_Static_assert(sizeof(struct dp_flow_cl3) == DP_LAYOUT_LINE,
               "flow CL3 must occupy one layout line");
_Static_assert(offsetof(struct dp_flow, cl0) == 0U, "flow CL0 offset");
_Static_assert(offsetof(struct dp_flow, cl1) == DP_LAYOUT_LINE, "flow CL1 offset");
_Static_assert(offsetof(struct dp_flow, cl2) == 2U * DP_LAYOUT_LINE, "flow CL2 offset");
_Static_assert(offsetof(struct dp_flow, cl3) == 3U * DP_LAYOUT_LINE, "flow CL3 offset");
_Static_assert(_Alignof(struct dp_flow) == RTE_CACHE_LINE_SIZE,
               "flow alignment must match the DPDK cache-line size");
_Static_assert(sizeof(struct dp_flow) == DP_FLOW_SIZE, "flow must be 256 bytes");

struct dp_session_id_fields {
    uint32_t startup_seconds;
    uint8_t instance_id;
    uint8_t lcore_id;
    uint32_t sequence;
};

struct dp_session_id_generator {
    uint32_t current_second;
    uint32_t next_sequence;
    uint8_t instance_id;
    uint8_t lcore_id;
    bool initialized;
};

void dp_flow_init(struct dp_flow *flow, uint32_t hash_position, uint64_t session_id);
bool dp_flow_inflight_acquire(struct dp_flow *flow);
bool dp_flow_inflight_release(struct dp_flow *flow);
bool dp_flow_try_release(struct dp_flow *flow);
bool dp_flow_can_release(const struct dp_flow *flow);
uint32_t dp_flow_inflight_count(const struct dp_flow *flow);
uint64_t dp_flow_counter48_load(const uint8_t value[6]);
bool dp_flow_counter48_add(uint8_t value[6], uint64_t amount);
bool dp_session_id_encode(const struct dp_session_id_fields *fields, uint64_t *session_id);
bool dp_session_id_decode(uint64_t session_id, struct dp_session_id_fields *fields);
bool dp_session_id_generator_next(struct dp_session_id_generator *generator,
                                  uint32_t startup_seconds, uint64_t *session_id);

#endif
