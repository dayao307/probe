#ifndef PROBE_DP_PORT_H
#define PROBE_DP_PORT_H

/*
 * T20 端口接入（DP-IN）：能力探测、对称 RSS、双口相同 RETA、Jumbo 与多段 mbuf。
 * 规划函数 dp_port_plan_build 为纯计算，便于在没有网卡的 CI 中单测。
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct rte_mempool;

#define DP_PORT_RSS_KEY_MAX 64U
#define DP_PORT_RETA_MAX 512U
#define DP_PORT_TX_QUEUES 1U
#define DP_PORT_TX_DESC 64U
#define DP_PORT_L2_OVERHEAD 18U
#define DP_PORT_ERR_MAX 160U

/* 能力缺失时的软件后备标志。 */
#define DP_PORT_FB_SW_RSS (1U << 0)
#define DP_PORT_FB_SW_TIMESTAMP (1U << 1)
#define DP_PORT_FB_MTU_CLAMPED (1U << 2)
#define DP_PORT_FB_NO_SCATTER (1U << 3)
#define DP_PORT_FB_DESC_CLAMPED (1U << 4)
#define DP_PORT_FB_NO_SYM_FLOW (1U << 5)
#define DP_PORT_FB_RSS_HF_PARTIAL (1U << 6)

struct dp_port_caps {
    uint16_t max_rx_queues;
    uint16_t max_tx_queues;
    uint16_t rx_desc_max;
    uint16_t rx_desc_min;
    uint16_t reta_size;
    uint8_t hash_key_size;
    uint16_t max_mtu;
    uint32_t max_rx_pktlen;
    uint32_t rss_algo_capa;
    uint64_t flow_type_rss_offloads;
    uint64_t rx_offload_capa;
};

struct dp_port_request {
    uint16_t rx_queues;
    uint16_t rx_desc;
    uint16_t mtu;
    /* 单个 mbuf 可用数据区（data_room - headroom）。 */
    uint16_t mbuf_data_len;
};

struct dp_port_plan {
    uint16_t rx_queues;
    uint16_t tx_queues;
    uint16_t rx_desc;
    uint16_t tx_desc;
    uint16_t mtu;
    bool rss_enabled;
    bool scatter;
    uint8_t rss_key_len;
    /* 0 = PMD 默认（hns3 等为 Toeplitz），1 = 显式 Toeplitz。 */
    uint8_t rss_func;
    uint16_t reta_size;
    uint32_t fallbacks;
    uint64_t rss_hf;
    uint64_t rx_offloads;
    uint8_t rss_key[DP_PORT_RSS_KEY_MAX];
};

struct dp_port_info {
    uint16_t port_id;
    int socket_id;
    char driver[32];
    struct dp_port_caps caps;
    struct dp_port_plan plan;
};

struct dp_port_counters {
    uint64_t ipackets;
    uint64_t ibytes;
    uint64_t imissed;
    uint64_t ierrors;
    uint64_t rx_nombuf;
};

/* 端口链路状态及速率（0 表示不可用） / Link state and speed (0 if unavailable). */
struct dp_port_link {
    bool up;
    uint32_t speed_mbps;
};

/* RX 核采样，管理核读结果 / RX owner samples; management reads the result. */
struct dp_port_rx_monitor {
    const _Atomic uint64_t *request;
    const struct dp_port_info *ports;
    uint64_t seen;
    _Atomic uint64_t result;
};

void dp_port_rx_monitor_sample(struct dp_port_rx_monitor *monitor, uint64_t request,
                               uint16_t port_count, uint16_t queue_id);

/* 每轮只读请求序号，设备查询按请求执行 / Poll the request each round; query only on change. */
static inline void dp_port_rx_monitor_poll(struct dp_port_rx_monitor *monitor, uint16_t port_count,
                                           uint16_t queue_id)
{
    if (monitor->request != NULL) {
        uint64_t request = atomic_load_explicit(monitor->request, memory_order_acquire);

        if (request != monitor->seen) {
            dp_port_rx_monitor_sample(monitor, request, port_count, queue_id);
        }
    }
}

/* 对称 Toeplitz 密钥：0x6d5a 重复，使 (src,dst) 与 (dst,src) 得到相同哈希。 */
void dp_port_rss_key_fill(uint8_t *key, uint8_t length);
/* RETA 第 i 项指向队列 i % queues；两口用同一函数保证 RETA 完全相同。 */
int dp_port_reta_fill(uint16_t *reta, uint16_t size, uint16_t queues);
int dp_port_plan_build(const struct dp_port_caps *caps, const struct dp_port_request *request,
                       struct dp_port_plan *plan, char *error, uint32_t capacity);
/* 读取能力 → 规划 → 配置并启动端口（只收不发，开启混杂模式）。 */
int dp_port_setup(uint16_t port_id, const struct dp_port_request *request, struct rte_mempool *pool,
                  struct dp_port_info *info, char *error, uint32_t capacity);
/* 读回两个端口的 RETA 并逐项比较；均未启用 RSS 时视为一致。 */
int dp_port_reta_equal(const struct dp_port_info *a, const struct dp_port_info *b, bool *equal);
int dp_port_read_counters(uint16_t port_id, struct dp_port_counters *counters);
/* 管理线程查询链路，不等待协商 / Management-thread query without waiting for negotiation. */
int dp_port_read_link(uint16_t port_id, struct dp_port_link *link);
void dp_port_shutdown(uint16_t port_id);

#endif
