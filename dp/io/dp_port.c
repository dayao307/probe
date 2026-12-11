#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_port.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <rte_ethdev.h>
#include <rte_flow.h>
#include <rte_mempool.h>

#define DP_PORT_WANTED_RSS_HF (RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP)
#define DP_PORT_RETA_GROUPS (DP_PORT_RETA_MAX / RTE_ETH_RETA_GROUP_SIZE)

static int port_fail(char *error, uint32_t capacity, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static int port_fail(char *error, uint32_t capacity, const char *format, ...)
{
    if (error != NULL && capacity > 0U) {
        va_list list;

        va_start(list, format);
        (void)vsnprintf(error, capacity, format, list);
        va_end(list);
    }
    return -1;
}

void dp_port_rss_key_fill(uint8_t *key, uint8_t length)
{
    uint8_t i;

    if (key == NULL) {
        return;
    }
    for (i = 0U; i < length && i < DP_PORT_RSS_KEY_MAX; i++) {
        key[i] = (i & 1U) == 0U ? 0x6dU : 0x5aU;
    }
}

int dp_port_reta_fill(uint16_t *reta, uint16_t size, uint16_t queues)
{
    uint16_t i;

    if (reta == NULL || size == 0U || size > DP_PORT_RETA_MAX || queues == 0U) {
        return -1;
    }
    for (i = 0U; i < size; i++) {
        reta[i] = (uint16_t)(i % queues);
    }
    return 0;
}

int dp_port_plan_build(const struct dp_port_caps *caps, const struct dp_port_request *request,
                       struct dp_port_plan *plan, char *error, uint32_t capacity)
{
    uint64_t rss_hf;
    uint32_t frame;

    if (caps == NULL || request == NULL || plan == NULL) {
        return port_fail(error, capacity, "参数无效");
    }
    memset(plan, 0, sizeof(*plan));
    if (request->rx_queues == 0U || request->rx_queues > caps->max_rx_queues) {
        return port_fail(error, capacity, "RX 队列数 %u 超出网卡上限 %u", request->rx_queues,
                         caps->max_rx_queues);
    }
    if (caps->max_tx_queues < DP_PORT_TX_QUEUES) {
        return port_fail(error, capacity, "网卡不提供 TX 占位队列");
    }
    if (request->mtu < RTE_ETHER_MIN_MTU || request->mbuf_data_len == 0U) {
        return port_fail(error, capacity, "MTU 或 mbuf 数据区无效");
    }
    plan->rx_queues = request->rx_queues;
    plan->tx_queues = DP_PORT_TX_QUEUES;
    plan->tx_desc = DP_PORT_TX_DESC;

    plan->rx_desc = request->rx_desc;
    if (caps->rx_desc_max != 0U && plan->rx_desc > caps->rx_desc_max) {
        plan->rx_desc = caps->rx_desc_max;
        plan->fallbacks |= DP_PORT_FB_DESC_CLAMPED;
    }
    if (plan->rx_desc < caps->rx_desc_min) {
        plan->rx_desc = caps->rx_desc_min;
        plan->fallbacks |= DP_PORT_FB_DESC_CLAMPED;
    }

    rss_hf = DP_PORT_WANTED_RSS_HF & caps->flow_type_rss_offloads;
    if (caps->reta_size != 0U && caps->reta_size <= DP_PORT_RETA_MAX && caps->hash_key_size != 0U &&
        caps->hash_key_size <= DP_PORT_RSS_KEY_MAX && rss_hf != 0U) {
        plan->rss_enabled = true;
        plan->rss_hf = rss_hf;
        plan->reta_size = caps->reta_size;
        plan->rss_key_len = caps->hash_key_size;
        plan->rss_func =
            (caps->rss_algo_capa & RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ)) != 0U ? 1U : 0U;
        dp_port_rss_key_fill(plan->rss_key, plan->rss_key_len);
        if ((rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_TCP) == 0U ||
            (rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_UDP) == 0U) {
            plan->fallbacks |= DP_PORT_FB_RSS_HF_PARTIAL;
        }
    } else {
        /* 无硬件 RSS：单队列直收，多核分发由 pipeline2 软件对称哈希承担。 */
        if (request->rx_queues > 1U) {
            return port_fail(error, capacity,
                             "网卡不支持 RSS，无法分配 %u 个 RX 队列；请改用 pipeline2 软件分发",
                             request->rx_queues);
        }
        plan->fallbacks |= DP_PORT_FB_SW_RSS;
    }

    plan->mtu = request->mtu;
    if (caps->max_mtu != 0U && plan->mtu > caps->max_mtu) {
        plan->mtu = caps->max_mtu;
        plan->fallbacks |= DP_PORT_FB_MTU_CLAMPED;
    }
    frame = (uint32_t)plan->mtu + DP_PORT_L2_OVERHEAD;
    if (caps->max_rx_pktlen != 0U && frame > caps->max_rx_pktlen) {
        if (caps->max_rx_pktlen <= DP_PORT_L2_OVERHEAD + RTE_ETHER_MIN_MTU) {
            return port_fail(error, capacity, "网卡最大帧长 %u 过小", caps->max_rx_pktlen);
        }
        plan->mtu = (uint16_t)(caps->max_rx_pktlen - DP_PORT_L2_OVERHEAD);
        plan->fallbacks |= DP_PORT_FB_MTU_CLAMPED;
        frame = caps->max_rx_pktlen;
    }
    if (frame > request->mbuf_data_len) {
        if ((caps->rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER) != 0U) {
            plan->scatter = true;
            plan->rx_offloads |= RTE_ETH_RX_OFFLOAD_SCATTER;
        } else {
            /* PMD 不声明 SCATTER：超长帧是否成链由 PMD 决定（net_pcap 自行成链）。 */
            plan->fallbacks |= DP_PORT_FB_NO_SCATTER;
        }
    }
    if ((caps->rx_offload_capa & RTE_ETH_RX_OFFLOAD_TIMESTAMP) == 0U) {
        plan->fallbacks |= DP_PORT_FB_SW_TIMESTAMP;
    }
    return 0;
}

static void caps_from_info(const struct rte_eth_dev_info *dev, struct dp_port_caps *caps)
{
    memset(caps, 0, sizeof(*caps));
    caps->max_rx_queues = dev->max_rx_queues;
    caps->max_tx_queues = dev->max_tx_queues;
    caps->rx_desc_max = dev->rx_desc_lim.nb_max;
    caps->rx_desc_min = dev->rx_desc_lim.nb_min;
    caps->reta_size = dev->reta_size;
    caps->hash_key_size = dev->hash_key_size;
    caps->max_mtu = dev->max_mtu;
    caps->max_rx_pktlen = dev->max_rx_pktlen;
    caps->rss_algo_capa = dev->rss_algo_capa;
    caps->flow_type_rss_offloads = dev->flow_type_rss_offloads;
    caps->rx_offload_capa = dev->rx_offload_capa;
}

static int reta_program(uint16_t port_id, const struct dp_port_plan *plan)
{
    struct rte_eth_rss_reta_entry64 conf[DP_PORT_RETA_GROUPS];
    uint16_t reta[DP_PORT_RETA_MAX];
    uint16_t i;

    if (dp_port_reta_fill(reta, plan->reta_size, plan->rx_queues) != 0) {
        return -1;
    }
    memset(conf, 0, sizeof(conf));
    for (i = 0U; i < plan->reta_size; i++) {
        uint16_t group = (uint16_t)(i / RTE_ETH_RETA_GROUP_SIZE);
        uint16_t slot = (uint16_t)(i % RTE_ETH_RETA_GROUP_SIZE);

        conf[group].mask |= UINT64_C(1) << slot;
        conf[group].reta[slot] = reta[i];
    }
    return rte_eth_dev_rss_reta_update(port_id, conf, plan->reta_size);
}

/* 探测 rte_flow 是否接受对称 Toeplitz RSS 动作；只做 validate，不下发规则。 */
static bool probe_symmetric_flow(uint16_t port_id, const struct dp_port_plan *plan)
{
    struct rte_flow_attr attr = {.ingress = 1};
    struct rte_flow_item pattern[] = {
        {.type = RTE_FLOW_ITEM_TYPE_ETH},
        {.type = RTE_FLOW_ITEM_TYPE_IPV4},
        {.type = RTE_FLOW_ITEM_TYPE_TCP},
        {.type = RTE_FLOW_ITEM_TYPE_END},
    };
    uint16_t queues[DP_PORT_RETA_MAX];
    struct rte_flow_action_rss rss;
    struct rte_flow_action actions[2];
    struct rte_flow_error flow_error;
    uint16_t i;

    for (i = 0U; i < plan->rx_queues && i < DP_PORT_RETA_MAX; i++) {
        queues[i] = i;
    }
    memset(&rss, 0, sizeof(rss));
    rss.func = RTE_ETH_HASH_FUNCTION_SYMMETRIC_TOEPLITZ;
    rss.types = RTE_ETH_RSS_NONFRAG_IPV4_TCP;
    rss.queue_num = plan->rx_queues;
    rss.queue = queues;
    memset(actions, 0, sizeof(actions));
    actions[0].type = RTE_FLOW_ACTION_TYPE_RSS;
    actions[0].conf = &rss;
    actions[1].type = RTE_FLOW_ACTION_TYPE_END;
    return rte_flow_validate(port_id, &attr, pattern, actions, &flow_error) == 0;
}

int dp_port_setup(uint16_t port_id, const struct dp_port_request *request, struct rte_mempool *pool,
                  struct dp_port_info *info, char *error, uint32_t capacity)
{
    struct rte_eth_dev_info dev;
    struct rte_eth_conf conf;
    struct rte_eth_rxconf rxconf;
    uint16_t rx_desc;
    uint16_t tx_desc;
    uint16_t q;
    int rc;

    if (request == NULL || pool == NULL || info == NULL || !rte_eth_dev_is_valid_port(port_id)) {
        return port_fail(error, capacity, "端口 %u 参数无效", port_id);
    }
    memset(info, 0, sizeof(*info));
    info->port_id = port_id;
    rc = rte_eth_dev_info_get(port_id, &dev);
    if (rc != 0) {
        return port_fail(error, capacity, "端口 %u 读取能力失败: %d", port_id, rc);
    }
    (void)snprintf(info->driver, sizeof(info->driver), "%s",
                   dev.driver_name != NULL ? dev.driver_name : "unknown");
    info->socket_id = rte_eth_dev_socket_id(port_id);
    caps_from_info(&dev, &info->caps);
    if (dp_port_plan_build(&info->caps, request, &info->plan, error, capacity) != 0) {
        return -1;
    }

    memset(&conf, 0, sizeof(conf));
    conf.rxmode.mtu = info->plan.mtu;
    conf.rxmode.offloads = info->plan.rx_offloads;
    if (info->plan.rss_enabled) {
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        conf.rx_adv_conf.rss_conf.rss_key = info->plan.rss_key;
        conf.rx_adv_conf.rss_conf.rss_key_len = info->plan.rss_key_len;
        conf.rx_adv_conf.rss_conf.rss_hf = info->plan.rss_hf;
        conf.rx_adv_conf.rss_conf.algorithm = info->plan.rss_func != 0U
                                                  ? RTE_ETH_HASH_FUNCTION_TOEPLITZ
                                                  : RTE_ETH_HASH_FUNCTION_DEFAULT;
    }
    rc = rte_eth_dev_configure(port_id, info->plan.rx_queues, info->plan.tx_queues, &conf);
    if (rc != 0) {
        return port_fail(error, capacity, "端口 %u 配置失败: %d", port_id, rc);
    }
    rx_desc = info->plan.rx_desc;
    tx_desc = info->plan.tx_desc;
    rc = rte_eth_dev_adjust_nb_rx_tx_desc(port_id, &rx_desc, &tx_desc);
    if (rc != 0) {
        return port_fail(error, capacity, "端口 %u 描述符调整失败: %d", port_id, rc);
    }
    if (rx_desc != info->plan.rx_desc) {
        info->plan.rx_desc = rx_desc;
        info->plan.fallbacks |= DP_PORT_FB_DESC_CLAMPED;
    }
    info->plan.tx_desc = tx_desc;
    rxconf = dev.default_rxconf;
    rxconf.offloads = conf.rxmode.offloads;
    for (q = 0U; q < info->plan.rx_queues; q++) {
        rc = rte_eth_rx_queue_setup(port_id, q, rx_desc, (unsigned int)rte_socket_id(), &rxconf,
                                    pool);
        if (rc != 0) {
            return port_fail(error, capacity, "端口 %u RX 队列 %u 初始化失败: %d", port_id, q, rc);
        }
    }
    /* 旁路探针只收不发：TX 队列只作为部分 PMD 启动所需的占位。 */
    rc = rte_eth_tx_queue_setup(port_id, 0U, tx_desc, (unsigned int)rte_socket_id(), NULL);
    if (rc != 0) {
        return port_fail(error, capacity, "端口 %u TX 占位队列初始化失败: %d", port_id, rc);
    }
    rc = rte_eth_dev_start(port_id);
    if (rc != 0) {
        return port_fail(error, capacity, "端口 %u 启动失败: %d", port_id, rc);
    }
    if (info->plan.rss_enabled) {
        rc = reta_program(port_id, &info->plan);
        if (rc != 0) {
            return port_fail(error, capacity, "端口 %u RETA 下发失败: %d", port_id, rc);
        }
        if (!probe_symmetric_flow(port_id, &info->plan)) {
            info->plan.fallbacks |= DP_PORT_FB_NO_SYM_FLOW;
        }
    } else {
        info->plan.fallbacks |= DP_PORT_FB_NO_SYM_FLOW;
    }
    rc = rte_eth_promiscuous_enable(port_id);
    if (rc != 0 && rc != -ENOTSUP) {
        return port_fail(error, capacity, "端口 %u 开启混杂模式失败: %d", port_id, rc);
    }
    return 0;
}

static int reta_query(const struct dp_port_info *info, uint16_t *reta)
{
    struct rte_eth_rss_reta_entry64 conf[DP_PORT_RETA_GROUPS];
    uint16_t i;
    int rc;

    memset(conf, 0, sizeof(conf));
    for (i = 0U; i < info->plan.reta_size; i++) {
        conf[i / RTE_ETH_RETA_GROUP_SIZE].mask |= UINT64_C(1) << (i % RTE_ETH_RETA_GROUP_SIZE);
    }
    rc = rte_eth_dev_rss_reta_query(info->port_id, conf, info->plan.reta_size);
    if (rc != 0) {
        return rc;
    }
    for (i = 0U; i < info->plan.reta_size; i++) {
        reta[i] = conf[i / RTE_ETH_RETA_GROUP_SIZE].reta[i % RTE_ETH_RETA_GROUP_SIZE];
    }
    return 0;
}

int dp_port_reta_equal(const struct dp_port_info *a, const struct dp_port_info *b, bool *equal)
{
    uint16_t reta_a[DP_PORT_RETA_MAX];
    uint16_t reta_b[DP_PORT_RETA_MAX];
    uint8_t key_a[DP_PORT_RSS_KEY_MAX];
    uint8_t key_b[DP_PORT_RSS_KEY_MAX];
    struct rte_eth_rss_conf rss_a;
    struct rte_eth_rss_conf rss_b;

    if (a == NULL || b == NULL || equal == NULL) {
        return -1;
    }
    *equal = false;
    if (!a->plan.rss_enabled && !b->plan.rss_enabled) {
        *equal = true;
        return 0;
    }
    if (a->plan.rss_enabled != b->plan.rss_enabled || a->plan.reta_size != b->plan.reta_size ||
        a->plan.rss_key_len != b->plan.rss_key_len || a->plan.rx_queues != b->plan.rx_queues) {
        return 0;
    }
    if (reta_query(a, reta_a) != 0 || reta_query(b, reta_b) != 0) {
        return -1;
    }
    memset(&rss_a, 0, sizeof(rss_a));
    memset(&rss_b, 0, sizeof(rss_b));
    rss_a.rss_key = key_a;
    rss_a.rss_key_len = a->plan.rss_key_len;
    rss_b.rss_key = key_b;
    rss_b.rss_key_len = b->plan.rss_key_len;
    if (rte_eth_dev_rss_hash_conf_get(a->port_id, &rss_a) != 0 ||
        rte_eth_dev_rss_hash_conf_get(b->port_id, &rss_b) != 0) {
        return -1;
    }
    *equal = memcmp(reta_a, reta_b, a->plan.reta_size * sizeof(reta_a[0])) == 0 &&
             memcmp(key_a, key_b, a->plan.rss_key_len) == 0;
    return 0;
}

int dp_port_read_counters(uint16_t port_id, struct dp_port_counters *counters)
{
    struct rte_eth_stats stats;

    if (counters == NULL || rte_eth_stats_get(port_id, &stats) != 0) {
        return -1;
    }
    counters->ipackets = stats.ipackets;
    counters->ibytes = stats.ibytes;
    counters->imissed = stats.imissed;
    counters->ierrors = stats.ierrors;
    counters->rx_nombuf = stats.rx_nombuf;
    return 0;
}

int dp_port_read_link(uint16_t port_id, struct dp_port_link *link)
{
    struct rte_eth_link eth_link;

    if (link == NULL || rte_eth_link_get_nowait(port_id, &eth_link) != 0) {
        return -1;
    }
    link->up = eth_link.link_status == RTE_ETH_LINK_UP;
    link->speed_mbps =
        link->up && eth_link.link_speed != RTE_ETH_SPEED_NUM_UNKNOWN ? eth_link.link_speed : 0U;
    return 0;
}

void dp_port_rx_monitor_sample(struct dp_port_rx_monitor *monitor, uint64_t request,
                               uint16_t port_count, uint16_t queue_id)
{
    uint64_t backlogged = 0U;
    uint16_t i;

    for (i = 0U; i < port_count; i++) {
        const struct dp_port_info *port = &monitor->ports[i];
        int count = rte_eth_rx_queue_count(port->port_id, queue_id);

        if (count > 0 && (uint64_t)count * 4U >= (uint32_t)port->plan.rx_desc * 3U) {
            backlogged = 1U;
            break;
        }
    }
    monitor->seen = request;
    atomic_store_explicit(&monitor->result, request | backlogged, memory_order_release);
}

void dp_port_shutdown(uint16_t port_id)
{
    if (rte_eth_dev_is_valid_port(port_id)) {
        (void)rte_eth_dev_stop(port_id);
        (void)rte_eth_dev_close(port_id);
    }
}
