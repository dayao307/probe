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

/*************************************************************
 function name    : port_fail
 function         : 按 printf 格式把错误信息写入调用方缓冲区并返回 -1
                    Format an error message printf-style into the caller buffer and return -1
 author           : devin_ai
 input parameters : capacity - error 缓冲区大小 / size of the error buffer
                    format - printf 格式串及可变参数 / printf format string and variadic args
 output parameters: error - 错误描述缓冲区，为 NULL 或 capacity 为 0 时不写 / error buffer,
                      untouched when NULL or capacity is 0
 return value     : -1 - 固定返回失败，便于 return port_fail(...) / always -1 so callers can return
                      port_fail(...)
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : dp_port_rss_key_fill
 function         : 用 0x6d5a 重复模式填充对称 Toeplitz RSS 密钥，最多写 DP_PORT_RSS_KEY_MAX 字节
                    Fill a symmetric Toeplitz RSS key with repeating 0x6d5a, writing at most
                    DP_PORT_RSS_KEY_MAX bytes
 author           : devin_ai
 input parameters : length - 密钥字节数 / key length in bytes
 output parameters: key - 密钥缓冲区；为 NULL 时直接返回 / key buffer; returns immediately when NULL
 return value     : none / 无
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void dp_port_rss_key_fill(uint8_t *key, uint8_t length)
{
    uint8_t i;

    if (key == NULL) {
        return;
    }
    for (i = 0U; i < length && i < DP_PORT_RSS_KEY_MAX; i++) {
        /* 16 位周期密钥使源/目的互换后 Toeplitz 哈希不变 */
        /* A 16-bit periodic key keeps the Toeplitz hash unchanged when src/dst swap */
        key[i] = (i & 1U) == 0U ? 0x6dU : 0x5aU;
    }
}

/*************************************************************
 function name    : dp_port_reta_fill
 function         : 按 reta[i] = i % queues 轮转填充 RETA 表
                    Fill the RETA table round-robin as reta[i] = i % queues
 author           : devin_ai
 input parameters : size - RETA 项数（1..DP_PORT_RETA_MAX）/ number of RETA entries
                      (1..DP_PORT_RETA_MAX)
                    queues - RX 队列数（非 0）/ number of RX queues (non-zero)
 output parameters: reta - 输出的 RETA 数组，至少 size 项 / output RETA array of at least size
                      entries
 return value     : 0 - 成功 / success
                    -1 - reta 为 NULL、size 越界或 queues 为 0 / reta NULL, size out of range or
                      queues zero
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : dp_port_plan_build
 function         : 校验请求并按网卡能力收敛队列、描述符、RSS、MTU、SCATTER，降级记录到
                    plan->fallbacks
                    Validate the request and fit queues, descriptors, RSS, MTU and scatter to NIC
                    caps, recording downgrades in plan->fallbacks
 author           : devin_ai
 input parameters : caps - 网卡能力 / NIC capabilities
                    request - 期望的队列数、描述符数、MTU 与 mbuf 数据区长度 / requested queues,
                      descriptors, MTU and mbuf data length
                    capacity - error 缓冲区大小 / size of the error buffer
 output parameters: plan - 输出的端口规划（入口处清零）/ output port plan (zeroed on entry)
                    error - 失败时写入的错误描述，可为 NULL / error text on failure, may be NULL
 return value     : 0 - 成功 / success
                    -1 - 参数无效、队列超限、无 TX 队列、MTU 无效、无 RSS 却请求多队列或最大帧长过小
                      / invalid args, too many queues, no TX queue, bad MTU, multi-queue without
                      RSS, or max frame too small
 Note             : 纯计算不访问硬件；失败时 plan 可能已部分填充
                    Pure computation without hardware access; plan may be partially filled on
                      failure
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

    /* RETA/key 尺寸在本地上限内且至少支持一种期望 hash 类型才启用硬件 RSS */
    /* Enable HW RSS only if RETA/key fit limits and a wanted hash type exists */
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
    /* 帧长 = MTU + L2 开销，超过 max_rx_pktlen 时反推收敛 MTU */
    /* Frame = MTU + L2 overhead; shrink MTU when it exceeds max_rx_pktlen */
    frame = (uint32_t)plan->mtu + DP_PORT_L2_OVERHEAD;
    if (caps->max_rx_pktlen != 0U && frame > caps->max_rx_pktlen) {
        if (caps->max_rx_pktlen <= DP_PORT_L2_OVERHEAD + RTE_ETHER_MIN_MTU) {
            return port_fail(error, capacity, "网卡最大帧长 %u 过小", caps->max_rx_pktlen);
        }
        plan->mtu = (uint16_t)(caps->max_rx_pktlen - DP_PORT_L2_OVERHEAD);
        plan->fallbacks |= DP_PORT_FB_MTU_CLAMPED;
        frame = caps->max_rx_pktlen;
    }
    /* 单个 mbuf 放不下整帧时需要多段接收 / A frame larger than one mbuf needs multi-segment RX */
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

/*************************************************************
 function name    : caps_from_info
 function         : 把 DPDK rte_eth_dev_info 中规划所需字段拷贝到 dp_port_caps
                    Copy the fields needed for planning from DPDK rte_eth_dev_info into dp_port_caps
 author           : devin_ai
 input parameters : dev - DPDK 设备信息 / DPDK device info
 output parameters: caps - 输出的能力结构（先清零）/ output caps (zeroed first)
 return value     : none / 无
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : reta_program
 function         : 按规划生成轮转 RETA 并通过 rte_eth_dev_rss_reta_update 写入端口
                    Build the round-robin RETA from the plan and write it to the port via
                    rte_eth_dev_rss_reta_update
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
                    plan - 端口规划（reta_size、rx_queues）/ port plan (reta_size, rx_queues)
 output parameters: none / 无
 return value     : 0 - 成功 / success
                    -1 - RETA 生成失败 / RETA fill failed
                    其他负值 - rte_eth_dev_rss_reta_update 错误码 / other negative - error from
                      rte_eth_dev_rss_reta_update
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

        /* DPDK RETA 按 64 项分组，mask 位标记本组需更新的槽位 */
        /* DPDK RETA is grouped by 64 entries; mask bits select slots to update */
        conf[group].mask |= UINT64_C(1) << slot;
        conf[group].reta[slot] = reta[i];
    }
    return rte_eth_dev_rss_reta_update(port_id, conf, plan->reta_size);
}

/*************************************************************
 function name    : probe_symmetric_flow
 function         : 用 ETH/IPV4/TCP 模式和覆盖全部 RX 队列的 SYMMETRIC_TOEPLITZ RSS 动作调用
                    rte_flow_validate 探测能力
                    Probe support by rte_flow_validate with an ETH/IPV4/TCP pattern and a
                    SYMMETRIC_TOEPLITZ RSS action over all RX queues
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
                    plan - 端口规划（rx_queues）/ port plan (rx_queues)
 output parameters: none / 无
 return value     : true - PMD 接受该规则 / PMD accepts the rule
                    false - 不支持 / not supported
 Note             : 只校验不创建规则，无副作用 / validate only, no rule is created
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : dp_port_setup
 function         : 读取端口能力并规划，配置端口与 RX/TX 队列，启动后下发 RETA、探测对称 flow 并开启
                    混杂模式
                    Read caps and plan, configure the port and RX/TX queues, then after start
                    program RETA, probe symmetric flow and enable promiscuous mode
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
                    request - 端口配置请求 / port configuration request
                    pool - RX 队列使用的 mbuf 内存池 / mbuf pool for RX queues
                    capacity - error 缓冲区大小 / size of the error buffer
 output parameters: info - 端口信息（驱动名、socket、能力、最终规划含降级位）/ port info (driver,
                      socket, caps, final plan with fallbacks)
                    error - 失败时写入的错误描述，可为 NULL / error text on failure, may be NULL
 return value     : 0 - 成功 / success
                    -1 - 参数无效或任一配置步骤失败 / invalid arguments or any setup step failed
 Note             : 初始化阶段调用；失败时不回滚，端口可能已配置或已启动；混杂模式 -ENOTSUP 视为成功
                    Init-time only; no rollback on failure, port may be configured or started;
                      promiscuous -ENOTSUP is tolerated
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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
    /* PMD 可能按对齐/上下限调整描述符数，RX 变化时记 DESC_CLAMPED */
    /* PMD may round descriptor counts; flag DESC_CLAMPED if RX changes */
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

/*************************************************************
 function name    : reta_query
 function         : 从端口读回全部 RETA 项并展开为平坦数组
                    Read back all RETA entries from the port and flatten them into an array
 author           : devin_ai
 input parameters : info - 端口信息（port_id、plan.reta_size）/ port info (port_id, plan.reta_size)
 output parameters: reta - 输出数组，至少 plan.reta_size 项 / output array of at least
                      plan.reta_size entries
 return value     : 0 - 成功 / success
                    非 0 - rte_eth_dev_rss_reta_query 错误码 / non-zero - error from
                      rte_eth_dev_rss_reta_query
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : dp_port_reta_equal
 function         : 比较两个端口 RSS 配置：均未启用视为一致；规划参数不同视为不一致；否则读回 RETA
                    与密钥逐字节比较
                    Compare two ports' RSS setup: both disabled is equal; differing plan params is
                    unequal; otherwise read back RETA and key and compare bytewise
 author           : devin_ai
 input parameters : a - 端口 A 信息 / port A info
                    b - 端口 B 信息 / port B info
 output parameters: equal - 一致为 true，否则 false / true when identical, false otherwise
 return value     : 0 - 比较完成（结果见 equal）/ comparison done (see equal)
                    -1 - 参数为 NULL 或 RETA/密钥读回失败 / NULL argument or RETA/key read-back
                      failed
 Note             : 两个端口须已由 dp_port_setup 启动 / both ports must already be started by
                      dp_port_setup
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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
    /* RETA 与对称密钥都相同才能保证双口同一流落到同一队列 */
    /* Both RETA and key must match so a flow lands on the same queue on both ports */
    *equal = memcmp(reta_a, reta_b, a->plan.reta_size * sizeof(reta_a[0])) == 0 &&
             memcmp(key_a, key_b, a->plan.rss_key_len) == 0;
    return 0;
}

/*************************************************************
 function name    : dp_port_read_counters
 function         : 通过 rte_eth_stats_get 读取端口 RX 统计并拷贝到 dp_port_counters
                    Read port RX statistics via rte_eth_stats_get and copy them into
                    dp_port_counters
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
 output parameters: counters - 输出的 ipackets/ibytes/imissed/ierrors/rx_nombuf / output
                      ipackets/ibytes/imissed/ierrors/rx_nombuf
 return value     : 0 - 成功 / success
                    -1 - counters 为 NULL 或读取失败（counters 不变）/ counters NULL or stats read
                      failed (counters untouched)
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : dp_port_rx_monitor_sample
 function         : 查询各端口指定 RX 队列占用，任一达到描述符数 3/4 即判积压，并发布 request | 积压
                    位
                    Query each port's RX queue occupancy, flag backlog if any reaches 3/4 of
                    descriptors, and publish request | backlog bit
 author           : devin_ai
 input parameters : monitor - RX 采样器 / RX monitor
                    request - 管理核下发的采样请求号（偶数）/ sampling request id from management
                      core (even)
                    port_count - 需检查的端口数 / number of ports to check
                    queue_id - 本核负责的 RX 队列号 / RX queue id owned by this core
 output parameters: monitor->seen - 更新为 request / set to request
                    monitor->result - request | 积压位(bit0) / request | backlog bit (bit0)
 return value     : none / 无
 Note             : 仅由拥有该队列的 RX 核调用；result 以 release 语义写入
                    Called only by the RX core owning the queue; result is stored with release order
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void dp_port_rx_monitor_sample(struct dp_port_rx_monitor *monitor, uint64_t request,
                               uint16_t port_count, uint16_t queue_id)
{
    uint64_t backlogged = 0U;
    uint16_t i;

    for (i = 0U; i < port_count; i++) {
        const struct dp_port_info *port = &monitor->ports[i];
        int count = rte_eth_rx_queue_count(port->port_id, queue_id);

        /* 已用描述符 >= 75% 视为积压 / Backlogged when used descriptors >= 75% */
        if (count > 0 && (uint64_t)count * 4U >= (uint32_t)port->plan.rx_desc * 3U) {
            backlogged = 1U;
            break;
        }
    }
    monitor->seen = request;
    /* 请求号恒为偶数，最低位携带积压标志 */
    /* Request ids are always even, bit 0 carries the backlog flag */
    atomic_store_explicit(&monitor->result, request | backlogged, memory_order_release);
}

/*************************************************************
 function name    : dp_port_shutdown
 function         : 端口号有效时停止并关闭端口
                    Stop and close the port if the port id is valid
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
 output parameters: none / 无
 return value     : none / 无
 Note             : stop/close 返回值被忽略；无效端口号直接忽略 / stop/close results ignored;
                      invalid ids ignored
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void dp_port_shutdown(uint16_t port_id)
{
    if (rte_eth_dev_is_valid_port(port_id)) {
        (void)rte_eth_dev_stop(port_id);
        (void)rte_eth_dev_close(port_id);
    }
}
