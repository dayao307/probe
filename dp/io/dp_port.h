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

/* RX 核采样，管理核读结果 / RX owner samples; management reads the result. */
struct dp_port_rx_monitor {
    const _Atomic uint64_t *request;
    const struct dp_port_info *ports;
    uint64_t seen;
    _Atomic uint64_t result;
};

/*************************************************************
 function name    : dp_port_rx_monitor_sample
 function         : 检查本 RX 核所负责各端口指定队列的积压情况，并把请求号与积压标志发布到
                    monitor->result
                    Check the given RX queue of every owned port for backlog and publish request id
                    plus backlog flag to monitor->result
 author           : devin_ai
 input parameters : monitor - RX 采样器（ports 须指向 port_count 个端口）/ RX monitor (ports must
                      hold port_count entries)
                    request - 管理核下发的采样请求号（偶数）/ sampling request id from management
                      core (even)
                    port_count - 需检查的端口数 / number of ports to check
                    queue_id - 本核负责的 RX 队列号 / RX queue id owned by this core
 output parameters: monitor->seen - 更新为 request / set to request
                    monitor->result - request | 积压位(bit0) / request | backlog bit (bit0)
 return value     : none / 无
 Note             : 仅由拥有该队列的 RX 核调用；result 以 release 语义写入供管理核读取
                    Called only by the RX core owning the queue; result is stored with release order
                      for the management core
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void dp_port_rx_monitor_sample(struct dp_port_rx_monitor *monitor, uint64_t request,
                               uint16_t port_count, uint16_t queue_id);

/*************************************************************
 function name    : dp_port_rx_monitor_poll
 function         : RX 热路径轮询：请求号变化时才调用 dp_port_rx_monitor_sample 做设备查询
                    RX hot-path poll: call dp_port_rx_monitor_sample only when the request id has
                    changed
 author           : devin_ai
 input parameters : monitor - RX 采样器；request 为 NULL 时不做任何事 / RX monitor; no-op when
                      request is NULL
                    port_count - 本核负责的端口数 / number of ports owned by this core
                    queue_id - 本核负责的 RX 队列号 / RX queue id owned by this core
 output parameters: monitor->seen, monitor->result - 采样时更新 / updated when a sample is taken
 return value     : none / 无
 Note             : static inline，每轮只做一次 acquire 原子读；仅由 RX 所属核调用
                    static inline, one acquire atomic load per round; call only from the owning RX
                      core
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

/*************************************************************
 function name    : dp_port_rss_key_fill
 function         : 用 0x6d5a 重复模式填充对称 Toeplitz RSS 密钥
                    Fill a symmetric Toeplitz RSS key with the repeating 0x6d5a pattern
 author           : devin_ai
 input parameters : length - 密钥字节数（最多写 DP_PORT_RSS_KEY_MAX）/ key length in bytes (at most
                      DP_PORT_RSS_KEY_MAX written)
 output parameters: key - 密钥缓冲区；为 NULL 时直接返回 / key buffer; returns immediately when NULL
 return value     : none / 无
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
/* 对称 Toeplitz 密钥：0x6d5a 重复，使 (src,dst) 与 (dst,src) 得到相同哈希。 */
void dp_port_rss_key_fill(uint8_t *key, uint8_t length);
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
/* RETA 第 i 项指向队列 i % queues；两口用同一函数保证 RETA 完全相同。 */
int dp_port_reta_fill(uint16_t *reta, uint16_t size, uint16_t queues);
/*************************************************************
 function name    : dp_port_plan_build
 function         : 根据网卡能力与配置请求计算端口规划（队列、描述符、RSS、MTU、SCATTER），降级记录
                    到 fallbacks
                    Compute the port plan (queues, descriptors, RSS, MTU, scatter) from NIC caps and
                    request, recording downgrades in fallbacks
 author           : devin_ai
 input parameters : caps - 网卡能力 / NIC capabilities
                    request - 期望的队列数、描述符数、MTU 与 mbuf 数据区长度 / requested queues,
                      descriptors, MTU and mbuf data length
                    capacity - error 缓冲区大小 / size of the error buffer
 output parameters: plan - 输出的端口规划 / output port plan
                    error - 失败时写入的错误描述，可为 NULL / error text on failure, may be NULL
 return value     : 0 - 成功 / success
                    -1 - 参数无效或能力无法满足请求 / invalid arguments or caps cannot satisfy
                      request
 Note             : 纯计算，不访问硬件，可在无网卡环境单测
                    Pure computation without hardware access; unit-testable without a NIC
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
int dp_port_plan_build(const struct dp_port_caps *caps, const struct dp_port_request *request,
                       struct dp_port_plan *plan, char *error, uint32_t capacity);
/*************************************************************
 function name    : dp_port_setup
 function         : 读取端口能力、生成规划，配置 RX/TX 队列、启动端口、下发 RETA 并开启混杂模式
                    Read port caps, build the plan, set up RX/TX queues, start the port, program
                    RETA and enable promiscuous mode
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
                    request - 端口配置请求 / port configuration request
                    pool - RX 队列使用的 mbuf 内存池 / mbuf pool for RX queues
                    capacity - error 缓冲区大小 / size of the error buffer
 output parameters: info - 端口信息（驱动名、socket、能力与最终规划）/ port info (driver, socket,
                      caps, final plan)
                    error - 失败时写入的错误描述，可为 NULL / error text on failure, may be NULL
 return value     : 0 - 成功 / success
                    -1 - 参数无效或任一配置步骤失败 / invalid arguments or any setup step failed
 Note             : 只在初始化阶段调用；失败时端口可能已配置或已启动，调用方需 dp_port_shutdown
                    Init-time only; on failure the port may already be configured or started, caller
                      should dp_port_shutdown
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
/* 读取能力 → 规划 → 配置并启动端口（只收不发，开启混杂模式）。 */
int dp_port_setup(uint16_t port_id, const struct dp_port_request *request, struct rte_mempool *pool,
                  struct dp_port_info *info, char *error, uint32_t capacity);
/*************************************************************
 function name    : dp_port_reta_equal
 function         : 读回两个端口的 RETA 表与 RSS 密钥并比较是否完全一致
                    Read back RETA tables and RSS keys of two ports and compare them for equality
 author           : devin_ai
 input parameters : a - 端口 A 信息 / port A info
                    b - 端口 B 信息 / port B info
 output parameters: equal - 一致为 true，否则 false / true when identical, false otherwise
 return value     : 0 - 比较完成 / comparison done
                    -1 - 参数为 NULL 或读回失败 / NULL argument or read-back failed
 Note             : 两个端口必须已通过 dp_port_setup 启动 / both ports must already be started by
                      dp_port_setup
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
/* 读回两个端口的 RETA 并逐项比较；均未启用 RSS 时视为一致。 */
int dp_port_reta_equal(const struct dp_port_info *a, const struct dp_port_info *b, bool *equal);
/*************************************************************
 function name    : dp_port_read_counters
 function         : 读取端口 RX 统计（包数、字节数、丢包、错误、mbuf 不足）
                    Read port RX statistics (packets, bytes, missed, errors, mbuf allocation
                    failures)
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
 output parameters: counters - 输出的统计计数 / output counters
 return value     : 0 - 成功 / success
                    -1 - counters 为 NULL 或读取失败 / counters NULL or stats read failed
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
int dp_port_read_counters(uint16_t port_id, struct dp_port_counters *counters);
/*************************************************************
 function name    : dp_port_shutdown
 function         : 停止并关闭端口，无效端口号直接忽略
                    Stop and close the port; invalid port ids are ignored
 author           : devin_ai
 input parameters : port_id - DPDK 端口号 / DPDK port id
 output parameters: none / 无
 return value     : none / 无
 Note             : stop/close 的返回值被忽略 / return values of stop/close are ignored
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void dp_port_shutdown(uint16_t port_id);

#endif
