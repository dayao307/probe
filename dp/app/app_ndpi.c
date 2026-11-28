#include "app_ndpi.h"
#include "ndpi_pool.h"

#include <string.h>
#include <sys/types.h>

#include <ndpi_api.h>
#include <rte_ip.h>
#include <rte_malloc.h>
#include <rte_tcp.h>

#include "../decode/decode.h"
#include "flow.h"
#include "pkt_meta.h"

#if NDPI_MAJOR != 6 || NDPI_MINOR != 0
#error "DP-APP requires nDPI 6.0"
#endif

#define APP_SLOT_BASE (APP_NDPI_INSPECTING + 1U)
#define APP_SLOT_NONE UINT32_MAX
#define APP_MAX_SEGMENTS 64U

struct app_slot {
    struct dp_flow *flow;
    uint32_t next;
    uint8_t packets;
    uint8_t handshake_packets;
    struct ndpi_flow_struct dpi;
} __rte_cache_aligned;

struct app_ndpi_worker {
    struct ndpi_detection_module_struct *module;
    struct app_slot *slots;
    uint64_t tsc_hz;
    uint32_t capacity;
    uint32_t free_slot;
    struct app_ndpi_stats stats;
    struct app_ndpi_pool pool;
    uint8_t scratch[UINT16_MAX];
} __rte_cache_aligned;

static bool initialized;

/*************************************************************
 function name    : app_ndpi_init
 function         : 首次调用时安装 nDPI 内存回调，并校验运行库 API 版本与 flow 结构大小；结果缓存
                    On first call install nDPI memory hooks and verify the runtime API version and
                    flow struct size; the result is cached
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : true - nDPI 运行库可用；false - 版本不匹配 / true if the nDPI runtime is usable,
                    false on mismatch
 Note             : 非线程安全，须在进程启动时单线程调用 / Not thread-safe; call single-threaded at
                    startup
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
bool app_ndpi_init(void)
{
    if (!initialized) {
        app_ndpi_pool_install();
        /* 运行库与编译期头文件不一致时拒绝使用。
         * Refuse a runtime that does not match the compile-time headers. */
        initialized =
            ndpi_get_api_version() == NDPI_API_VERSION &&
            ndpi_detection_get_sizeof_ndpi_flow_struct() == sizeof(struct ndpi_flow_struct);
    }
    return initialized;
}

/*************************************************************
 function name    : configure
 function         : 关闭调试日志、netflow、证书有效期、地址缓存、DNS 主机名校验（及 QUIC 解密）后完
                    成模块初始化
                    Disable debug logging, netflow, cert validity, address cache, DNS hostname check
                    (and QUIC) then finalize the module
 author           : devin_ai
 input parameters : module - 新建的 nDPI 检测模块 / newly created nDPI detection module
 output parameters: none / 无
 return value     : true - 全部配置成功；false - 任一步失败 / true if every step succeeds, false
                    otherwise
 Note             : QUIC 仅在 HAVE_LIBGCRYPT 时关闭 / QUIC is disabled only when HAVE_LIBGCRYPT is
                    set
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static bool configure(struct ndpi_detection_module_struct *module)
{
    set_ndpi_debug_function(module, NULL);
    return ndpi_set_config(module, NULL, "log.level", "0") == NDPI_CFG_OK &&
           ndpi_set_config(module, "netflow", "enable", "disable") == NDPI_CFG_OK &&
           ndpi_set_config(module, "tls", "metadata.cert_validity", "disable") == NDPI_CFG_OK &&
           ndpi_set_config(module, NULL, "dpi.address_cache_size", "0") == NDPI_CFG_OK &&
           ndpi_set_config(module, NULL, "hostname_dns_check", "disable") == NDPI_CFG_OK &&
#ifdef HAVE_LIBGCRYPT
           ndpi_set_config(module, "quic", "enable", "disable") == NDPI_CFG_OK &&
#endif
           ndpi_finalize_initialization(module) == 0;
}

/*************************************************************
 function name    : app_ndpi_worker_create
 function         : 在指定 NUMA 节点创建识别实例：分配实例与槽位、初始化内存池、建立槽位空闲链表并配
                    置 nDPI 模块
                    Create a worker on a NUMA socket: allocate worker and slots, init the memory
                    pool, link free slots and configure the nDPI module
 author           : devin_ai
 input parameters : capacity - 最大并发识别流数(1..APP_NDPI_MAX_FLOWS) / max concurrent inspected
                    flows
                    tsc_hz - TSC 频率，非零且不超过 UINT64_MAX/1000 / non-zero TSC Hz, <=
                    UINT64_MAX/1000
                    socket_id - 分配内存的 NUMA 节点 / NUMA socket for allocations
 output parameters: none / 无
 return value     : 实例指针；未初始化、参数非法或资源不足返回 NULL / worker, or NULL if not
                    initialized, arguments are invalid or resources fail
 Note             : 须先调用 app_ndpi_init 且 EAL 已初始化；失败时已释放部分资源 / Requires
                    app_ndpi_init and EAL; partial resources are released on failure
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
struct app_ndpi_worker *app_ndpi_worker_create(uint32_t capacity, uint64_t tsc_hz, int socket_id)
{
    if (!initialized || capacity == 0U || capacity > APP_NDPI_MAX_FLOWS || tsc_hz == 0U ||
        tsc_hz > UINT64_MAX / 1000U) {
        return NULL;
    }
    struct app_ndpi_worker *worker =
        rte_zmalloc_socket("app-ndpi-worker", sizeof(*worker), RTE_CACHE_LINE_SIZE, socket_id);
    if (worker == NULL) {
        return NULL;
    }
    worker->capacity = capacity;
    worker->tsc_hz = tsc_hz;
    worker->slots = rte_zmalloc_socket("app-ndpi-slots", capacity * sizeof(*worker->slots),
                                       RTE_CACHE_LINE_SIZE, socket_id);
    if (worker->slots == NULL || !app_ndpi_pool_init(&worker->pool, capacity, socket_id)) {
        (void)app_ndpi_worker_destroy(worker);
        return NULL;
    }
    for (uint32_t i = 0U; i < capacity; i++) {
        worker->slots[i].next = i + 1U < capacity ? i + 1U : APP_SLOT_NONE;
    }
    worker->module = ndpi_init_detection_module(NULL, NDPI_LICENSE_FOR_PROFIT_LGPL);
    if (worker->module == NULL || !configure(worker->module)) {
        (void)app_ndpi_worker_destroy(worker);
        return NULL;
    }
    return worker;
}

/*************************************************************
 function name    : app_ndpi_worker_destroy
 function         : 无活跃流时释放 nDPI 模块、内存池、槽位与实例本身
                    Release the nDPI module, memory pool, slots and the worker when no flow is
                    active
 author           : devin_ai
 input parameters : worker - 待销毁实例 / worker to destroy
 output parameters: none / 无
 return value     : true - 已销毁；false - 为 NULL 或仍有活跃流 / true if destroyed, false if NULL
                    or flows are still active
 Note             : 须在调度停止后调用 / Call after scheduling has stopped
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
bool app_ndpi_worker_destroy(struct app_ndpi_worker *worker)
{
    if (worker == NULL || worker->stats.active != 0U) {
        return false;
    }
    if (worker->module != NULL) {
        ndpi_exit_detection_module(worker->module);
    }
    app_ndpi_pool_destroy(&worker->pool);
    rte_free(worker->slots);
    rte_free(worker);
    return true;
}

/*************************************************************
 function name    : app_ndpi_worker_stats
 function         : 返回实例统计结构的只读指针
                    Return a read-only pointer to the worker's statistics
 author           : devin_ai
 input parameters : worker - 识别实例，可为 NULL / nDPI worker, may be NULL
 output parameters: none / 无
 return value     : 统计指针；worker 为 NULL 时返回 NULL / stats pointer, NULL if worker is NULL
 Note             : 计数无同步，仅在所属线程或停机后读取 / Unsynchronized; read on the owner thread
                    or after stop
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
const struct app_ndpi_stats *app_ndpi_worker_stats(const struct app_ndpi_worker *worker)
{
    return worker != NULL ? &worker->stats : NULL;
}

/*************************************************************
 function name    : app_ndpi_flow_status
 function         : 解码流的 recognition_state：小于 APP_SLOT_BASE 为状态值，否则视为识别中
                    Decode recognition_state: values below APP_SLOT_BASE are statuses, others mean
                    inspecting
 author           : devin_ai
 input parameters : flow - 会话流，可为 NULL / session flow, may be NULL
 output parameters: none / 无
 return value     : 识别状态；NULL 视为 APP_NDPI_NEW / recognition status; NULL yields APP_NDPI_NEW
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
enum app_ndpi_status app_ndpi_flow_status(const struct dp_flow *flow)
{
    uint32_t status = flow != NULL ? flow->cl2.recognition_state : APP_NDPI_NEW;
    /* recognition_state 复用为槽位句柄（APP_SLOT_BASE + 索引）。
     * recognition_state doubles as a slot handle (APP_SLOT_BASE + index). */
    return status >= APP_SLOT_BASE ? APP_NDPI_INSPECTING : (enum app_ndpi_status)status;
}

/*************************************************************
 function name    : find_slot
 function         : 根据流状态中的槽位句柄查找槽位，并校验该槽位确属此流
                    Look up the slot from the handle in the flow state and verify it belongs to this
                    flow
 author           : devin_ai
 input parameters : worker - 识别实例 / nDPI worker
                    flow - 会话流 / session flow
 output parameters: none / 无
 return value     : 槽位指针；句柄越界或归属不符返回 NULL / slot pointer, or NULL if the handle is
                    out of range or the owner differs
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static struct app_slot *find_slot(struct app_ndpi_worker *worker, const struct dp_flow *flow)
{
    uint32_t handle = flow->cl2.recognition_state;
    if (handle < APP_SLOT_BASE || handle - APP_SLOT_BASE >= worker->capacity) {
        return NULL;
    }
    struct app_slot *slot = &worker->slots[handle - APP_SLOT_BASE];
    /* 校验归属，拒绝过期或跨实例的句柄。
     * Check ownership to reject stale or foreign handles. */
    return slot->flow == flow ? slot : NULL;
}

/*************************************************************
 function name    : take_slot
 function         : 从空闲链表取一个槽位绑定到流，重置包计数与 nDPI flow 状态并将句柄写入流
                    Pop a free slot, bind it to the flow, reset counters and nDPI flow state, store
                    the handle
 author           : devin_ai
 input parameters : worker - 识别实例 / nDPI worker
                    flow - 待识别的会话流 / flow to inspect
 output parameters: flow - recognition_state 写入槽位句柄；无槽位时降级为 APP_NDPI_DEGRADED /
                    receives the slot handle, or APP_NDPI_DEGRADED when no slot is free
 return value     : 槽位指针；槽位耗尽返回 NULL / slot pointer, or NULL when slots are exhausted
 Note             : 槽位耗尽时累加 flow_pool_full / Increments flow_pool_full when exhausted
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static struct app_slot *take_slot(struct app_ndpi_worker *worker, struct dp_flow *flow)
{
    uint32_t index = worker->free_slot;
    if (index == APP_SLOT_NONE) {
        worker->stats.flow_pool_full++;
        flow->cl2.app_id = NDPI_PROTOCOL_UNKNOWN;
        flow->cl2.recognition_state = APP_NDPI_DEGRADED;
        return NULL;
    }
    struct app_slot *slot = &worker->slots[index];
    worker->free_slot = slot->next;
    slot->flow = flow;
    slot->packets = 0U;
    slot->handshake_packets = 0U;
    memset(&slot->dpi, 0, sizeof(slot->dpi));
    flow->cl2.recognition_state = APP_SLOT_BASE + index;
    worker->stats.active++;
    return slot;
}

/*************************************************************
 function name    : finish
 function         : 根据 nDPI 结果写入流的 app_id 与最终状态，更新统计，释放 nDPI flow 数据并归还槽
                    位
                    Write the flow's app_id and final state from the nDPI result, update stats, free
                    nDPI flow data and return the slot
 author           : devin_ai
 input parameters : worker - 识别实例 / nDPI worker
                    slot - 已绑定流的槽位 / slot bound to a flow
                    result - nDPI 识别结果 / nDPI detection result
 output parameters: slot->flow - 更新 cl2.app_id 与 recognition_state / cl2.app_id and
                    recognition_state set
 return value     : none / 无
 Note             : 须在 app_ndpi_pool_enter 之后调用，以便 nDPI 释放内存回到池 / Call within
                    app_ndpi_pool_enter so nDPI frees go back to the pool
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void finish(struct app_ndpi_worker *worker, struct app_slot *slot, ndpi_protocol result)
{
    struct dp_flow *flow = slot->flow;
    /* 优先取应用层协议，未知时回退主协议。
     * Prefer the app protocol, fall back to the master protocol. */
    uint16_t id = result.proto.app_protocol != NDPI_PROTOCOL_UNKNOWN ? result.proto.app_protocol
                                                                     : result.proto.master_protocol;
    /* 内存池耗尽时识别不可信，降级而非记为未知。
     * Pool exhaustion makes results unreliable, so degrade instead of reporting unknown. */
    if (worker->pool.exhausted) {
        worker->stats.memory_pool_full++;
        id = NDPI_PROTOCOL_UNKNOWN;
        flow->cl2.recognition_state = APP_NDPI_DEGRADED;
    } else if (id == NDPI_PROTOCOL_UNKNOWN) {
        worker->stats.unknown++;
        flow->cl2.recognition_state = APP_NDPI_UNKNOWN;
    } else {
        worker->stats.classified++;
        flow->cl2.recognition_state = APP_NDPI_CLASSIFIED;
    }
    flow->cl2.app_id = id;
    ndpi_free_flow_data(&slot->dpi);
    slot->flow = NULL;
    slot->next = worker->free_slot;
    worker->free_slot = (uint32_t)(slot - worker->slots);
    worker->stats.active--;
}

/*************************************************************
 function name    : app_ndpi_flow_close
 function         : 结束流识别：识别中的流调用 ndpi_detection_giveup 取最终结果并释放槽位；从未送检
                    的流记为未知；其余状态不变
                    Finalize a flow: give up inspecting flows and free the slot, mark
                    never-inspected flows unknown, leave others unchanged
 author           : devin_ai
 input parameters : worker - 流所属识别实例 / owning nDPI worker
                    flow - 待结束的会话流 / flow to finalize
 output parameters: flow - 更新 cl2.app_id 与 recognition_state / updates cl2.app_id and
                    recognition_state
 return value     : true - 成功；false - 参数为 NULL 或槽位句柄失效 / true on success, false on NULL
                    arguments or a stale slot handle
 Note             : 仅在实例所属线程调用 / Call only on the worker's owner thread
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
bool app_ndpi_flow_close(struct app_ndpi_worker *worker, struct dp_flow *flow)
{
    if (worker == NULL || flow == NULL) {
        return false;
    }
    enum app_ndpi_status status = app_ndpi_flow_status(flow);
    if (status == APP_NDPI_INSPECTING) {
        struct app_slot *slot = find_slot(worker, flow);
        if (slot == NULL) {
            return false;
        }
        app_ndpi_pool_enter(&worker->pool);
        finish(worker, slot, ndpi_detection_giveup(worker->module, &slot->dpi));
        app_ndpi_pool_leave();
    } else if (status == APP_NDPI_NEW) {
        flow->cl2.app_id = NDPI_PROTOCOL_UNKNOWN;
        flow->cl2.recognition_state = APP_NDPI_UNKNOWN;
        worker->stats.unknown++;
    }
    return true;
}

/*************************************************************
 function name    : readable_mbuf
 function         : 校验 mbuf 段链：段数在 1..APP_MAX_SEGMENTS，每段数据区不越界，段链长度与 pkt_len
                    一致
                    Validate the mbuf chain: 1..APP_MAX_SEGMENTS segments, in-bounds data, and
                    lengths summing to pkt_len
 author           : devin_ai
 input parameters : mbuf - 待校验的报文 / packet to validate
 output parameters: none / 无
 return value     : true - 可安全读取；false - 段链损坏 / true if safe to read, false if the chain
                    is corrupt
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static bool readable_mbuf(const struct rte_mbuf *mbuf)
{
    if (mbuf->nb_segs == 0U || mbuf->nb_segs > APP_MAX_SEGMENTS) {
        return false;
    }
    uint32_t length = 0U;
    const struct rte_mbuf *segment = mbuf;
    for (uint16_t i = 0U; i < mbuf->nb_segs; i++) {
        if (segment == NULL || segment->buf_addr == NULL || segment->data_off > segment->buf_len ||
            segment->data_len > segment->buf_len - segment->data_off) {
            return false;
        }
        length += segment->data_len;
        segment = segment->next;
    }
    return segment == NULL && length == mbuf->pkt_len;
}

/*************************************************************
 function name    : ipv6_first_fragment
 function         : 遍历 IPv6 扩展头链，查找表示首片（偏移 0 且 M=1）的分片头
                    Walk the IPv6 extension header chain to find a first-fragment header (offset 0,
                    M=1)
 author           : devin_ai
 input parameters : mbuf - 报文 / packet
                    l3 - IPv6 头在报文中的偏移 / IPv6 header offset in the packet
                    size - IPv6 报文总长度 / total IPv6 packet length
                    protocol - 固定头的 Next Header / Next Header of the fixed header
 output parameters: none / 无
 return value     : 首片分片头相对 l3 的偏移；未找到返回 0 / offset of the first-fragment header
                    from l3, or 0 if none
 Note             : 最多遍历 DP_DECODE_MAX_IPV6_EXT 个扩展头 / Walks at most DP_DECODE_MAX_IPV6_EXT
                    headers
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static uint32_t ipv6_first_fragment(const struct rte_mbuf *mbuf, uint32_t l3, uint32_t size,
                                    uint8_t protocol)
{
    uint32_t offset = 40U;
    for (uint8_t i = 0U; i < DP_DECODE_MAX_IPV6_EXT && size - offset >= 8U; i++) {
        /* 仅跨越 HBH(0)/Routing(43)/Fragment(44)/AH(51)/DestOpt(60) 扩展头。
         * Only skip HBH(0)/Routing(43)/Fragment(44)/AH(51)/DestOpt(60) headers. */
        if (protocol != 0U && protocol != 43U && protocol != 44U && protocol != 51U &&
            protocol != 60U) {
            break;
        }
        uint8_t header[8];
        const uint8_t *ext = rte_pktmbuf_read(mbuf, l3 + offset, sizeof(header), header);
        if (ext == NULL) {
            break;
        }
        /* 分片头字节 2-3：偏移为 0 且仅 M 标志置位即首片。
         * Fragment bytes 2-3: zero offset with only the M flag set marks the first fragment. */
        if (protocol == 44U) {
            return ext[2] == 0U && ext[3] == 1U ? offset : 0U;
        }
        /* AH 长度单位为 4 字节(+2)，其余为 8 字节(+1)。
         * AH length is in 4-byte units (+2); others in 8-byte units (+1). */
        uint32_t length = protocol == 51U ? (ext[1] + 2U) * 4U : (ext[1] + 1U) * 8U;
        if (length > size - offset) {
            break;
        }
        offset += length;
        protocol = ext[0];
    }
    return 0U;
}

/*************************************************************
 function name    : write_be16
 function         : 以网络字节序写入 16 位值
                    Write a 16-bit value in network byte order
 author           : devin_ai
 input parameters : field - 目标 2 字节缓冲 / 2-byte destination
                    value - 主机序数值 / host-order value
 output parameters: field - 写入的大端字节 / big-endian bytes written
 return value     : none / 无
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void write_be16(uint8_t *field, uint16_t value)
{
    field[0] = (uint8_t)(value >> 8);
    field[1] = (uint8_t)value;
}

/*************************************************************
 function name    : read_ip
 function         : 定位并校验（内层优先）IP 报文，取得连续 IP 报文指针；对 T21 重组报文改写长度、清
                    除分片标志并重算 IPv4 校验和
                    Locate and validate the (inner-first) IP packet as a contiguous buffer; for T21-
                    reassembled packets rewrite length, clear fragment flags and recompute the IPv4
                    checksum
 author           : devin_ai
 input parameters : worker - 识别实例，提供 scratch 缓冲 / nDPI worker providing the scratch buffer
                    mbuf - 报文 / packet
                    meta - 报文元数据（偏移、版本、载荷） / packet metadata
 output parameters: length - IP 报文长度 / IP packet length
 return value     : 指向 IP 报文的指针（mbuf 内或 worker->scratch）；非法或非首片返回 NULL / pointer
                    to the IP packet (in mbuf or worker->scratch), or NULL if invalid or not a first
                    fragment
 Note             : 返回值可能指向 scratch，下次调用前有效 / The result may alias scratch, valid
                    until the next call
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static const uint8_t *read_ip(struct app_ndpi_worker *worker, const struct rte_mbuf *mbuf,
                              const struct pkt_meta *meta, uint16_t *length)
{
    bool v4 = meta->key.ip_version == 4U;
    uint32_t l3 = meta->offsets.inner_l3 != 0U ? meta->offsets.inner_l3 : meta->offsets.outer_l3;
    uint32_t minimum = v4 ? 20U : 40U;
    if ((!v4 && meta->key.ip_version != 6U) || !readable_mbuf(mbuf) || l3 > mbuf->pkt_len ||
        minimum > mbuf->pkt_len - l3 || meta->payload_offset < l3 + minimum) {
        return NULL;
    }
    uint8_t header[40];
    const uint8_t *ip = rte_pktmbuf_read(mbuf, l3, minimum, header);
    if (ip == NULL || (ip[0] >> 4) != meta->key.ip_version) {
        return NULL;
    }
    /* IPv4 取总长度；IPv6 为固定头加载荷长度。
     * IPv4 total length; IPv6 fixed header plus payload length. */
    uint32_t size =
        v4 ? ((uint32_t)ip[2] << 8) | ip[3] : minimum + (((uint32_t)ip[4] << 8) | ip[5]);
    uint32_t available = mbuf->pkt_len - l3;
    uint32_t ihl = v4 ? (ip[0] & 0x0fU) * 4U : minimum;
    if (size < ihl || size > available || ihl < minimum || ihl > meta->payload_offset - l3) {
        return NULL;
    }
    /* T21 重组保留首片头并清除元数据分片标志。 / T21 keeps the first header and clears the metadata
     * flag. */
    bool can_be_reassembled = mbuf->nb_segs > 1U && size < available;
    uint32_t ipv6_fragment = 0U;
    bool reassembled = false;
    if (v4) {
        /* 片偏移非零即非首片，拒绝；MF 置位表示 T21 已重组。
         * Reject non-zero fragment offsets; MF set marks a T21-reassembled packet. */
        if ((ip[6] & 0x1fU) != 0U || ip[7] != 0U) {
            return NULL;
        }
        reassembled = (ip[6] & 0x20U) != 0U;
        if (reassembled && !can_be_reassembled) {
            return NULL;
        }
    } else if (can_be_reassembled) {
        ipv6_fragment = ipv6_first_fragment(mbuf, l3, size, ip[6]);
        reassembled = ipv6_fragment != 0U;
    }
    if (reassembled) {
        size = available;
    }
    uint32_t relative_payload = meta->payload_offset - l3;
    if (size > UINT16_MAX || relative_payload > size ||
        meta->payload_length > size - relative_payload) {
        return NULL;
    }
    *length = (uint16_t)size;
    ip = rte_pktmbuf_read(mbuf, l3, size, worker->scratch);
    if (ip == NULL || !reassembled) {
        return ip;
    }
    /* 重组报文需规范化头部，使 nDPI 视其为完整未分片报文。
     * Normalize reassembled headers so nDPI sees a complete unfragmented packet. */
    uint8_t *normalized = worker->scratch;
    if (ip != normalized) {
        memcpy(normalized, ip, size);
    }
    if (v4) {
        write_be16(normalized + 2U, *length);
        normalized[6] &= (uint8_t)~0x20U;
        write_be16(normalized + 10U, 0U);
        uint16_t checksum = (uint16_t)~rte_raw_cksum(normalized, ihl);
        memcpy(normalized + 10U, &checksum, sizeof(checksum));
    } else {
        write_be16(normalized + 4U, (uint16_t)(size - minimum));
        normalized[ipv6_fragment + 3U] &= (uint8_t)~1U;
    }
    return normalized;
}

/*************************************************************
 function name    : packet_time_ms
 function         : 将 TSC 时间戳换算为毫秒
                    Convert a TSC timestamp to milliseconds
 author           : devin_ai
 input parameters : worker - 识别实例，提供 tsc_hz / nDPI worker providing tsc_hz
                    tsc - 报文 TSC 时间戳 / packet TSC timestamp
 output parameters: none / 无
 return value     : 毫秒时间；溢出时饱和为 UINT64_MAX / time in ms, saturated to UINT64_MAX on
                    overflow
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static uint64_t packet_time_ms(const struct app_ndpi_worker *worker, uint64_t tsc)
{
    uint64_t sec = tsc / worker->tsc_hz;
    uint64_t ms = (tsc % worker->tsc_hz) * 1000U / worker->tsc_hz;
    /* 秒与毫秒分别换算以避免 tsc*1000 溢出。
     * Convert seconds and the remainder separately to avoid tsc*1000 overflow. */
    return sec <= (UINT64_MAX - ms) / 1000U ? sec * 1000U + ms : UINT64_MAX;
}

/*************************************************************
 function name    : tcp_handshake_packet
 function         : 判断无载荷 TCP 包是否为三次握手中第 index 个包（SYN、SYN+ACK、ACK）
                    Check whether an empty TCP packet is the index-th handshake packet (SYN,
                    SYN+ACK, ACK)
 author           : devin_ai
 input parameters : meta - 报文元数据 / packet metadata
                    ip - IP 报文起始 / start of the IP packet
                    length - IP 报文长度 / IP packet length
                    index - 已送检握手包数(0..2) / handshake packets submitted
 output parameters: none / 无
 return value     : true - 符合期望的握手包；false - 否 / true if it is the expected handshake
                    packet
 Note             : 只比较 SYN/ACK/FIN/RST 位，且要求 TCP 头后即载荷起点 / Compares SYN/ACK/FIN/RST
                    only and requires the payload to start right after the TCP header
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static bool tcp_handshake_packet(const struct pkt_meta *meta, const uint8_t *ip, uint16_t length,
                                 uint8_t index)
{
    const uint8_t flags[] = {RTE_TCP_SYN_FLAG, RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG,
                             RTE_TCP_ACK_FLAG};
    const uint32_t l3 =
        meta->offsets.inner_l3 != 0U ? meta->offsets.inner_l3 : meta->offsets.outer_l3;
    const uint32_t l4 =
        meta->offsets.inner_l3 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
    const uint32_t minimum = meta->key.ip_version == 4U ? 20U : 40U;
    if (index >= RTE_DIM(flags) || l4 < l3 + minimum || l4 - l3 > length ||
        length - (l4 - l3) < sizeof(struct rte_tcp_hdr)) {
        return false;
    }
    const uint8_t *tcp = ip + (l4 - l3);
    const uint32_t header_length = (tcp[12] >> 4) * 4U;
    const uint8_t control =
        RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG | RTE_TCP_FIN_FLAG | RTE_TCP_RST_FLAG;
    return header_length >= sizeof(struct rte_tcp_hdr) &&
           l4 + header_length == meta->payload_offset && (tcp[13] & control) == flags[index];
}

/*************************************************************
 function name    : process_packet
 function         : 对单个报文执行应用识别：过滤不需送检的报文，按需分配槽位，送入 nDPI，达到预算或
                    识别完成后结束流识别并回填 app_proto_id
                    Classify one packet: filter, take a slot if needed, feed nDPI, and finish the
                    flow on completion or budget exhaustion, filling app_proto_id
 author           : devin_ai
 input parameters : worker - 识别实例 / nDPI worker
                    mbuf - 已解码并绑定流的报文 / decoded packet bound to a flow
 output parameters: mbuf - 元数据 app_proto_id 被更新 / metadata app_proto_id updated
 return value     : none / 无
 Note             : 每流最多送检 APP_NDPI_PACKET_LIMIT 个载荷包和 3 个握手包；仅所属线程调用 / At
                    most APP_NDPI_PACKET_LIMIT payload and 3 handshake packets per flow; owner
                    thread only
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void process_packet(struct app_ndpi_worker *worker, struct rte_mbuf *mbuf)
{
    struct pkt_meta *meta = pkt_meta_from_mbuf(mbuf);
    struct dp_flow *flow = meta->flow;
    if (flow == NULL) {
        return;
    }
    meta->app_proto_id = (uint16_t)flow->cl2.app_id;
    enum app_ndpi_status status = app_ndpi_flow_status(flow);
    const bool has_payload = meta->payload_length != 0U;
    /* 已结束的流、非 TCP 空载荷包、分片或截断包不送检。
     * Skip finished flows, empty non-TCP packets, fragments and truncated packets. */
    if ((status != APP_NDPI_NEW && status != APP_NDPI_INSPECTING) ||
        (!has_payload && meta->key.l4_proto != IPPROTO_TCP) ||
        (meta->flags & (PKT_META_F_FRAGMENT | PKT_META_F_TRUNCATED)) != 0U) {
        return;
    }
    struct app_slot *slot = status == APP_NDPI_INSPECTING ? find_slot(worker, flow) : NULL;
    /* 句柄失效，或已有载荷包/握手已满 3 包后的空包，直接跳过。
     * Skip stale handles and empty packets after any payload or 3 handshake packets. */
    if ((status == APP_NDPI_INSPECTING && slot == NULL) ||
        (!has_payload && slot != NULL && (slot->packets != 0U || slot->handshake_packets >= 3U))) {
        return;
    }
    uint16_t length;
    const uint8_t *ip = read_ip(worker, mbuf, meta, &length);
    if (ip == NULL) {
        worker->stats.invalid++;
        return;
    }
    if (!has_payload &&
        !tcp_handshake_packet(meta, ip, length, slot != NULL ? slot->handshake_packets : 0U)) {
        return;
    }
    if (slot == NULL) {
        slot = take_slot(worker, flow);
    }
    if (slot == NULL) {
        return;
    }
    struct ndpi_flow_input_info input = {
        .in_pkt_dir = meta->direction == PKT_DIR_C2S   ? NDPI_IN_PKT_DIR_C_TO_S
                      : meta->direction == PKT_DIR_S2C ? NDPI_IN_PKT_DIR_S_TO_C
                                                       : NDPI_IN_PKT_DIR_UNKNOWN,
        .seen_flow_beginning = NDPI_FLOW_BEGINNING_UNKNOWN,
    };
    app_ndpi_pool_enter(&worker->pool);
    ndpi_protocol result =
        ndpi_detection_process_packet(worker->module, &slot->dpi, ip, length,
                                      packet_time_ms(worker, meta->timestamp_tsc), &input);
    worker->stats.submitted++;
    if (has_payload) {
        slot->packets++;
    } else {
        slot->handshake_packets++;
    }
    /* 识别完成或进入监控即结束；载荷包达到预算仍未完成则强制 giveup。
     * Finish on classified/monitoring; give up once the payload budget is reached. */
    bool done = result.state == NDPI_STATE_CLASSIFIED || result.state == NDPI_STATE_MONITORING;
    if (has_payload && !done && !worker->pool.exhausted && slot->packets == APP_NDPI_PACKET_LIMIT) {
        worker->stats.budget_exhausted++;
        result = ndpi_detection_giveup(worker->module, &slot->dpi);
        done = true;
    }
    if (done || worker->pool.exhausted) {
        finish(worker, slot, result);
        meta->app_proto_id = (uint16_t)flow->cl2.app_id;
    }
    app_ndpi_pool_leave();
}

/*************************************************************
 function name    : process_batch
 function         : app-ndpi 阶段处理回调：对批内每个非空报文做应用识别，全部放行到下一阶段
                    app-ndpi stage callback: classify each non-NULL packet and pass all to the next
                    stage
 author           : devin_ai
 input parameters : ctx - 阶段上下文，user_data 为识别实例 / stage context, user_data is the worker
                    packets - 报文数组 / packet array
                    count - 报文数(<= DP_MAX_BURST) / packet count
 output parameters: next - 每包下一步动作，均为 DP_NEXT_CONTINUE / per-packet verdict, all
                    DP_NEXT_CONTINUE
 return value     : 已处理报文数；参数非法返回 0 / packets processed, or 0 on invalid arguments
 Note             : 仅在实例所属线程调用 / Call only on the worker's owner thread
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static uint16_t process_batch(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    struct app_ndpi_worker *worker = ctx->user_data;
    for (uint16_t i = 0U; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
        if (packets[i] != NULL) {
            process_packet(worker, packets[i]);
        }
    }
    return count;
}

const struct dp_stage app_ndpi_stage = {
    .name = "app-ndpi",
    .process = process_batch,
    .flags = DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE,
};
