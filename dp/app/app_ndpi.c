#include "app_ndpi.h"
#include "ndpi_pool.h"

#include <stdio.h>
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
    bool has_key;
    struct pkt_flow_key key;
    struct ndpi_flow_struct dpi;
} __rte_cache_aligned;

struct app_ndpi_worker {
    struct ndpi_detection_module_struct *module;
    struct app_slot *slots;
    struct app_sig_manager *sig_mgr;
    uint64_t tsc_hz;
    uint32_t capacity;
    uint32_t free_slot;
    uint16_t rcu_slot;
    struct app_ndpi_stats stats;
    struct app_ndpi_pool pool;
    uint8_t scratch[UINT16_MAX];
} __rte_cache_aligned;

static bool initialized;

bool app_ndpi_init(void)
{
    if (!initialized) {
        app_ndpi_pool_install();
        initialized =
            ndpi_get_api_version() == NDPI_API_VERSION &&
            ndpi_detection_get_sizeof_ndpi_flow_struct() == sizeof(struct ndpi_flow_struct);
    }
    return initialized;
}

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

bool app_ndpi_worker_attach_sig(struct app_ndpi_worker *worker, struct app_sig_manager *mgr,
                                uint16_t rcu_slot)
{
    if (worker == NULL || mgr == NULL || rcu_slot >= mgr->rcu.reader_count) {
        return false;
    }
    worker->sig_mgr = mgr;
    worker->rcu_slot = rcu_slot;
    return true;
}

void app_ndpi_worker_detach_sig(struct app_ndpi_worker *worker)
{
    if (worker == NULL) {
        return;
    }
    worker->sig_mgr = NULL;
    worker->rcu_slot = 0U;
}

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

const struct app_ndpi_stats *app_ndpi_worker_stats(const struct app_ndpi_worker *worker)
{
    return worker != NULL ? &worker->stats : NULL;
}

enum app_ndpi_status app_ndpi_flow_status(const struct dp_flow *flow)
{
    uint32_t status = flow != NULL ? flow->cl2.recognition_state : APP_NDPI_NEW;
    return status >= APP_SLOT_BASE ? APP_NDPI_INSPECTING : (enum app_ndpi_status)status;
}

bool app_ndpi_resolve_app(const struct app_ndpi_worker *worker, uint16_t app_id, char *name,
                          size_t name_cap, char *category, size_t cat_cap)
{
    if (worker == NULL || app_id == APP_ID_UNKNOWN) {
        return false;
    }
    if (worker->sig_mgr != NULL) {
        struct dp_rcu_reader reader;
        dp_rcu_reader_init(&reader);
        const struct app_sig_snapshot *snap =
            app_sig_manager_acquire(worker->sig_mgr, &reader, worker->rcu_slot);
        const char *sig_name = NULL;
        const char *sig_cat = NULL;
        bool found = app_sig_lookup_app(snap, app_id, &sig_name, &sig_cat);
        if (found) {
            if (name != NULL && name_cap > 0U) {
                (void)snprintf(name, name_cap, "%s", sig_name);
            }
            if (category != NULL && cat_cap > 0U) {
                (void)snprintf(category, cat_cap, "%s", sig_cat);
            }
        }
        app_sig_manager_release(worker->sig_mgr, &reader);
        if (found) {
            return true;
        }
    }
    if (worker->module == NULL || app_id >= APP_ID_SIG_BASE) {
        return false;
    }
    const char *proto_name = ndpi_get_proto_name(worker->module, app_id);
    if (proto_name == NULL || proto_name[0] == '\0') {
        return false;
    }
    if (name != NULL && name_cap > 0U) {
        (void)snprintf(name, name_cap, "%s", proto_name);
    }
    if (category != NULL && cat_cap > 0U) {
        ndpi_protocol_category_t cat_id = ndpi_get_proto_category(
            worker->module,
            (ndpi_protocol){.proto = {.master_protocol = app_id, .app_protocol = app_id}});
        const char *cat_name = ndpi_category_get_name(worker->module, cat_id);
        (void)snprintf(category, cat_cap, "%s", cat_name != NULL ? cat_name : "Unspecified");
    }
    return true;
}

static struct app_slot *find_slot(struct app_ndpi_worker *worker, const struct dp_flow *flow)
{
    uint32_t handle = flow->cl2.recognition_state;
    if (handle < APP_SLOT_BASE || handle - APP_SLOT_BASE >= worker->capacity) {
        return NULL;
    }
    struct app_slot *slot = &worker->slots[handle - APP_SLOT_BASE];
    return slot->flow == flow ? slot : NULL;
}

static struct app_slot *take_slot(struct app_ndpi_worker *worker, struct dp_flow *flow,
                                  const struct pkt_flow_key *key)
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
    if (key != NULL) {
        slot->key = *key;
        slot->has_key = true;
    } else {
        slot->has_key = false;
    }
    memset(&slot->dpi, 0, sizeof(slot->dpi));
    flow->cl2.recognition_state = APP_SLOT_BASE + index;
    worker->stats.active++;
    return slot;
}

static void release_slot(struct app_ndpi_worker *worker, struct app_slot *slot)
{
    ndpi_free_flow_data(&slot->dpi);
    slot->flow = NULL;
    slot->has_key = false;
    slot->next = worker->free_slot;
    worker->free_slot = (uint32_t)(slot - worker->slots);
    worker->stats.active--;
}

static void finish_direct(struct app_ndpi_worker *worker, struct dp_flow *flow,
                          struct app_slot *slot, const struct app_sig_match *hit)
{
    if (slot != NULL) {
        app_ndpi_pool_enter(&worker->pool);
        release_slot(worker, slot);
        app_ndpi_pool_leave();
    }
    flow->cl2.app_id = hit->app_id;
    flow->cl2.recognition_state = APP_NDPI_CLASSIFIED;
    worker->stats.classified++;
    if (hit->basis == APP_BASIS_CUSTOM) {
        worker->stats.custom_matched++;
    } else if (hit->basis == APP_BASIS_SIG_SNI) {
        worker->stats.sni_matched++;
    } else if (hit->basis == APP_BASIS_SIG_DOMAIN) {
        worker->stats.domain_matched++;
    } else if (hit->basis == APP_BASIS_SIG_IP) {
        worker->stats.ip_matched++;
    }
}

static void finish(struct app_ndpi_worker *worker, const struct app_sig_snapshot *snap,
                   struct app_slot *slot, ndpi_protocol result)
{
    struct dp_flow *flow = slot->flow;
    uint16_t id = result.proto.app_protocol != NDPI_PROTOCOL_UNKNOWN ? result.proto.app_protocol
                                                                     : result.proto.master_protocol;
    if (worker->pool.exhausted) {
        worker->stats.memory_pool_full++;
        id = NDPI_PROTOCOL_UNKNOWN;
        flow->cl2.recognition_state = APP_NDPI_DEGRADED;
    } else if (id == NDPI_PROTOCOL_UNKNOWN) {
        struct app_sig_match ip_hit = {0};
        if (snap != NULL && slot->has_key && app_sig_match_ip(snap, &slot->key, &ip_hit)) {
            id = ip_hit.app_id;
            worker->stats.classified++;
            worker->stats.ip_matched++;
            flow->cl2.recognition_state = APP_NDPI_CLASSIFIED;
        } else {
            worker->stats.unknown++;
            flow->cl2.recognition_state = APP_NDPI_UNKNOWN;
        }
    } else {
        worker->stats.classified++;
        worker->stats.ndpi_matched++;
        flow->cl2.recognition_state = APP_NDPI_CLASSIFIED;
    }
    flow->cl2.app_id = id;
    release_slot(worker, slot);
}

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
        struct dp_rcu_reader reader;
        dp_rcu_reader_init(&reader);
        const struct app_sig_snapshot *snap =
            worker->sig_mgr != NULL
                ? app_sig_manager_acquire(worker->sig_mgr, &reader, worker->rcu_slot)
                : NULL;
        app_ndpi_pool_enter(&worker->pool);
        finish(worker, snap, slot, ndpi_detection_giveup(worker->module, &slot->dpi));
        app_ndpi_pool_leave();
        if (worker->sig_mgr != NULL) {
            app_sig_manager_release(worker->sig_mgr, &reader);
        }
    } else if (status == APP_NDPI_NEW) {
        flow->cl2.app_id = NDPI_PROTOCOL_UNKNOWN;
        flow->cl2.recognition_state = APP_NDPI_UNKNOWN;
        worker->stats.unknown++;
    }
    return true;
}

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

static uint32_t ipv6_first_fragment(const struct rte_mbuf *mbuf, uint32_t l3, uint32_t size,
                                    uint8_t protocol)
{
    uint32_t offset = 40U;
    for (uint8_t i = 0U; i < DP_DECODE_MAX_IPV6_EXT && size - offset >= 8U; i++) {
        if (protocol != 0U && protocol != 43U && protocol != 44U && protocol != 51U &&
            protocol != 60U) {
            break;
        }
        uint8_t header[8];
        const uint8_t *ext = rte_pktmbuf_read(mbuf, l3 + offset, sizeof(header), header);
        if (ext == NULL) {
            break;
        }
        if (protocol == 44U) {
            return ext[2] == 0U && ext[3] == 1U ? offset : 0U;
        }
        uint32_t length = protocol == 51U ? (ext[1] + 2U) * 4U : (ext[1] + 1U) * 8U;
        if (length > size - offset) {
            break;
        }
        offset += length;
        protocol = ext[0];
    }
    return 0U;
}

static void write_be16(uint8_t *field, uint16_t value)
{
    field[0] = (uint8_t)(value >> 8);
    field[1] = (uint8_t)value;
}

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

static uint64_t packet_time_ms(const struct app_ndpi_worker *worker, uint64_t tsc)
{
    uint64_t sec = tsc / worker->tsc_hz;
    uint64_t ms = (tsc % worker->tsc_hz) * 1000U / worker->tsc_hz;
    return sec <= (UINT64_MAX - ms) / 1000U ? sec * 1000U + ms : UINT64_MAX;
}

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

static const uint8_t *read_payload_slice(struct app_ndpi_worker *worker,
                                         const struct rte_mbuf *mbuf, const struct pkt_meta *meta,
                                         uint32_t *out_len)
{
    *out_len = 0U;
    if (meta->payload_length == 0U || !readable_mbuf(mbuf) ||
        meta->payload_offset > mbuf->pkt_len ||
        meta->payload_length > mbuf->pkt_len - meta->payload_offset) {
        return NULL;
    }
    uint32_t scan_len = meta->payload_length < APP_SIG_MAX_PAYLOAD_SCAN ? meta->payload_length
                                                                        : APP_SIG_MAX_PAYLOAD_SCAN;
    const uint8_t *data = rte_pktmbuf_read(mbuf, meta->payload_offset, scan_len, worker->scratch);
    if (data != NULL) {
        *out_len = scan_len;
    }
    return data;
}

static bool try_sig_classify(struct app_ndpi_worker *worker, const struct app_sig_snapshot *snap,
                             const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                             struct dp_flow *flow, struct app_slot *slot)
{
    const bool has_custom = app_sig_snapshot_has_custom(snap);
    const bool has_domains = app_sig_snapshot_has_domains(snap);
    if (!has_custom && !has_domains) {
        return false;
    }
    uint32_t scan_len = 0U;
    const uint8_t *payload =
        meta->payload_length != 0U ? read_payload_slice(worker, mbuf, meta, &scan_len) : NULL;
    char domain[APP_SIG_MAX_DOMAIN_LEN + 1U];
    size_t domain_len = 0U;
    enum app_domain_source domain_src = APP_DOMAIN_NONE;
    if (payload != NULL && scan_len != 0U) {
        domain_src = app_sig_extract_domain(meta->key.l4_proto, payload, scan_len, domain,
                                            sizeof(domain), &domain_len);
    }
    struct app_sig_match hit = {0};
    if (has_custom && app_sig_match_custom(snap, &meta->key, domain_len != 0U ? domain : NULL,
                                           domain_len, payload, scan_len, &hit)) {
        finish_direct(worker, flow, slot, &hit);
        meta->app_proto_id = (uint16_t)flow->cl2.app_id;
        return true;
    }
    if (has_domains && domain_src != APP_DOMAIN_NONE &&
        app_sig_match_domain(snap, domain, domain_len, domain_src, &hit)) {
        finish_direct(worker, flow, slot, &hit);
        meta->app_proto_id = (uint16_t)flow->cl2.app_id;
        return true;
    }
    return false;
}

static void process_packet(struct app_ndpi_worker *worker, const struct app_sig_snapshot *snap,
                           struct rte_mbuf *mbuf)
{
    struct pkt_meta *meta = pkt_meta_from_mbuf(mbuf);
    struct dp_flow *flow = meta->flow;
    if (flow == NULL) {
        return;
    }
    meta->app_proto_id = (uint16_t)flow->cl2.app_id;
    enum app_ndpi_status status = app_ndpi_flow_status(flow);
    if ((status != APP_NDPI_NEW && status != APP_NDPI_INSPECTING) ||
        (meta->flags & (PKT_META_F_FRAGMENT | PKT_META_F_TRUNCATED)) != 0U) {
        return;
    }
    struct app_slot *slot = status == APP_NDPI_INSPECTING ? find_slot(worker, flow) : NULL;
    if (status == APP_NDPI_INSPECTING && slot == NULL) {
        return;
    }
    if (snap != NULL && try_sig_classify(worker, snap, mbuf, meta, flow, slot)) {
        return;
    }
    const bool has_payload = meta->payload_length != 0U;
    if ((!has_payload && meta->key.l4_proto != IPPROTO_TCP) ||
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
        slot = take_slot(worker, flow, &meta->key);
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
    bool done = result.state == NDPI_STATE_CLASSIFIED || result.state == NDPI_STATE_MONITORING;
    if (has_payload && !done && !worker->pool.exhausted && slot->packets == APP_NDPI_PACKET_LIMIT) {
        worker->stats.budget_exhausted++;
        result = ndpi_detection_giveup(worker->module, &slot->dpi);
        done = true;
    }
    if (done || worker->pool.exhausted) {
        finish(worker, snap, slot, result);
        meta->app_proto_id = (uint16_t)flow->cl2.app_id;
    }
    app_ndpi_pool_leave();
}

static uint16_t process_batch(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    struct app_ndpi_worker *worker = ctx->user_data;
    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    const struct app_sig_snapshot *snap =
        worker->sig_mgr != NULL
            ? app_sig_manager_acquire(worker->sig_mgr, &reader, worker->rcu_slot)
            : NULL;
    for (uint16_t i = 0U; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
        if (packets[i] != NULL) {
            process_packet(worker, snap, packets[i]);
        }
    }
    if (worker->sig_mgr != NULL) {
        app_sig_manager_release(worker->sig_mgr, &reader);
    }
    return count;
}

const struct dp_stage app_ndpi_stage = {
    .name = "app-ndpi",
    .process = process_batch,
    .flags = DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE,
};
