#define _POSIX_C_SOURCE 200809L

/* author : devin_ai */

#include "dp_service.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <rte_cycles.h>
#include <rte_byteorder.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf_dyn.h>

#include "../../app/app_ndpi.h"
#include "../dp_ordered.h"
#include "basic.h"
#include "decode.h"
#include "dns.h"
#include "engine.h"
#include "file_restore.h"
#include "file_sink.h"
#include "flow_table.h"
#include "gen/xdr_fields.h"
#include "mail.h"
#include "rule_file.h"
#include "tcp_reasm_stage.h"

#define SERVICE_FLOWS 1024U
#define SERVICE_MAIL_FLOWS 256U
#define SERVICE_FILE_SLOTS 8U
#define SERVICE_FILE_QUEUE 1024U
#define SERVICE_FILE_BYTES (4U * 1024U * 1024U)
#define SERVICE_QUEUE 256U
#define SERVICE_STRIDE 16384U
#define SERVICE_RULE_BYTES (16U * 1024U * 1024U)
#define SERVICE_FRAG_ENTRIES 64U
#define SERVICE_FRAGS 16U
#define SERVICE_ORDERED 4096U
#define SERVICE_PENDING 256U
#define SERVICE_EMPTY_TOKEN 1U
#define SERVICE_TOKEN_BASE 2U

_Static_assert(DP_CONF_MAX_LCORES *SERVICE_PENDING + SERVICE_TOKEN_BASE <= UINT16_MAX,
               "ordered token must address every worker slot");

enum service_stage { DECODE, FLOW, APP, TCP, DNS, BASIC, DETECT, COUNT, STAGE_COUNT };

struct service_rules {
    struct rule *entries[ENGINE_MAX_RULES];
    const struct rule *views[ENGINE_MAX_RULES];
    size_t count;
    bool invalid;
};

struct service_pending {
    _Atomic bool complete;
    bool has_dhcp;
    uint16_t count;
    uint16_t matches[ENGINE_MAX_CANDIDATES];
    struct engine_context context;
    struct pkt_meta meta;
    struct rte_mbuf *dhcp_packet;
    struct basic_record dhcp;
} __rte_cache_aligned;

struct service_worker {
    struct dp_decode_worker decoder;
    struct dp_decode_reasm_entry fragments[SERVICE_FRAG_ENTRIES];
    struct dp_decode_frag fragment_slots[SERVICE_FRAG_ENTRIES * SERVICE_FRAGS];
    struct flow_worker *flow;
    struct app_ndpi_worker *app;
    struct dns_worker *dns;
    struct mail_worker *mail;
    struct basic_worker *basic;
    struct engine_stage_ctx detect;
    struct service_pending *pending, *collecting;
    uint32_t pending_head, pending_tail;
    uint64_t ordered_full, ordered_late;
    struct tcp_reasm_stage_state tcp;
    struct dp_reclaim_queue *reclaim;
    struct dp_stage_ctx ctx[STAGE_COUNT];
    struct dp_output_queue queue;
    struct dp_event_slot ready[SERVICE_QUEUE], recycle[SERVICE_QUEUE];
    uint8_t *arena;
    uint8_t event[SERVICE_STRIDE], scratch[SERVICE_STRIDE];
    uint16_t index, lcore;
    uint64_t errors;
    bool flushing;
} __rte_cache_aligned;

static struct service_worker workers[DP_CONF_MAX_LCORES];
static struct dp_stage stages[STAGE_COUNT];
static struct service_rules rules;
static struct engine_db *rule_db;
static struct flow_clock clock_anchor;
static struct dp_xdr_file_sink *files;
static struct file_restore *restoration;
static struct dp_xdr *xdr;
static struct dp_output *output;
static uint16_t worker_count;
static uint8_t instance_id;
static bool clickhouse;
static int pcap_timestamp_offset;
static uint64_t pcap_timestamp_flag;
static int ordered_offset;
static struct dp_ordered ordered;
static _Atomic uint64_t ordered_cells[SERVICE_ORDERED];
static struct basic_worker *ordered_dhcp;
static struct engine_threshold_table *threshold;
static struct engine_stats ordered_stats;
static struct service_pending *ordered_dhcp_result;
static uint64_t ordered_timeout;

static inline uint64_t *entry_ticket(struct rte_mbuf *packet)
{
    return RTE_MBUF_DYNFIELD(packet, ordered_offset, uint64_t *);
}

static uint16_t ingress_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    if (count > DP_MAX_BURST) {
        return 0U;
    }
    uint64_t tickets[DP_MAX_BURST];
    for (uint16_t i = 0U; i < count; i++) {
        if (!dp_ordered_reserve(&ordered, &tickets[i])) {
            tickets[i] = UINT64_MAX;
        }
    }
    const uint16_t done = dp_decode_stage.process(ctx, packets, count, next);
    for (uint16_t i = 0U; i < count; i++) {
        if (i < done && next[i] == DP_NEXT_CONTINUE) {
            *entry_ticket(packets[i]) = tickets[i];
        } else if (tickets[i] != UINT64_MAX) {
            (void)dp_ordered_publish(&ordered, tickets[i], SERVICE_EMPTY_TOKEN);
        }
    }
    return done;
}

static void load_rule(const struct rule_record *record, void *arg)
{
    struct service_rules *list = arg;
    struct rule *rule;
    if (list->invalid || record->status != RULE_OK || list->count == RTE_DIM(list->entries) ||
        rule_parse(record->text, record->length, &rule, NULL) != RULE_OK) {
        list->invalid = true;
        return;
    }
    list->entries[list->count] = rule;
    list->views[list->count++] = rule;
}

static bool start_rules(const char *path)
{
    if (*path == '\0') {
        return true;
    }
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return false;
    }
    struct rule_file parser = {0};
    uint8_t chunk[4096];
    size_t total = 0U;
    for (size_t i = 0U; i <= SERVICE_RULE_BYTES / sizeof(chunk); i++) {
        size_t len = fread(chunk, 1U, sizeof(chunk), file);
        if (len > SERVICE_RULE_BYTES - total) {
            rules.invalid = true;
            break;
        }
        total += len;
        rule_file_feed(&parser, chunk, len, load_rule, &rules);
        if (rules.invalid || len != sizeof(chunk)) {
            break;
        }
    }
    bool ok = feof(file) && !ferror(file);
    (void)fclose(file);
    rule_file_finish(&parser, load_rule, &rules);
    if (ok && !rules.invalid) {
        struct engine_error error;
        rule_db = engine_compile(rules.views, rules.count, &error);
        if (rule_db == NULL) {
            fprintf(stderr, "detect rule %zu: %s\n", error.rule_index, error.reason);
        }
    }
    return rule_db != NULL;
}

static uint32_t free_slots(const struct service_worker *w)
{
    const struct dp_event_spsc_ring *ring = &w->queue.free;
    return atomic_load_explicit(&ring->head, memory_order_acquire) -
           atomic_load_explicit(&ring->tail, memory_order_relaxed);
}

static bool session_ready(void *arg)
{
    const struct service_worker *w = arg;
    if (free_slots(w) != 0U) {
        return true;
    }
    for (unsigned i = 0U; w->flushing && i < 1000U; i++) {
        rte_delay_us_sleep(1000U);
        if (free_slots(w) != 0U) {
            return true;
        }
    }
    return false;
}

static bool submit(struct service_worker *w, size_t length)
{
    bool ok = length != 0U && (!w->flushing || session_ready(w)) &&
              dp_output_submit(&w->queue, w->event, (uint32_t)length);
    w->errors += !ok;
    return ok;
}

static bool session_emit(void *arg, const struct flow_session_record *record)
{
    struct service_worker *w = arg;
    return submit(w,
                  flow_record_encode(record, &clock_anchor, w->lcore, w->event, sizeof(w->event)));
}

static uint64_t wall_ns(uint64_t tsc)
{
    uint64_t delta = tsc > clock_anchor.tsc0 ? tsc - clock_anchor.tsc0 : 0U;
    return clock_anchor.ns0 + pkt_tsc_to_ns(delta, clock_anchor.hz);
}

static bool transaction_ready(struct service_worker *w)
{
    if (!w->flushing && free_slots(w) <= 1U) {
        w->errors++;
        return false;
    }
    return true;
}

static bool dns_emit(void *arg, const struct dns_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, dns_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                      sizeof(w->event), w->scratch, sizeof(w->scratch)));
}

static bool mail_emit(void *arg, const struct mail_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, mail_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                       sizeof(w->event), w->scratch, sizeof(w->scratch)));
}

static bool mail_auth_emit(void *arg, const struct mail_auth_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, mail_auth_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                     sizeof(w->event), w->scratch, sizeof(w->scratch)));
}

static uint64_t mail_file(void *arg, const struct mail_file_event *event)
{
    (void)arg;
    return file_restore_mail(restoration, event);
}

static void basic_emit(void *arg, const struct basic_record *record)
{
    struct service_worker *w = arg;
    if (transaction_ready(w)) {
        (void)submit(w, basic_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                           sizeof(w->event)));
    }
}

static uint32_t detect_buffers(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *m,
                               struct detect_buf *out, uint32_t capacity)
{
    struct service_worker *w = arg;
    if (capacity == 0U || m->payload_length > sizeof(w->scratch) ||
        packet->nb_segs > DP_DECODE_MAX_SEGS) {
        return 0U;
    }
    const uint8_t *data = m->payload_length == 0U ? NULL
                                                  : rte_pktmbuf_read(packet, m->payload_offset,
                                                                     m->payload_length, w->scratch);
    return detect_buf_init(out, RULE_BUFFER_PAYLOAD, data, m->payload_length,
                           m->flags & PKT_META_F_TRUNCATED ? DETECT_BUF_F_TRUNCATED : 0U)
               ? 1U
               : 0U;
}

static void detect_context(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *meta,
                           struct engine_context *ctx)
{
    (void)arg;
    if ((packet->ol_flags & pcap_timestamp_flag) != 0U) {
        const uint64_t us =
            *RTE_MBUF_DYNFIELD(packet, pcap_timestamp_offset, const rte_mbuf_timestamp_t *);
        *ctx = (struct engine_context){0};
        if (us <= UINT64_MAX / 1000U) {
            ctx->time_ns = us * 1000U;
            ctx->flags = ENGINE_TIME_KNOWN;
        }
        return;
    }
    if (pcap_timestamp_flag != 0U) {
        *ctx = (struct engine_context){0};
        return;
    }
    *ctx = (struct engine_context){.time_ns = pkt_tsc_to_ns(meta->timestamp_tsc, clock_anchor.hz),
                                   .flags = ENGINE_TIME_KNOWN};
}

static void detect_alert(void *arg, const struct engine_alert *alert)
{
    struct service_worker *w = arg;
    const struct pkt_meta *m = alert->meta;
    if (m->flow == NULL || !transaction_ready(w)) {
        return;
    }
    const uint32_t txn = rte_cpu_to_le_32(m->flow->cl3.alert_count);
    const uint32_t sid = rte_cpu_to_le_32(alert->sid);
    const uint64_t ts = rte_cpu_to_le_64(wall_ns(m->timestamp_tsc));
    const uint16_t ingress = rte_cpu_to_le_16(m->port_id);
    const uint16_t sport = rte_cpu_to_le_16(rte_be_to_cpu_16(m->key.src_port));
    const uint16_t dport = rte_cpu_to_le_16(rte_be_to_cpu_16(m->key.dst_port));
    const bool ipv4 = m->key.ip_version == 4U;
    const struct dp_event_tlv fields[] = {
        {DP_XDR_ALERT_FIELD_TS, sizeof(ts), (const uint8_t *)&ts},
        {DP_XDR_ALERT_FIELD_INGRESS_PORT, sizeof(ingress), (const uint8_t *)&ingress},
        {DP_XDR_ALERT_FIELD_SRC_IP, ipv4 ? 4U : 16U,
         ipv4 ? (const uint8_t *)&m->key.address.ipv4.src : m->key.address.ipv6.src},
        {DP_XDR_ALERT_FIELD_DST_IP, ipv4 ? 4U : 16U,
         ipv4 ? (const uint8_t *)&m->key.address.ipv4.dst : m->key.address.ipv6.dst},
        {DP_XDR_ALERT_FIELD_SRC_PORT, sizeof(sport), (const uint8_t *)&sport},
        {DP_XDR_ALERT_FIELD_DST_PORT, sizeof(dport), (const uint8_t *)&dport},
        {DP_XDR_ALERT_FIELD_PROTO, 1U, &m->key.l4_proto},
        {DP_XDR_ALERT_FIELD_TXN_SEQ, sizeof(txn), (const uint8_t *)&txn},
        {DP_XDR_ALERT_FIELD_RULE_ID, sizeof(sid), (const uint8_t *)&sid},
        {DP_XDR_ALERT_FIELD_RULE_NAME, alert->msg.length, alert->rule_bytes + alert->msg.offset},
    };
    size_t body;
    if (dp_event_tlvs_encode(w->event + DP_EVENT_HEADER_SIZE,
                             sizeof(w->event) - DP_EVENT_HEADER_SIZE, fields, RTE_DIM(fields),
                             &body) != DP_EVENT_OK) {
        w->errors++;
        return;
    }
    struct dp_event_header hdr = {.magic = DP_EVENT_MAGIC,
                                  .version = DP_EVENT_VERSION,
                                  .type = DP_EVENT_ALERT,
                                  .length = body + DP_EVENT_HEADER_SIZE,
                                  .lcore_id = w->lcore,
                                  .tsc = m->timestamp_tsc,
                                  .session_id = alert->session_id};
    if (dp_event_header_encode(w->event, &hdr) != DP_EVENT_OK) {
        w->errors++;
        return;
    }
    (void)submit(w, hdr.length);
}

static void collect_match(void *arg, uint32_t id, const struct pkt_meta *meta,
                          const struct engine_context *context)
{
    struct service_worker *w = arg;
    struct service_pending *p = w->collecting;
    (void)meta;
    if (p != NULL && p->count < RTE_DIM(p->matches)) {
        p->context = *context;
        p->matches[p->count++] = (uint16_t)id;
    }
}

static void capture_dhcp(void *arg, const struct basic_record *record)
{
    (void)arg;
    ordered_dhcp_result->dhcp = *record;
    ordered_dhcp_result->has_dhcp = true;
}

static unsigned ordered_poll(uint64_t now, uint64_t timeout)
{
    unsigned i;
    if (ordered.cells == NULL) {
        return 0U;
    }
    for (i = 0U; i < DP_MAX_BURST; i++) {
        uint64_t ticket;
        uint16_t token;
        const enum dp_ordered_result result =
            dp_ordered_take(&ordered, now, timeout, &ticket, &token);
        if (result == DP_ORDERED_IDLE) {
            break;
        }
        if (result != DP_ORDERED_READY || token == SERVICE_EMPTY_TOKEN) {
            continue;
        }
        const unsigned slot = token - SERVICE_TOKEN_BASE;
        struct service_pending *p =
            &workers[slot / SERVICE_PENDING].pending[slot % SERVICE_PENDING];
        uint16_t allowed = 0U;
        for (uint16_t j = 0U; j < p->count; j++) {
            const uint16_t id = p->matches[j];
            if (engine_threshold_commit(threshold, rule_db, id, &p->meta, &p->context,
                                        &ordered_stats)) {
                p->matches[allowed++] = id;
            }
        }
        p->count = allowed;
        if (p->dhcp_packet != NULL) {
            ordered_dhcp_result = p;
            basic_dhcp_commit(ordered_dhcp, p->dhcp_packet);
            rte_pktmbuf_free(p->dhcp_packet);
        }
        atomic_store_explicit(&p->complete, true, memory_order_release);
    }
    return i;
}

void dp_service_poll(uint64_t now)
{
    (void)ordered_poll(now, ordered_timeout);
    (void)file_restore_drain(restoration, DP_MAX_BURST, wall_ns(now));
}

static void complete_pending(struct service_worker *w, unsigned budget)
{
    for (unsigned i = 0; i < budget && w->pending_tail != w->pending_head; i++) {
        struct service_pending *p = &w->pending[w->pending_tail % SERVICE_PENDING];
        if (!atomic_load_explicit(&p->complete, memory_order_acquire)) {
            break;
        }
        if (p->has_dhcp) {
            basic_emit(w, &p->dhcp);
        }
        for (uint16_t j = 0U; j < p->count; j++) {
            engine_report_deferred(w->detect.worker, p->matches[j], &p->meta, detect_alert, w);
        }
        if (p->meta.flow != NULL) {
            (void)dp_flow_inflight_release(p->meta.flow);
        }
        w->pending_tail++;
    }
}

static bool is_dhcp(const struct pkt_meta *m)
{
    const uint16_t src = rte_be_to_cpu_16(m->key.src_port), dst = rte_be_to_cpu_16(m->key.dst_port);
    return m->key.ip_version == 4U && m->key.l4_proto == 17U && (src == 67U || src == 68U) &&
           (dst == 67U || dst == 68U) && (src == 67U || dst == 67U);
}

static uint16_t detect_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                               uint8_t *next)
{
    struct service_worker *w = ctx->user_data;
    struct dp_stage_ctx detect_ctx = *ctx;
    detect_ctx.user_data = &w->detect;
    complete_pending(w, DP_MAX_BURST);
    for (uint16_t i = 0U; i < count; i++) {
        struct rte_mbuf *packet = packets[i];
        const struct pkt_meta *meta = pkt_meta_from_mbuf_const(packet);
        const uint64_t ticket = *entry_ticket(packet);
        const uint32_t slot = w->pending_head % SERVICE_PENDING;
        const bool room = w->pending_head - w->pending_tail < SERVICE_PENDING;
        struct service_pending *p = room && ticket != UINT64_MAX ? &w->pending[slot] : NULL;
        if (p != NULL) {
            p->count = 0U;
        } else if (!room && ticket != UINT64_MAX) {
            w->ordered_full++;
        }
        w->collecting = p;
        if (w->detect.worker != NULL) {
            (void)dp_detect_stage.process(&detect_ctx, &packet, 1U, &next[i]);
        }
        w->collecting = NULL;
        next[i] = DP_NEXT_CONTINUE;
        if (ticket == UINT64_MAX) {
            continue;
        }
        const bool dhcp = is_dhcp(meta);
        uint16_t token = SERVICE_EMPTY_TOKEN;
        if (p != NULL && (p->count != 0U || dhcp)) {
            if (meta->flow != NULL && !dp_flow_inflight_acquire(meta->flow)) {
                w->ordered_full++;
            } else {
                atomic_store_explicit(&p->complete, false, memory_order_relaxed);
                p->meta = *meta;
                p->has_dhcp = false;
                p->dhcp_packet = dhcp ? packet : NULL;
                if (dhcp) {
                    rte_pktmbuf_refcnt_update(packet, 1);
                }
                token = (uint16_t)(SERVICE_TOKEN_BASE + w->index * SERVICE_PENDING + slot);
            }
        }
        if (dp_ordered_publish(&ordered, ticket, token)) {
            w->pending_head += token != SERVICE_EMPTY_TOKEN;
        } else if (token != SERVICE_EMPTY_TOKEN) {
            w->ordered_late++;
            if (dhcp) {
                rte_pktmbuf_free(packet);
            }
            if (meta->flow != NULL) {
                (void)dp_flow_inflight_release(meta->flow);
            }
        }
    }
    return count;
}

static void detect_timer(struct dp_stage_ctx *ctx, uint64_t now)
{
    (void)now;
    complete_pending(ctx->user_data, DP_MAX_BURST);
}

static uint16_t mail_port(uint16_t port)
{
    switch (rte_be_to_cpu_16(port)) {
    case 25U:
    case 587U:
        return MAIL_SMTP_APP_ID;
    case 110U:
        return MAIL_POP3_APP_ID;
    case 143U:
        return MAIL_IMAP_APP_ID;
    default:
        return 0U;
    }
}

static uint16_t mail_route(struct service_worker *w, const struct dp_flow *flow, uint8_t *dir)
{
    struct pkt_flow_key key;
    const uint16_t detected = (uint16_t)flow->cl2.app_id;
    if (flow_worker_origin_key(w->flow, flow, &key) && key.l4_proto == 6U) {
        const uint16_t src = mail_port(key.src_port), dst = mail_port(key.dst_port);
        if ((src == 0U) != (dst == 0U)) {
            *dir ^= src != 0U;
            return src != 0U ? src : dst;
        }
    }
    return mail_parser_lookup(detected) != NULL ? detected : 0U;
}

static bool mail_reasm(struct service_worker *w, struct dp_flow *flow, uint8_t dir,
                       const uint8_t *data, uint32_t length)
{
    const uint16_t mail = mail_route(w, flow, &dir);
    if (mail == 0U) {
        return false;
    }
    const uint32_t previous = flow->cl2.app_id;
    flow->cl2.app_id = mail;
    if (data != NULL) {
        (void)mail_tcp_stream(w->mail, flow, mail, data, length, dir, flow->cl0.last_tsc);
    } else {
        mail_tcp_gap(w->mail, flow, dir, length, flow->cl0.last_tsc);
    }
    flow->cl2.app_id = previous;
    return true;
}

static void tcp_deliver(void *arg, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                        uint32_t length, enum tcp_reasm_delivery mode)
{
    struct service_worker *w = arg;
    const uint64_t tsc = flow->cl0.last_tsc;
    if (!mail_reasm(w, flow, dir, mode == TCP_REASM_STREAM ? data : NULL, length) &&
        flow->cl2.app_id == DNS_APP_ID) {
        if (mode == TCP_REASM_STREAM) {
            (void)dns_tcp_stream(w->dns, flow, data, length, dir, tsc);
        } else {
            dns_tcp_gap(w->dns, flow, tsc);
        }
    }
}

static void tcp_gap(void *arg, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t length)
{
    struct service_worker *w = arg;
    (void)seq;
    if (!mail_reasm(w, flow, dir, NULL, length) && flow->cl2.app_id == DNS_APP_ID) {
        dns_tcp_gap(w->dns, flow, flow->cl0.last_tsc);
    }
}

static void session_close(void *arg, struct dp_flow *flow)
{
    struct service_worker *w = arg;
    w->errors += !tcp_reasm_release(w->tcp.worker, flow);
    dns_flow_close(w->dns, flow, flow->cl0.last_tsc);
    if (flow->cl2.parser_state != NULL) {
        uint8_t dir = 0U;
        const uint16_t mail = mail_route(w, flow, &dir);
        if (mail != 0U) {
            const uint32_t previous = flow->cl2.app_id;
            flow->cl2.app_id = mail;
            mail_flow_close(w->mail, flow, flow->cl0.last_tsc);
            flow->cl2.app_id = previous;
        }
    }
    basic_close(w->basic, flow->cl0.session_id);
    w->errors += !app_ndpi_flow_close(w->app, flow);
    engine_flow_release(w->detect.worker, flow);
}

static int session_init(struct dp_stage_ctx *ctx)
{
    struct service_worker *w = ctx->user_data;
    char name[32];
    (void)snprintf(name, sizeof(name), "probe-flow-%u", w->index);
    const struct flow_worker_params params = {
        .tsc_hz = clock_anchor.hz,
        .capacity = SERVICE_FLOWS,
        .tcp_timeout = 120U,
        .udp_timeout = 30U,
        .icmp_timeout = 5U,
        .other_timeout = 60U,
        .instance_id = instance_id,
        .lcore_index = (uint8_t)w->index,
        .boot_tsc = clock_anchor.tsc0,
        .sink = {session_ready, session_emit, w},
        .close = session_close,
        .close_arg = w,
        .socket_id = (int)rte_socket_id(),
        .reclaim = w->reclaim,
    };
    w->flow = flow_worker_create(name, &params);
    ctx->user_data = w->flow;
    return w->flow != NULL ? 0 : -1;
}

static bool start_worker(struct service_worker *w, uint16_t i, uint16_t lcore)
{
    int socket = (int)rte_socket_id();
    w->index = i;
    w->lcore = lcore;
    w->arena = rte_malloc_socket("probe-events", SERVICE_QUEUE * SERVICE_STRIDE,
                                 RTE_CACHE_LINE_SIZE, socket);
    if (w->arena == NULL ||
        !dp_output_queue_init(&w->queue, w->ready, w->recycle, w->arena,
                              SERVICE_QUEUE * SERVICE_STRIDE, SERVICE_QUEUE, SERVICE_STRIDE)) {
        return false;
    }
    w->app = app_ndpi_worker_create(SERVICE_FLOWS, clock_anchor.hz, socket);
    struct dns_config dns;
    dns_config_default(&dns, clock_anchor.hz);
    dns.socket_id = socket;
    dns.emit = dns_emit;
    dns.arg = w;
    w->dns = dns_worker_create(&dns);
    struct mail_config mail;
    mail_config_default(&mail, clock_anchor.hz);
    mail.sessions = SERVICE_MAIL_FLOWS;
    mail.attach_max_bytes = SERVICE_FILE_BYTES;
    mail.socket_id = socket;
    mail.emit = mail_emit;
    mail.emit_auth = mail_auth_emit;
    mail.file = mail_file;
    mail.arg = w;
    w->mail = mail_worker_create(&mail);
    struct basic_config basic;
    if (!basic_config_default(&basic, clock_anchor.hz)) {
        return false;
    }
    basic.emit = basic_emit;
    basic.arg = w;
    w->basic = basic_worker_create(&basic);
    w->pending = rte_zmalloc_socket("ordered-pending", SERVICE_PENDING * sizeof(*w->pending),
                                    RTE_CACHE_LINE_SIZE, socket);
    if (w->pending == NULL) {
        return false;
    }
    for (unsigned j = 0U; j < SERVICE_PENDING; j++) {
        atomic_init(&w->pending[j].complete, false);
    }
    if (rule_db != NULL) {
        w->detect = (struct engine_stage_ctx){
            .worker =
                engine_worker_create_deferred(rule_db, socket, true, SERVICE_FLOWS, collect_match),
            .buffers = detect_buffers,
            .context = detect_context,
            .alert = detect_alert,
            .arg = w,
        };
        if (w->detect.worker == NULL) {
            return false;
        }
    }
    struct tcp_reasm_config tcp;
    tcp_reasm_config_default(&tcp, clock_anchor.hz);
    tcp.socket_id = socket;
    tcp.state_capacity = SERVICE_FLOWS;
    tcp.segment_capacity = 4U * SERVICE_FLOWS;
    const struct tcp_reasm_output sink = {.deliver = tcp_deliver, .gap = tcp_gap, .opaque = w};
    w->tcp.worker = tcp_reasm_worker_create(&tcp, &sink);
    w->tcp.timer_budget = 16U;
    return w->app != NULL && w->dns != NULL && w->mail != NULL && w->basic != NULL &&
           w->tcp.worker != NULL;
}

static bool owns_sessions(uint8_t role)
{
    return role == DP_LCORE_ROLE_RTC_WORKER || role == DP_LCORE_ROLE_WORKER ||
           role == DP_LCORE_ROLE_SESSION;
}

bool dp_service_start(const struct dp_conf *conf, const struct dp_lcore_plan *plan,
                      const char *device_id)
{
    struct dp_output_queue *queues[DP_CONF_MAX_LCORES];
    struct dp_xdr_identity id;
    struct timespec now;
    size_t count = 0U;
    if (conf->ports[0].kind == DP_PORT_PCAP && conf->detect_rules[0] != '\0' &&
        rte_mbuf_dyn_rx_timestamp_register(&pcap_timestamp_offset, &pcap_timestamp_flag) != 0) {
        return false;
    }
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || !app_ndpi_init() ||
        !dp_xdr_identity_init(&id, device_id) || !start_rules(conf->detect_rules)) {
        return false;
    }
    clock_anchor = (struct flow_clock){.tsc0 = rte_rdtsc(),
                                       .ns0 = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                                              (uint64_t)now.tv_nsec,
                                       .hz = rte_get_tsc_hz()};
    const struct rte_mbuf_dynfield ingress = {
        .name = "probe_ordered_ticket", .size = sizeof(uint64_t), .align = _Alignof(uint64_t)};
    ordered_offset = rte_mbuf_dynfield_register(&ingress);
    struct basic_config dhcp;
    if (ordered_offset < 0 || !basic_config_default(&dhcp, clock_anchor.hz) ||
        !dp_ordered_init(&ordered, ordered_cells, RTE_DIM(ordered_cells))) {
        return false;
    }
    ordered_timeout = clock_anchor.hz / 20U;
    dhcp.emit = capture_dhcp;
    ordered_dhcp = basic_worker_create(&dhcp);
    threshold = rule_db == NULL ? NULL : engine_threshold_create((int)rte_socket_id(), true);
    const struct file_restore_config file_cfg = {
        .max_bytes = SERVICE_FILE_BYTES,
        .active_files = SERVICE_FILE_SLOTS,
        .queue_slots = SERVICE_FILE_QUEUE,
        .idle_ns = UINT64_C(30000000000),
        .socket_id = (int)rte_socket_id(),
    };
    restoration = file_restore_create(&file_cfg);
    if (ordered_dhcp == NULL || (rule_db != NULL && threshold == NULL) || restoration == NULL) {
        return false;
    }
    stages[DECODE] = dp_decode_stage;
    stages[DECODE].process = ingress_process;
    stages[FLOW] = flow_table_stage;
    stages[FLOW].init = session_init;
    stages[APP] = app_ndpi_stage;
    stages[TCP] = dp_tcp_reasm_stage;
    stages[DNS] = dp_dns_stage;
    stages[BASIC] = basic_stage_without_dhcp;
    stages[DETECT] = dp_detect_stage;
    stages[DETECT].process = detect_process;
    stages[DETECT].timer = detect_timer;
    stages[COUNT] = dp_count_stage;
    instance_id = (uint8_t)conf->instance_id;
    worker_count = plan->slot_count;
    for (uint16_t i = 0U; i < worker_count; i++) {
        struct service_worker *w = &workers[i];
        const struct dp_decode_reasm_config frag = {
            .entries = w->fragments,
            .frags = w->fragment_slots,
            .entry_count = SERVICE_FRAG_ENTRIES,
            .max_frags = SERVICE_FRAGS,
            .timeout_ms = 3000U,
        };
        if (!dp_decode_worker_init(&w->decoder, NULL, 0U, 0U, clock_anchor.hz, false) ||
            !dp_decode_reasm_attach(&w->decoder, &frag, clock_anchor.hz)) {
            return false;
        }
        if (owns_sessions(plan->slots[i].role)) {
            if (!start_worker(w, i, plan->slots[i].lcore_id)) {
                return false;
            }
            queues[count++] = &w->queue;
        }
    }
    const struct dp_xdr_file_sink_config sink_cfg = {
        .dir = conf->xdr_dir, .device_id = id.device_id, .format = DP_XDR_FORMAT_JSONL};
    files = dp_xdr_file_sink_create(&sink_cfg);
    const struct dp_xdr_policy policy = {.kinds = DP_XDR_ALL_KINDS,
                                         .sample_per_million = DP_XDR_SAMPLE_SCALE};
    if (files == NULL) {
        return false;
    }
    xdr = dp_xdr_create(&id, &policy, NULL, 0U, dp_xdr_file_sink_write, files);
    if (xdr == NULL) {
        return false;
    }
    struct dp_output_config out_cfg = {.prepare = dp_xdr_prepare(xdr)};
    char port[6];
    clickhouse = conf->clickhouse_host[0] != '\0';
    if (clickhouse) {
        (void)snprintf(port, sizeof(port), "%u", conf->clickhouse_port);
        out_cfg.clickhouse.mask = out_cfg.prepare.mask;
        out_cfg.clickhouse.host = conf->clickhouse_host;
        out_cfg.clickhouse.port = port;
        out_cfg.spool.directory = conf->spool_dir;
    }
    output = dp_output_start(&out_cfg, queues, count);
    return output != NULL;
}

const struct dp_stage *dp_service_stages(uint8_t role, uint16_t *count)
{
    switch (role) {
    case DP_LCORE_ROLE_RTC_WORKER:
        *count = STAGE_COUNT;
        return stages;
    case DP_LCORE_ROLE_RX:
        *count = 1U;
        return stages;
    case DP_LCORE_ROLE_WORKER:
        *count = STAGE_COUNT - FLOW;
        return &stages[FLOW];
    case DP_LCORE_ROLE_SESSION:
        *count = COUNT - FLOW;
        return &stages[FLOW];
    default:
        *count = 1U;
        return &stages[COUNT];
    }
}

struct dp_stage_ctx *dp_service_contexts(uint16_t index, uint8_t role, struct dp_count_state *count,
                                         struct dp_reclaim_queue *reclaim)
{
    struct service_worker *w = &workers[index];
    w->reclaim = reclaim;
    w->ctx[DECODE].user_data = &w->decoder;
    w->ctx[FLOW].user_data = w;
    w->ctx[APP].user_data = w->app;
    w->ctx[TCP].user_data = &w->tcp;
    w->ctx[DNS].user_data = w->dns;
    w->ctx[BASIC].user_data = w->basic;
    w->ctx[DETECT].user_data = w;
    w->ctx[COUNT].user_data = count;
    if (role == DP_LCORE_ROLE_DETECT) {
        return &w->ctx[COUNT];
    }
    return &w->ctx[reclaim == NULL ? 0U : 1U];
}

bool dp_service_stop(struct dp_service_totals *totals)
{
    bool ok = true;
    for (unsigned i = 0U; i < SERVICE_ORDERED / DP_MAX_BURST; i++) {
        if (ordered_poll(rte_rdtsc(), 0U) < DP_MAX_BURST) {
            break;
        }
    }
    if (ordered.cells != NULL) {
        totals->ordered_rejected = atomic_load_explicit(&ordered.rejected, memory_order_relaxed);
        totals->ordered_expired = atomic_load_explicit(&ordered.expired, memory_order_relaxed);
    }
    const struct basic_stats *dhcp = basic_worker_stats(ordered_dhcp);
    if (dhcp != NULL) {
        totals->dhcp_full = dhcp->dhcp_full;
        totals->dhcp_expired = dhcp->expired;
    }
    totals->threshold_limits = ordered_stats.threshold_limits;
    for (uint16_t i = 0U; i < worker_count; i++) {
        struct service_worker *w = &workers[i];
        dp_decode_worker_flush(&w->decoder);
        w->flushing = true;
        complete_pending(w, SERVICE_PENDING);
        totals->ordered_full += w->ordered_full;
        totals->ordered_late += w->ordered_late;
        ok &= w->pending_head == w->pending_tail;
        if (w->flow != NULL) {
            flow_worker_flush(w->flow);
            const struct flow_worker_stats *s = flow_worker_stats(w->flow);
            totals->ended += s->expired + s->evicted + s->flushed + s->closed_fin + s->closed_rst;
            ok &= s->active == 0U && s->final_dropped == 0U;
        }
        dns_worker_destroy(w->dns, rte_rdtsc());
        w->dns = NULL;
        mail_worker_destroy(w->mail, rte_rdtsc());
        w->mail = NULL;
    }
    (void)file_restore_drain(restoration, SERVICE_FILE_QUEUE, wall_ns(rte_rdtsc()));
    file_restore_finish(restoration);
    file_restore_destroy(restoration);
    if (output != NULL) {
        struct dp_output_stats stats = {0};
        dp_output_stop(output, &stats);
        totals->clickhouse = stats.clickhouse_delivered;
        ok &= stats.invalid == 0U && stats.prepare_errors == 0U;
        if (clickhouse) {
            ok &= stats.clickhouse_errors == 0U && stats.spool_pending == 0U;
        }
    }
    if (xdr != NULL) {
        totals->final = dp_xdr_final_count(xdr);
        totals->out_seq = dp_xdr_last_seq(xdr);
    }
    if (files != NULL) {
        struct dp_xdr_file_sink_stats stats;
        ok &= dp_xdr_file_sink_flush(files);
        dp_xdr_file_sink_stats(files, &stats);
        totals->written = stats.records_written;
        ok &= stats.write_errors == 0U && totals->written == totals->out_seq;
    }
    for (uint16_t i = 0U; i < worker_count; i++) {
        struct service_worker *w = &workers[i];
        if (w->flow != NULL) {
            ok &= flow_worker_destroy(w->flow);
        }
        if (w->tcp.worker != NULL) {
            ok &= tcp_reasm_worker_destroy(w->tcp.worker);
        }
        if (w->app != NULL) {
            ok &= app_ndpi_worker_destroy(w->app);
        }
        basic_worker_destroy(w->basic);
        engine_worker_destroy(w->detect.worker);
        rte_free(w->arena);
        rte_free(w->pending);
        ok &= w->errors == 0U;
    }
    engine_threshold_destroy(threshold);
    basic_worker_destroy(ordered_dhcp);
    engine_db_destroy(rule_db);
    for (size_t i = 0U; i < rules.count; i++) {
        rule_free(rules.entries[i]);
    }
    dp_xdr_destroy(xdr);
    dp_xdr_file_sink_destroy(files);
    return ok && totals->ended == totals->final &&
           (!clickhouse || totals->clickhouse == totals->written);
}
