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
#include "basic.h"
#include "decode.h"
#include "dns.h"
#include "engine.h"
#include "file_sink.h"
#include "flow_table.h"
#include "gen/xdr_fields.h"
#include "rule_file.h"
#include "tcp_reasm_stage.h"

#define SERVICE_FLOWS 1024U
#define SERVICE_QUEUE 256U
#define SERVICE_STRIDE 16384U
#define SERVICE_RULE_BYTES (16U * 1024U * 1024U)
#define SERVICE_FRAG_ENTRIES 64U
#define SERVICE_FRAGS 16U

enum service_stage { DECODE, FLOW, APP, TCP, DNS, BASIC, DETECT, COUNT, STAGE_COUNT };

struct service_rules {
    struct rule *entries[ENGINE_MAX_RULES];
    const struct rule *views[ENGINE_MAX_RULES];
    size_t count;
    bool invalid;
};

struct service_worker {
    struct dp_decode_worker decoder;
    struct dp_decode_reasm_entry fragments[SERVICE_FRAG_ENTRIES];
    struct dp_decode_frag fragment_slots[SERVICE_FRAG_ENTRIES * SERVICE_FRAGS];
    struct flow_worker *flow;
    struct app_ndpi_worker *app;
    struct dns_worker *dns;
    struct basic_worker *basic;
    struct engine_stage_ctx detect;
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
static struct dp_xdr *xdr;
static struct dp_output *output;
static uint16_t worker_count;
static uint8_t instance_id;
static bool clickhouse;
static int pcap_timestamp_offset;
static uint64_t pcap_timestamp_flag;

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

static uint16_t detect_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                               uint8_t *next)
{
    const struct engine_stage_ctx *detect = ctx->user_data;
    if (detect->worker != NULL) {
        return dp_detect_stage.process(ctx, packets, count, next);
    }
    memset(next, DP_NEXT_CONTINUE, count);
    return count;
}

static void tcp_deliver(void *arg, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                        uint32_t length, enum tcp_reasm_delivery mode)
{
    struct service_worker *w = arg;
    if (flow->cl2.app_id != DNS_APP_ID) {
        return;
    }
    if (mode == TCP_REASM_STREAM) {
        (void)dns_tcp_stream(w->dns, flow, data, length, dir, flow->cl0.last_tsc);
    } else {
        dns_tcp_gap(w->dns, flow, flow->cl0.last_tsc);
    }
}

static void tcp_gap(void *arg, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t length)
{
    struct service_worker *w = arg;
    (void)dir;
    (void)seq;
    (void)length;
    if (flow->cl2.app_id == DNS_APP_ID) {
        dns_tcp_gap(w->dns, flow, flow->cl0.last_tsc);
    }
}

static void session_close(void *arg, struct dp_flow *flow)
{
    struct service_worker *w = arg;
    w->errors += !tcp_reasm_release(w->tcp.worker, flow);
    dns_flow_close(w->dns, flow, flow->cl0.last_tsc);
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
    struct basic_config basic;
    if (!basic_config_default(&basic, clock_anchor.hz)) {
        return false;
    }
    basic.emit = basic_emit;
    basic.arg = w;
    w->basic = basic_worker_create(&basic);
    if (rule_db != NULL) {
        w->detect = (struct engine_stage_ctx){
            .worker = engine_worker_create_with_flowbit_slots(rule_db, socket, true, SERVICE_FLOWS),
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
    return w->app != NULL && w->dns != NULL && w->basic != NULL && w->tcp.worker != NULL;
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
    stages[DECODE] = dp_decode_stage;
    stages[FLOW] = flow_table_stage;
    stages[FLOW].init = session_init;
    stages[APP] = app_ndpi_stage;
    stages[TCP] = dp_tcp_reasm_stage;
    stages[DNS] = dp_dns_stage;
    stages[BASIC] = basic_stage;
    stages[DETECT] = dp_detect_stage;
    stages[DETECT].process = detect_process;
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
    const struct dp_xdr_file_sink_config file_cfg = {
        .dir = conf->xdr_dir, .device_id = id.device_id, .format = DP_XDR_FORMAT_JSONL};
    files = dp_xdr_file_sink_create(&file_cfg);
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
    w->ctx[DETECT].user_data = &w->detect;
    w->ctx[COUNT].user_data = count;
    if (role == DP_LCORE_ROLE_DETECT) {
        return &w->ctx[COUNT];
    }
    return &w->ctx[reclaim == NULL ? 0U : 1U];
}

bool dp_service_stop(struct dp_service_totals *totals)
{
    bool ok = true;
    for (uint16_t i = 0U; i < worker_count; i++) {
        struct service_worker *w = &workers[i];
        dp_decode_worker_flush(&w->decoder);
        w->flushing = true;
        if (w->flow != NULL) {
            flow_worker_flush(w->flow);
            const struct flow_worker_stats *s = flow_worker_stats(w->flow);
            totals->ended += s->expired + s->evicted + s->flushed + s->closed_fin + s->closed_rst;
            ok &= s->active == 0U && s->final_dropped == 0U;
        }
        dns_worker_destroy(w->dns, rte_rdtsc());
        w->dns = NULL;
    }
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
        ok &= w->errors == 0U;
    }
    engine_db_destroy(rule_db);
    for (size_t i = 0U; i < rules.count; i++) {
        rule_free(rules.entries[i]);
    }
    dp_xdr_destroy(xdr);
    dp_xdr_file_sink_destroy(files);
    return ok && totals->ended == totals->final &&
           (!clickhouse || totals->clickhouse == totals->written);
}
