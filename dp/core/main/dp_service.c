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
#include <rte_pause.h>

#include "../../app/app_ndpi.h"
#include "../dp_ordered.h"
#include "auth.h"
#include "basic.h"
#include "db.h"
#include "decode.h"
#include "dns.h"
#include "dp_ioc.h"
#include "engine.h"
#include "file_restore.h"
#include "file_sink.h"
#include "flow_table.h"
#include "ftp.h"
#include "gen/xdr_fields.h"
#include "http.h"
#include "http2.h"
#include "mail.h"
#include "quic.h"
#include "remote.h"
#include "rule_file.h"
#include "smb.h"
#include "tcp_reasm_stage.h"
#include "tls_event.h"

#define SERVICE_STATE_FLOWS 1024U
#define SERVICE_MAIL_FLOWS 256U
#define SERVICE_HTTP_FLOWS 32U
#define SERVICE_SECURE_FLOWS 32U
#define SERVICE_CERT_SLOTS 8U
#define SERVICE_CERT_PENDING UINT16_C(0x2000)
#define SERVICE_FTP_EXPECTATIONS 256U
#define SERVICE_FTP_WAIT_POLLS 32768U
#define SERVICE_FTP_RETRY_INTERVAL 64U
#define SERVICE_HTTP_BUF_BYTES 8192U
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

enum service_stage { DECODE, FLOW, APP, BASIC, DETECT, COUNT, STAGE_COUNT };

enum service_app {
    SERVICE_APP_NONE,
    SERVICE_APP_REMOTE,
    SERVICE_APP_DB,
    SERVICE_APP_AUTH,
    SERVICE_APP_FTP,
    SERVICE_APP_SMB
};

struct service_parser {
    uint8_t app, type;
    bool flip;
    struct auth_session *ntlm;
};

struct service_secure {
    struct service_worker *worker;
    struct pkt_meta meta;
    uint64_t now_ns;
    uint16_t next;
    uint8_t inspected;
    uint32_t txn;
    bool quic;
    union {
        struct tls_session tls;
        struct quic_session quic;
    } state;
};

struct service_cert {
    _Atomic uint32_t length;
    uint8_t der[TLS_HANDSHAKE_MAX];
};

struct service_http {
    uint16_t next;
    uint16_t probe_size;
    uint64_t probe_tsc;
    bool probing;
    bool http2;
    bool flip;
    uint8_t probe[SERVICE_HTTP_BUF_BYTES];
    union {
        struct http_session h1;
        struct http2_session h2;
    } session;
};

struct service_http_view {
    uint32_t txn;
    struct detect_buf buffers[RULE_BUFFER_HTTP_STAT_CODE + 1U];
    uint8_t data[RULE_BUFFER_HTTP_STAT_CODE + 1U][SERVICE_HTTP_BUF_BYTES];
    struct detect_buf response;
};

struct service_app_view {
    struct detect_buf buffers[ENGINE_BUFFER_COUNT];
    uint8_t bytes[SERVICE_HTTP_BUF_BYTES];
    uint32_t count, used;
};

struct service_rules {
    struct rule *entries[ENGINE_MAX_RULES];
    const struct rule *views[ENGINE_MAX_RULES];
    size_t count;
    bool invalid;
    bool tcp_state;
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

struct service_flow_slot {
    struct service_parser parser;
    uint16_t web_slot;
    uint16_t secure_slot;
};

struct service_worker {
    struct dp_decode_worker decoder;
    struct dp_decode_reasm_entry fragments[SERVICE_FRAG_ENTRIES];
    struct dp_decode_frag fragment_slots[SERVICE_FRAG_ENTRIES * SERVICE_FRAGS];
    struct flow_worker *flow;
    struct service_flow_slot *flow_slots;
    uint32_t flow_capacity;
    struct app_ndpi_worker *app;
    struct dns_worker *dns;
    struct mail_worker *mail;
    struct http_worker http;
    struct http2_config http2;
    struct service_http *web;
    uint16_t web_free;
    uint64_t web_full, web_buffer_limits;
    bool web_collect;
    uint32_t web_views;
    struct service_http_view web_view[ENGINE_MAX_VIEWS];
    struct service_secure *secure;
    struct service_cert *certificates;
    struct quic_worker *quic;
    struct remote_worker *remote;
    struct db_worker *db;
    struct auth_worker *auth;
    struct ftp_worker *ftp;
    struct smb_worker *smb;
    uint64_t ftp_ordered_timeout;
    uint16_t secure_free;
    uint64_t secure_full;
    uint64_t packet_ns;
    const struct pkt_meta *packet_meta;
    uint32_t dns_views;
    struct detect_buf dns_buffers[ENGINE_MAX_VIEWS];
    uint8_t dns_names[ENGINE_MAX_VIEWS][254];
    struct detect_buf secure_buffers[3];
    uint32_t secure_count;
    uint32_t file_views;
    struct detect_buf file_buffers[ENGINE_MAX_VIEWS];
    uint8_t file_bytes[ENGINE_MAX_VIEWS][SERVICE_HTTP_BUF_BYTES];
    uint32_t app_views;
    struct service_app_view app_view[ENGINE_MAX_VIEWS];
    struct basic_worker *basic;
    struct ioc_worker ioc;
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
static struct service_worker file_ioc_worker;
static struct dp_stage stages[STAGE_COUNT];
static struct service_rules rules;
static struct engine_db *rule_db;
static struct flow_clock clock_anchor;
static struct dp_xdr_file_sink *files;
static struct file_restore *restoration;
static struct ftp_expect_table *ftp_expectations;
static struct dp_xdr *xdr;
static struct dp_output_prepare xdr_prepare;
static struct dp_output *output;
static struct service_intel *intel;
static uint64_t new_flow_flag, file_ioc_session;
static uint32_t file_ioc_sequence;
static struct service_cert *certificates_by_lcore[RTE_MAX_LCORE];
static uint16_t worker_count;
static uint8_t instance_id;
static bool clickhouse;
static int pcap_timestamp_offset;
static int tcp_state_offset = -1;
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

void dp_service_rx_ring_drop(struct rte_mbuf **packets, uint16_t count)
{
    for (uint16_t i = 0U; i < count; i++) {
        const uint64_t ticket = *entry_ticket(packets[i]);
        if (ticket != UINT64_MAX) {
            (void)dp_ordered_publish(&ordered, ticket, SERVICE_EMPTY_TOKEN);
        }
    }
}

static uint16_t ingress_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    if (count > DP_MAX_BURST) {
        return 0U;
    }
    uint64_t first = 0U;
    const uint32_t reserved = dp_ordered_reserve_batch(&ordered, count, &first);
    const uint16_t done = dp_decode_stage.process(ctx, packets, count, next);
    for (uint16_t i = 0U; i < count; i++) {
        if (i < done && next[i] == DP_NEXT_CONTINUE) {
            *entry_ticket(packets[i]) = i < reserved ? first + i : UINT64_MAX;
        } else if (i < reserved) {
            (void)dp_ordered_publish(&ordered, first + i, SERVICE_EMPTY_TOKEN);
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
    for (uint8_t i = 0U; i < rule->option_count; i++) {
        const struct rule_option *option = &rule->options[i];
        if (option->kind == RULE_KW_FLOW &&
            (option->data.number & (RULE_FLOW_ESTABLISHED | RULE_FLOW_NOT_ESTABLISHED)) != 0U) {
            list->tcp_state = true;
        }
    }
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

static void ioc_hit(void *arg, const struct pkt_meta *meta, enum ioc_hit_site site,
                    const struct ioc_key *key, uint32_t id)
{
    struct service_worker *w = arg;
    if (!transaction_ready(w)) {
        return;
    }
    struct dp_flow *flow = meta == NULL ? NULL : meta->flow;
    uint32_t *seq = flow == NULL ? &file_ioc_sequence : &flow->cl3.alert_count;
    if (*seq == UINT32_MAX) {
        w->errors++;
        return;
    }
    const size_t length = service_intel_alert(
        intel, meta, site, key, id, flow == NULL ? file_ioc_session : flow->cl0.session_id,
        *seq + 1U, wall_ns(meta == NULL ? rte_rdtsc() : meta->timestamp_tsc), w->lcore,
        flow == NULL ? DP_XDR_EVENT_FILE_IOC : 0U, w->event, sizeof(w->event));
    if (submit(w, length)) {
        ++*seq;
    }
}

static void ioc_field(struct service_worker *w, const struct pkt_meta *meta, enum ioc_kind kind,
                      const void *data, uint32_t count)
{
    if (count != 0U) {
        const struct ioc_inputs input = {.keys = {{data, count, kind}}, .count = 1U};
        ioc_worker_match(&w->ioc, meta, &input);
    }
}

static void file_ioc(void *arg, const struct file_result *result)
{
    struct service_worker *w = arg;
    file_ioc_session = result->session_id;
    ioc_field(w, NULL, IOC_FILE_MD5, result->md5, 32U);
    ioc_field(w, NULL, IOC_FILE_SHA1, result->sha1, 40U);
    ioc_field(w, NULL, IOC_FILE_SHA256, result->sha256, 64U);
}

static void http_ioc(struct service_worker *w, const struct http_detect_ctx *ctx)
{
    const struct pkt_meta *meta = w->packet_meta;
    if (intel == NULL || meta == NULL || meta->flow == NULL ||
        meta->flow->cl0.session_id != ctx->session_id || ctx->kind != HTTP_DETECT_HEADERS ||
        ctx->direction != PKT_DIR_C2S) {
        return;
    }
    const struct detect_buf *host = NULL, *authority = NULL, *target = NULL;
    for (uint32_t i = 0U; i < ctx->count; ++i) {
        const struct detect_buf *b = &ctx->bufs[i];
        if (!detect_buf_valid(b) || b->length == 0U || (b->flags & DETECT_BUF_F_TRUNCATED)) {
            continue;
        }
        switch (b->buffer_id) {
        case HTTP_BUF_HOST:
            host = b;
            break;
        case HTTP_BUF_HOST_RAW:
            authority = b;
            break;
        case HTTP_BUF_URI_RAW:
            target = b;
            break;
        default:
            break;
        }
    }
    if (host != NULL) {
        ioc_field(w, meta, IOC_DOMAIN, host->data, host->length);
    }
    if (target == NULL || target->length > IOC_URL_MAX) {
        return;
    }
    if ((ctx->uri_flags & HTTP_URI_F_ABSOLUTE) != 0U) {
        ioc_field(w, meta, IOC_URL, target->data, target->length);
    } else if (target->data[0] == (uint8_t)'/' && authority != NULL &&
               7U + authority->length <= IOC_URL_MAX - target->length) {
        uint8_t url[IOC_URL_MAX];
        memcpy(url, "http://", 7U);
        memcpy(url + 7U, authority->data, authority->length);
        memcpy(url + 7U + authority->length, target->data, target->length);
        ioc_field(w, meta, IOC_URL, url, 7U + authority->length + target->length);
    }
}

static void http_emit(void *arg, const struct http_txn_view *txn)
{
    struct service_worker *w = arg;
    if (transaction_ready(w)) {
        uint32_t size = 0U;
        if (http_txn_encode(txn, wall_ns(txn->req_tsc), w->event, sizeof(w->event), &size)) {
            (void)submit(w, size);
        } else {
            w->errors++;
        }
    }
}

static void http2_emit(void *arg, const struct http2_txn *txn)
{
    struct service_worker *w = arg;
    if (transaction_ready(w)) {
        uint32_t size = 0U;
        if (http2_encode(txn, wall_ns(txn->http.req_tsc), w->event, sizeof(w->event), &size)) {
            (void)submit(w, size);
        } else {
            w->errors++;
        }
    }
}

static uint64_t http_file(void *arg, const struct http_file_event *event)
{
    (void)arg;
    return file_restore_http(restoration, event);
}

static void http_detect(void *arg, const struct http_detect_ctx *ctx)
{
    struct service_worker *w = arg;
    http_ioc(w, ctx);
    static const uint8_t ids[HTTP_BUF_COUNT] = {
        [HTTP_BUF_URI - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_URI,
        [HTTP_BUF_METHOD - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_METHOD,
        [HTTP_BUF_HEADER - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_HEADER,
        [HTTP_BUF_HOST - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_HOST,
        [HTTP_BUF_USER_AGENT - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_USER_AGENT,
        [HTTP_BUF_REQUEST_BODY - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_REQUEST_BODY,
        [HTTP_BUF_STAT_CODE - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_STAT_CODE,
        [HTTP_BUF_RESPONSE_BODY - HTTP_BUF_METHOD] = RULE_BUFFER_HTTP_RESPONSE_BODY,
    };
    if (!w->web_collect) {
        return;
    }
    uint32_t idx = 0U;
    while (idx < w->web_views && w->web_view[idx].txn != ctx->txn_seq) {
        idx++;
    }
    if (idx == ENGINE_MAX_VIEWS) {
        w->web_buffer_limits++;
        return;
    }
    struct service_http_view *view = &w->web_view[idx];
    if (idx == w->web_views) {
        view->txn = ctx->txn_seq;
        memset(view->buffers, 0, sizeof(view->buffers));
        view->response = (struct detect_buf){0};
    }
    for (uint16_t i = 0U; i < ctx->count; i++) {
        const struct detect_buf *src = &ctx->bufs[i];
        if (src->buffer_id < HTTP_BUF_METHOD || src->buffer_id >= HTTP_BUF_END) {
            continue;
        }
        const uint8_t id = ids[src->buffer_id - HTTP_BUF_METHOD];
        if (id == 0U || !detect_buf_valid(src)) {
            continue;
        }
        if (idx == w->web_views) {
            w->web_views++;
        }
        const bool response = id == RULE_BUFFER_HTTP_RESPONSE_BODY;
        struct detect_buf *dst = response ? &view->response : &view->buffers[id];
        uint8_t *data = view->data[response ? RULE_BUFFER_HTTP_STAT_CODE : id - 1U];
        const uint32_t start = ctx->kind == HTTP_DETECT_BODY ? dst->length : 0U;
        const uint32_t size = RTE_MIN(src->length, SERVICE_HTTP_BUF_BYTES - start);
        if (size != 0U) {
            memcpy(data + start, src->data, size);
        }
        w->web_buffer_limits += size != src->length;
        (void)detect_buf_init(dst, id, data, start + size,
                              src->flags | (size != src->length ? DETECT_BUF_F_TRUNCATED : 0U) |
                                  (start != 0U ? dst->flags : 0U));
    }
}

static bool dns_emit(void *arg, const struct dns_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, dns_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                      sizeof(w->event), w->scratch, sizeof(w->scratch)));
}

static void dns_detect(void *arg, const struct dp_flow *flow, const struct detect_buf *query)
{
    struct service_worker *w = arg;
    if (intel != NULL && w->packet_meta != NULL && flow == w->packet_meta->flow &&
        (query->flags & DETECT_BUF_F_TRUNCATED) == 0U) {
        ioc_field(w, w->packet_meta, IOC_DOMAIN, query->data, query->length);
    }
    if (!w->web_collect || w->packet_meta == NULL || flow != w->packet_meta->flow ||
        w->dns_views >= ENGINE_MAX_VIEWS || query->length > sizeof(w->dns_names[0])) {
        return;
    }
    const uint32_t i = w->dns_views++;
    memcpy(w->dns_names[i], query->data, query->length);
    (void)detect_buf_init(&w->dns_buffers[i], RULE_BUFFER_DNS_QUERY, w->dns_names[i], query->length,
                          query->flags);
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

static void file_detect(struct service_worker *w, uint64_t session, const uint8_t *data,
                        uint32_t length, uint16_t flags)
{
    if (!w->web_collect || w->packet_meta->flow == NULL ||
        session != w->packet_meta->flow->cl0.session_id || length == 0U || data == NULL) {
        return;
    }
    if (w->file_views == ENGINE_MAX_VIEWS) {
        w->web_buffer_limits++;
        return;
    }
    const uint32_t i = w->file_views++;
    const uint32_t copied = RTE_MIN(length, sizeof(w->file_bytes[i]));
    memcpy(w->file_bytes[i], data, copied);
    w->web_buffer_limits += copied != length;
    (void)detect_buf_init(&w->file_buffers[i], RULE_BUFFER_FILE_DATA, w->file_bytes[i], copied,
                          flags | (copied != length ? DETECT_BUF_F_TRUNCATED : 0U));
}

static uint16_t app_buffer_id(uint16_t id)
{
    switch (id) {
    case FTP_BUF_COMMAND:
        return RULE_BUFFER_FTP_COMMAND;
    case FTP_BUF_REPLY:
        return RULE_BUFFER_FTP_REPLY;
    case FTP_BUF_FILENAME:
        return RULE_BUFFER_FTP_FILENAME;
    case FTP_BUF_DATA:
        return RULE_BUFFER_FTP_DATA;
    case SMB_BUF_USER:
        return RULE_BUFFER_SMB_USER;
    case SMB_BUF_DOMAIN:
        return RULE_BUFFER_SMB_DOMAIN;
    case SMB_BUF_HOST:
        return RULE_BUFFER_SMB_HOST;
    case SMB_BUF_SHARE:
        return RULE_BUFFER_SMB_SHARE;
    case SMB_BUF_FILENAME:
        return RULE_BUFFER_SMB_FILENAME;
    case SMB_BUF_DATA:
        return RULE_BUFFER_SMB_DATA;
    case REMOTE_BUFFER_ID(REMOTE_CLIENT_VER):
        return RULE_BUFFER_REMOTE_CLIENT_VER;
    case REMOTE_BUFFER_ID(REMOTE_SERVER_VER):
        return RULE_BUFFER_REMOTE_SERVER_VER;
    case REMOTE_BUFFER_ID(REMOTE_HASSH):
        return RULE_BUFFER_REMOTE_HASSH;
    case REMOTE_BUFFER_ID(REMOTE_HASSH_SERVER):
        return RULE_BUFFER_REMOTE_HASSH_SERVER;
    case REMOTE_BUFFER_ID(REMOTE_USER):
        return RULE_BUFFER_REMOTE_USER;
    case REMOTE_BUFFER_ID(REMOTE_SECURITY):
        return RULE_BUFFER_REMOTE_SECURITY;
    case DB_BUFFER_USER:
        return RULE_BUFFER_DB_USER;
    case DB_BUFFER_NAME:
        return RULE_BUFFER_DB_NAME;
    case DB_BUFFER_SQL:
        return RULE_BUFFER_DB_SQL;
    case AUTH_BUFFER_USER:
        return RULE_BUFFER_AUTH_USER;
    case AUTH_BUFFER_DOMAIN:
        return RULE_BUFFER_AUTH_DOMAIN;
    case AUTH_BUFFER_SERVICE:
        return RULE_BUFFER_AUTH_SERVICE;
    case AUTH_BUFFER_CALLING:
        return RULE_BUFFER_AUTH_CALLING;
    default:
        return RULE_BUFFER_COUNT;
    }
}

static void app_detect(void *arg, struct dp_flow *flow, uint8_t direction,
                       const struct detect_buf *buffer)
{
    struct service_worker *w = arg;
    (void)direction;
    const uint16_t id = app_buffer_id(buffer->buffer_id);
    if (!w->web_collect || flow != w->packet_meta->flow || id == RULE_BUFFER_COUNT ||
        !detect_buf_valid(buffer)) {
        return;
    }
    uint32_t index = w->app_views == 0U ? 0U : w->app_views - 1U;
    struct service_app_view *view = &w->app_view[index];
    for (uint32_t i = 0U; w->app_views != 0U && i < view->count; ++i) {
        if (view->buffers[i].buffer_id == id) {
            index++;
            break;
        }
    }
    if (index == ENGINE_MAX_VIEWS) {
        w->web_buffer_limits++;
        return;
    }
    view = &w->app_view[index];
    if (index == w->app_views) {
        w->app_views++;
        view->count = 0U;
        view->used = 0U;
    }
    const bool file = id == RULE_BUFFER_FTP_DATA || id == RULE_BUFFER_SMB_DATA;
    if (view->count + (file ? 2U : 1U) > RTE_DIM(view->buffers)) {
        w->web_buffer_limits++;
        return;
    }
    uint8_t *data = view->bytes + view->used;
    const uint32_t copied = RTE_MIN(buffer->length, sizeof(view->bytes) - view->used);
    if (copied != 0U) {
        memcpy(data, buffer->data, copied);
    }
    w->web_buffer_limits += copied != buffer->length;
    view->used += copied;
    const uint16_t flags = buffer->flags | (copied != buffer->length ? DETECT_BUF_F_TRUNCATED : 0U);
    (void)detect_buf_init(&view->buffers[view->count++], id, data, copied, flags);
    if (file) {
        (void)detect_buf_init(&view->buffers[view->count++], RULE_BUFFER_FILE_DATA, data, copied,
                              flags);
    }
}

static uint64_t mail_file(void *arg, const struct mail_file_event *event)
{
    if (event->type == MAIL_FILE_DATA) {
        const uint16_t invalid =
            MAIL_FILE_F_GAP | MAIL_FILE_F_ERROR | MAIL_FILE_F_TRUNCATED | MAIL_FILE_F_LIMIT;
        file_detect(arg, event->session_id, event->data, event->length,
                    event->flags & invalid ? DETECT_BUF_F_TRUNCATED : 0U);
    }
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

static bool remote_emit(void *arg, const struct remote_record *record)
{
    struct service_worker *w = arg;
    if (!transaction_ready(w)) {
        return false;
    }
    const size_t length =
        remote_record_event(record, wall_ns(record->tsc), w->lcore, w->event, sizeof(w->event));
    if (length != 0U && !record->is_final) {
        struct dp_event_header header;
        if (dp_event_header_decode(w->event, length, &header) != DP_EVENT_OK) {
            return false;
        }
        header.flags |= DP_XDR_EVENT_REMOTE_SNAPSHOT;
        if (dp_event_header_encode(w->event, &header) != DP_EVENT_OK) {
            return false;
        }
    }
    return submit(w, length);
}

static bool db_emit(void *arg, const struct db_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) && submit(w, db_record_event(record, wall_ns(record->tsc), w->lcore,
                                                             w->event, sizeof(w->event)));
}

static bool auth_emit(void *arg, const struct auth_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, auth_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                       sizeof(w->event)));
}

static bool ftp_emit(void *arg, const struct ftp_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, ftp_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                      sizeof(w->event)));
}

static void ftp_file(void *arg, const struct ftp_file *event)
{
    (void)arg;
    file_restore_ftp(restoration, event);
}

static bool smb_emit(void *arg, const struct smb_record *record)
{
    struct service_worker *w = arg;
    return transaction_ready(w) &&
           submit(w, smb_record_event(record, wall_ns(record->tsc), w->lcore, w->event,
                                      sizeof(w->event)));
}

static void smb_file(void *arg, const struct smb_file_chunk *event)
{
    (void)arg;
    file_restore_smb(restoration, event);
}

static uint32_t detect_buffers_next(void *arg, uint32_t index, struct detect_buf *out,
                                    uint32_t capacity)
{
    const struct service_worker *w = arg;
    if (capacity == 0U) {
        return 0U;
    }
    if (index < w->dns_views) {
        out[0] = w->dns_buffers[index];
        return 1U;
    }
    index -= w->dns_views;
    if (index == 0U && w->secure_count != 0U) {
        const uint32_t n = RTE_MIN(capacity, w->secure_count);
        memcpy(out, w->secure_buffers, n * sizeof(*out));
        return n;
    }
    index -= w->secure_count != 0U;
    if (index < w->app_views) {
        const struct service_app_view *view = &w->app_view[index];
        const uint32_t n = RTE_MIN(capacity, view->count);
        memcpy(out, view->buffers, n * sizeof(*out));
        return n;
    }
    index -= w->app_views;
    if (index < w->file_views) {
        out[0] = w->file_buffers[index];
        return 1U;
    }
    index -= w->file_views;
    if (index >= w->web_views) {
        return 0U;
    }
    const struct service_http_view *view = &w->web_view[index];
    uint32_t n = 0U;
    for (uint32_t id = 1U; id < RTE_DIM(view->buffers) && n < capacity; id++) {
        if (view->buffers[id].data != NULL) {
            out[n++] = view->buffers[id];
        }
    }
    if (view->response.data != NULL && n < capacity) {
        out[n++] = view->response;
        if (n < capacity) {
            out[n] = view->response;
            out[n++].buffer_id = RULE_BUFFER_FILE_DATA;
        }
    }
    return n;
}

static uint32_t detect_buffers(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *m,
                               struct detect_buf *out, uint32_t capacity)
{
    struct service_worker *w = arg;
    uint32_t n = 0U;
    if (capacity != 0U && m->payload_length <= sizeof(w->scratch) &&
        packet->nb_segs <= DP_DECODE_MAX_SEGS) {
        const uint8_t *data =
            m->payload_length == 0U
                ? NULL
                : rte_pktmbuf_read(packet, m->payload_offset, m->payload_length, w->scratch);
        n += detect_buf_init(out, RULE_BUFFER_PAYLOAD, data, m->payload_length,
                             m->flags & PKT_META_F_TRUNCATED ? DETECT_BUF_F_TRUNCATED : 0U);
    }
    return n + detect_buffers_next(w, 0U, out + n, capacity - n);
}

static bool captured_ns(const struct rte_mbuf *packet, uint64_t *ns)
{
    if ((packet->ol_flags & pcap_timestamp_flag) != 0U) {
        const uint64_t us =
            *RTE_MBUF_DYNFIELD(packet, pcap_timestamp_offset, const rte_mbuf_timestamp_t *);
        if (us <= UINT64_MAX / 1000U) {
            *ns = us * 1000U;
            return true;
        }
    }
    return false;
}

static void detect_context(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *meta,
                           struct engine_context *ctx)
{
    (void)arg;
    *ctx = (struct engine_context){0};
    if (tcp_state_offset >= 0) {
        const uint8_t state = *RTE_MBUF_DYNFIELD(packet, tcp_state_offset, const uint8_t *);
        if (state != FLOW_RULE_TCP_UNKNOWN) {
            ctx->flags |= ENGINE_STATE_KNOWN;
            if (state == FLOW_RULE_TCP_ESTABLISHED) {
                ctx->flags |= ENGINE_ESTABLISHED;
            }
        }
    }
    if (pcap_timestamp_flag != 0U) {
        if (captured_ns(packet, &ctx->time_ns)) {
            ctx->flags |= ENGINE_TIME_KNOWN;
        }
        return;
    }
    ctx->time_ns = pkt_tsc_to_ns(meta->timestamp_tsc, clock_anchor.hz);
    ctx->flags |= ENGINE_TIME_KNOWN;
}

struct service_alert {
    struct service_worker *worker;
    const struct engine_context *context;
};

static void detect_alert(void *arg, const struct engine_alert *alert)
{
    const struct service_alert *source = arg;
    struct service_worker *w = source->worker;
    const struct pkt_meta *m = alert->meta;
    if (m->flow == NULL || !transaction_ready(w)) {
        return;
    }
    const uint32_t txn = rte_cpu_to_le_32(m->flow->cl3.alert_count);
    const uint32_t sid = rte_cpu_to_le_32(alert->sid);
    const uint64_t ts = rte_cpu_to_le_64(pcap_timestamp_flag != 0U && source->context != NULL &&
                                                 (source->context->flags & ENGINE_TIME_KNOWN) != 0U
                                             ? source->context->time_ns
                                             : wall_ns(m->timestamp_tsc));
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
        {DP_XDR_ALERT_FIELD_CATEGORY, alert->classtype.length,
         alert->rule_bytes + alert->classtype.offset},
    };
    size_t body;
    if (dp_event_tlvs_encode(
            w->event + DP_EVENT_HEADER_SIZE, sizeof(w->event) - DP_EVENT_HEADER_SIZE, fields,
            RTE_DIM(fields) - (alert->classtype.length == 0U), &body) != DP_EVENT_OK) {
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

static void detect_inline_alert(void *arg, const struct engine_alert *alert)
{
    struct service_alert source = {.worker = arg};
    detect_alert(&source, alert);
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
            struct dp_flow *flow = p->meta.flow;
            if (flow == NULL || flow->cl2.txn_seq != UINT32_MAX) {
                if (flow != NULL) {
                    p->dhcp.txn_seq = ++flow->cl2.txn_seq;
                }
                basic_emit(w, &p->dhcp);
            } else {
                w->errors++;
            }
        }
        for (uint16_t j = 0U; j < p->count; j++) {
            struct service_alert source = {w, &p->context};
            engine_report_deferred(w->detect.worker, p->matches[j], &p->meta, detect_alert,
                                   &source);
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

static void quic_packet(struct service_worker *w, struct rte_mbuf *packet);
static void auth_packet(struct service_worker *w, struct rte_mbuf *packet);
static void ftp_packet(struct service_worker *w, struct rte_mbuf *packet);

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
        struct dp_stage_ctx tcp_ctx = *ctx;
        tcp_ctx.user_data = &w->tcp;
        struct dp_stage_ctx dns_ctx = *ctx;
        dns_ctx.user_data = w->dns;
        w->web_views = 0U;
        w->dns_views = 0U;
        w->secure_count = 0U;
        w->file_views = 0U;
        w->app_views = 0U;
        w->packet_meta = meta;
        if (!captured_ns(packet, &w->packet_ns)) {
            w->packet_ns = wall_ns(meta->timestamp_tsc);
        }
        w->web_collect = w->detect.worker != NULL;
        if (intel != NULL && meta->flow != NULL && (packet->ol_flags & new_flow_flag) != 0U) {
            const struct ioc_inputs input = {.new_flow = true};
            ioc_worker_match(&w->ioc, meta, &input);
        }
        (void)dp_dns_stage.process(&dns_ctx, &packet, 1U, &next[i]);
        ftp_packet(w, packet);
        (void)dp_tcp_reasm_stage.process(&tcp_ctx, &packet, 1U, &next[i]);
        quic_packet(w, packet);
        auth_packet(w, packet);
        w->web_collect = false;
        w->packet_meta = NULL;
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
    struct service_worker *w = ctx->user_data;
    struct dp_stage_ctx tcp_ctx = *ctx;
    tcp_ctx.user_data = &w->tcp;
    dp_tcp_reasm_stage.timer(&tcp_ctx, now);
    dns_worker_timer(w->dns, now);
    ftp_expect_tick(w->ftp, now, 4U);
    complete_pending(w, DP_MAX_BURST);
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

static void http_feed(struct service_http *web, const uint8_t *data, uint32_t length, uint8_t dir,
                      uint64_t tsc)
{
    if (web->http2) {
        (void)http2_parse(&web->session.h2, data, length, dir, tsc);
    } else {
        (void)http_session_parse(&web->session.h1, data, length, dir, tsc);
    }
}

static void http_select(struct service_worker *w, struct service_http *web, struct dp_flow *flow,
                        bool h2)
{
    web->probing = false;
    web->http2 = h2;
    if (h2) {
        http2_init(&web->session.h2, &w->http2, flow->cl0.session_id);
    } else {
        http_session_init(&web->session.h1, &w->http, flow, 0U);
    }
    if (web->probe_size != 0U) {
        http_feed(web, web->probe, web->probe_size, PKT_DIR_C2S, web->probe_tsc);
    }
}

static bool http2_prefix(const uint8_t *data, uint32_t length)
{
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    return length != 0U && memcmp(data, preface, RTE_MIN(length, sizeof(preface) - 1U)) == 0;
}

static bool http_reasm(struct service_worker *w, struct dp_flow *flow, uint8_t dir,
                       const uint8_t *data, uint32_t length)
{
    const uint32_t index = flow_worker_index(w->flow, flow);
    uint16_t slot = w->flow_slots[index].web_slot;
    if (slot == 0U) {
        if (data == NULL) {
            return false;
        }
        struct pkt_flow_key key;
        const uint32_t app = flow->cl2.app_id;
        const bool h2 = app == HTTP2_APP_PROTO_ID;
        const bool h1 = app == HTTP_APP_PROTO_ID || http_probe(data, length);
        if (!h2 && !h1 && !http2_prefix(data, length)) {
            return false;
        }
        slot = w->web_free;
        if (slot == 0U) {
            w->web_full++;
            return true;
        }
        struct service_http *web = &w->web[slot - 1U];
        w->web_free = web->next;
        w->flow_slots[index].web_slot = slot;
        const bool response = length >= 5U && memcmp(data, "HTTP/", 5U) == 0;
        web->flip = response && dir == 0U;
        web->probe_size = 0U;
        web->probe_tsc = flow->cl0.last_tsc;
        if (flow_worker_origin_key(w->flow, flow, &key)) {
            const uint16_t src = rte_be_to_cpu_16(key.src_port);
            const uint16_t dst = rte_be_to_cpu_16(key.dst_port);
            if ((src == 80U) != (dst == 80U)) {
                web->flip = src == 80U;
            }
        }
        web->probing = !h2 && !response && (dir ^ web->flip) == PKT_DIR_C2S;
        if (!web->probing) {
            http_select(w, web, flow, h2);
        }
    }
    struct service_http *web = &w->web[slot - 1U];
    dir ^= web->flip;
    if (web->probing) {
        if (data != NULL && dir == PKT_DIR_C2S) {
            const uint32_t old_size = web->probe_size;
            const uint32_t copy = RTE_MIN(length, sizeof(web->probe) - web->probe_size);
            memcpy(web->probe + web->probe_size, data, copy);
            web->probe_size += (uint16_t)copy;
            bool headers = false;
            for (uint32_t i = RTE_MAX(old_size, 3U); i < web->probe_size; i++) {
                if (memcmp(web->probe + i - 3U, "\r\n\r\n", 4U) == 0) {
                    headers = true;
                    break;
                }
            }
            const bool prefix = http2_prefix(web->probe, web->probe_size);
            const bool h2 =
                (headers || prefix) && http2_parser_ops.probe(web->probe, web->probe_size);
            if (!h2 && web->probe_size < sizeof(web->probe) && (!headers || prefix)) {
                return true;
            }
            http_select(w, web, flow, h2);
            data += copy;
            length -= copy;
            if (length == 0U) {
                return true;
            }
        } else {
            http_select(w, web, flow, false);
        }
    }
    if (data == NULL) {
        if (web->http2) {
            http2_gap(&web->session.h2, length);
        } else {
            http_session_gap(&web->session.h1, dir, length);
        }
    } else {
        http_feed(web, data, length, dir, flow->cl0.last_tsc);
    }
    return true;
}

static void http_close(struct service_worker *w, struct dp_flow *flow)
{
    const uint32_t index = flow_worker_index(w->flow, flow);
    const uint16_t slot = w->flow_slots[index].web_slot;
    if (slot != 0U) {
        struct service_http *web = &w->web[slot - 1U];
        if (web->probing) {
            http_select(w, web, flow, false);
        }
        if (web->http2) {
            http2_end(&web->session.h2, HTTP_TXN_INCOMPLETE);
        } else {
            http_session_end(&web->session.h1);
        }
        web->next = w->web_free;
        w->web_free = slot;
        w->flow_slots[index].web_slot = 0U;
    }
}

static struct service_cert *queue_certificate(struct service_worker *w, const struct tls_cert *cert,
                                              size_t size)
{
    if (!cert->present || cert->self_signed_known || cert->der == NULL || cert->der_len == 0U ||
        cert->der_len > TLS_HANDSHAKE_MAX) {
        return NULL;
    }
    struct dp_event_header header;
    if (dp_event_header_decode(w->event, size, &header) != DP_EVENT_OK) {
        w->errors++;
        return NULL;
    }
    for (uint16_t i = 0U; i < SERVICE_CERT_SLOTS; ++i) {
        struct service_cert *slot = &w->certificates[i];
        if (atomic_load_explicit(&slot->length, memory_order_acquire) == 0U) {
            header.flags = SERVICE_CERT_PENDING | i;
            if (dp_event_header_encode(w->event, &header) != DP_EVENT_OK) {
                w->errors++;
                return NULL;
            }
            memcpy(slot->der, cert->der, cert->der_len);
            atomic_store_explicit(&slot->length, cert->der_len, memory_order_release);
            return slot;
        }
    }
    w->secure_full++;
    return NULL;
}

static bool prepare_service_event(void *ctx, const struct dp_output_event_view *view,
                                  dp_output_emit_prepared_fn emit, void *emit_context)
{
    struct dp_event_header header;
    if (dp_event_header_decode(view->event, view->length, &header) != DP_EVENT_OK) {
        return false;
    }
    if (header.type != DP_EVENT_XDR || (header.flags & SERVICE_CERT_PENDING) == 0U) {
        return xdr_prepare.process(ctx, view, emit, emit_context);
    }
    const unsigned index = header.flags & ~SERVICE_CERT_PENDING;
    if (header.lcore_id >= RTE_DIM(certificates_by_lcore) || index >= SERVICE_CERT_SLOTS ||
        certificates_by_lcore[header.lcore_id] == NULL || view->length > SERVICE_STRIDE) {
        return false;
    }
    struct service_cert *slot = &certificates_by_lcore[header.lcore_id][index];
    const uint32_t length = atomic_load_explicit(&slot->length, memory_order_acquire);
    if (length == 0U || length > sizeof(slot->der)) {
        return false;
    }
    struct tls_cert cert = {.der = slot->der, .der_len = length, .present = true};
    const bool known = tls_cert_verify_signature(&cert);
    atomic_store_explicit(&slot->length, 0U, memory_order_release);
    if (!known) {
        return xdr_prepare.process(ctx, view, emit, emit_context);
    }
    uint8_t event[SERVICE_STRIDE + 5U];
    memcpy(event, view->event, view->length);
    const uint8_t self_signed = cert.self_signed;
    const struct dp_event_tlv field = {DP_XDR_TLS_FIELD_TLS_CERT_SELF_SIGNED, 1U, &self_signed};
    size_t written;
    if (dp_event_tlvs_encode(event + view->length, sizeof(event) - view->length, &field, 1U,
                             &written) != DP_EVENT_OK) {
        return false;
    }
    header.length += (uint32_t)written;
    header.flags = 0U;
    struct dp_output_json json;
    if (dp_event_header_encode(event, &header) != DP_EVENT_OK ||
        !dp_output_serialize(event, header.length, &json)) {
        return false;
    }
    const struct dp_output_event_view verified = {event, header.length, &json};
    const bool ok = xdr_prepare.process(ctx, &verified, emit, emit_context);
    dp_output_json_clear(&json);
    return ok;
}

static bool secure_emit(void *arg, const struct tls_record *record)
{
    struct service_secure *s = arg;
    struct service_worker *w = s->worker;
    if (intel != NULL && record->txn_state == TLS_COMPLETE) {
        const struct pkt_meta *meta = w->packet_meta != NULL && w->packet_meta->flow == s->meta.flow
                                          ? w->packet_meta
                                          : &s->meta;
        if (!record->sni_cut) {
            ioc_field(w, meta, IOC_DOMAIN, record->sni.data, record->sni.len);
        }
        ioc_field(w, meta, IOC_TLS_JA3, record->ja3, strnlen(record->ja3, sizeof(record->ja3)));
        if (record->cert.present) {
            ioc_field(w, meta, IOC_CERT_SHA1, record->cert.sha1,
                      strnlen(record->cert.sha1, sizeof(record->cert.sha1)));
            ioc_field(w, meta, IOC_CERT_SHA256, record->cert.sha256,
                      strnlen(record->cert.sha256, sizeof(record->cert.sha256)));
        }
    }
    if (!transaction_ready(w)) {
        return false;
    }
    size_t size;
    s->meta.direction = s->state.tls.client_dir;
    if (!tls_event_encode(record, s->meta.flow->cl0.session_id, &s->meta, w->lcore, w->event,
                          sizeof(w->event), &size)) {
        w->errors++;
        return false;
    }
    struct service_cert *pending = queue_certificate(w, &record->cert, size);
    const bool ok = submit(w, size);
    if (!ok && pending != NULL) {
        atomic_store_explicit(&pending->length, 0U, memory_order_release);
    }
    return ok;
}

static bool quic_emit(void *arg, const struct quic_record *record)
{
    const struct service_secure *s = arg;
    struct service_worker *w = s->worker;
    if (!transaction_ready(w)) {
        return false;
    }
    size_t size;
    if (!quic_event_encode(record, s->meta.flow->cl0.session_id, &s->meta, 0U, w->event,
                           sizeof(w->event), &size)) {
        w->errors++;
        return false;
    }
    return submit(w, size);
}

static struct service_secure *secure_open(struct service_worker *w, struct dp_flow *flow,
                                          uint32_t index, bool quic)
{
    struct pkt_flow_key key;
    if (!flow_worker_origin_key(w->flow, flow, &key)) {
        return NULL;
    }
    const uint16_t slot = w->secure_free;
    if (slot == 0U) {
        w->secure_full++;
        return NULL;
    }
    struct service_secure *s = &w->secure[slot - 1U];
    w->secure_free = s->next;
    w->flow_slots[index].secure_slot = slot;
    s->worker = w;
    s->quic = quic;
    s->inspected = 0U;
    s->txn = 0U;
    s->now_ns = 0U;
    s->meta = (struct pkt_meta){.flow = flow, .key = key};
    if (w->packet_meta != NULL) {
        s->meta.port_id = w->packet_meta->port_id;
    }
    if (quic) {
        quic_session_init(&s->state.quic, w->quic, NULL, NULL, quic_emit, s);
    } else {
        tls_session_init(&s->state.tls, NULL, NULL, secure_emit, s);
    }
    return s;
}

static void secure_detect(struct service_secure *s)
{
    static const enum tls_buffer sources[] = {TLS_BUF_SNI, TLS_BUF_JA3, TLS_BUF_SUBJECT};
    static const uint16_t ids[] = {
        RULE_BUFFER_TLS_SNI,
        RULE_BUFFER_JA3_HASH,
        RULE_BUFFER_TLS_CERT_SUBJECT,
    };
    struct service_worker *w = s->worker;
    if (!w->web_collect || w->packet_meta->flow != s->meta.flow) {
        return;
    }
    if (!s->quic && s->txn != s->state.tls.record.txn_seq) {
        s->txn = s->state.tls.record.txn_seq;
        s->inspected = 0U;
    }
    w->secure_count = 0U;
    const uint32_t count = s->quic ? 1U : RTE_DIM(sources);
    for (uint32_t i = 0U; i < count; i++) {
        struct detect_buf buf;
        if ((s->inspected & (1U << i)) != 0U ||
            !(s->quic ? quic_detect_sni(&s->state.quic.record, &buf)
                      : tls_detect_buffer(&s->state.tls.record, sources[i], &buf))) {
            continue;
        }
        buf.buffer_id = ids[i];
        w->secure_buffers[w->secure_count++] = buf;
        s->inspected |= (uint8_t)(1U << i);
    }
}

static bool tls_stream(struct service_worker *w, struct dp_flow *flow, uint8_t dir,
                       const uint8_t *data, uint32_t length)
{
    const uint32_t index = flow_worker_index(w->flow, flow);
    const uint16_t slot = w->flow_slots[index].secure_slot;
    struct service_secure *s;
    if (slot != 0U) {
        s = &w->secure[slot - 1U];
    } else {
        if (data == NULL || length == 0U ||
            tls_parser_registry[0].probe(data, length) == PROTO_PARSE_REJECT) {
            return false;
        }
        s = secure_open(w, flow, index, false);
        if (s == NULL) {
            return true;
        }
    }
    if (w->packet_meta != NULL && w->packet_meta->flow == flow) {
        s->now_ns = RTE_MAX(s->now_ns, w->packet_ns);
        s->meta.timestamp_tsc = w->packet_meta->timestamp_tsc;
    }
    tls_session_time(&s->state.tls, s->now_ns);
    if (data == NULL) {
        tls_parser_registry[0].gap(&s->state.tls);
    } else {
        struct proto_parse_ctx ctx = {.flow = flow, .session_state = &s->state.tls};
        const enum proto_parse_status status =
            proto_parser_run(tls_parser_registry[0].parser, &ctx, data, length, dir);
        if (status == PROTO_PARSE_OK || status == PROTO_PARSE_NEED_MORE) {
            secure_detect(s);
        }
    }
    return true;
}

static void quic_packet(struct service_worker *w, struct rte_mbuf *packet)
{
    const struct pkt_meta *meta = w->packet_meta;
    if (meta->flow == NULL || meta->key.l4_proto != 17U || meta->payload_length == 0U ||
        meta->payload_length > sizeof(w->scratch) || packet->nb_segs > DP_DECODE_MAX_SEGS ||
        (meta->flags & (PKT_META_F_TRUNCATED | PKT_META_F_FRAGMENT)) != 0U) {
        return;
    }
    const uint32_t index = flow_worker_index(w->flow, meta->flow);
    const uint16_t slot = w->flow_slots[index].secure_slot;
    if (slot == 0U && meta->direction != PKT_DIR_C2S) {
        return;
    }
    const uint8_t *data =
        rte_pktmbuf_read(packet, meta->payload_offset, meta->payload_length, w->scratch);
    if (data == NULL || (slot == 0U && quic_parser_registry[0].probe(data, meta->payload_length) !=
                                           PROTO_PARSE_OK)) {
        return;
    }
    struct service_secure *s =
        slot != 0U ? &w->secure[slot - 1U] : secure_open(w, meta->flow, index, true);
    if (s != NULL) {
        s->meta.timestamp_tsc = meta->timestamp_tsc;
        s->now_ns = RTE_MAX(s->now_ns, w->packet_ns);
        quic_session_time(&s->state.quic, s->now_ns);
        struct proto_parse_ctx ctx = {.flow = meta->flow, .session_state = &s->state.quic};
        const enum proto_parse_status status = proto_parser_run(
            quic_parser_registry[0].parser, &ctx, data, meta->payload_length, meta->direction);
        if (status == PROTO_PARSE_OK || status == PROTO_PARSE_NEED_MORE) {
            secure_detect(s);
        }
    }
}

static void secure_close(struct service_worker *w, uint32_t index)
{
    const uint16_t slot = w->flow_slots[index].secure_slot;
    if (slot == 0U) {
        return;
    }
    struct service_secure *s = &w->secure[slot - 1U];
    if (s->quic) {
        quic_session_end(&s->state.quic, false);
    } else {
        tls_session_end(&s->state.tls, false);
    }
    s->next = w->secure_free;
    w->secure_free = slot;
    w->flow_slots[index].secure_slot = 0U;
}

static struct service_parser parser_port(uint16_t port, uint8_t l4)
{
    static const struct {
        uint16_t port;
        uint8_t app, type;
    } tcp[] = {
        {22, SERVICE_APP_REMOTE, REMOTE_SSH},
        {23, SERVICE_APP_REMOTE, REMOTE_TELNET},
        {3389, SERVICE_APP_REMOTE, REMOTE_RDP},
        {5900, SERVICE_APP_REMOTE, REMOTE_VNC},
        {3306, SERVICE_APP_DB, DB_MYSQL},
        {5432, SERVICE_APP_DB, DB_PGSQL},
        {1433, SERVICE_APP_DB, DB_TDS},
        {1521, SERVICE_APP_DB, DB_TNS},
        {6379, SERVICE_APP_DB, DB_REDIS},
        {27017, SERVICE_APP_DB, DB_MONGODB},
        {389, SERVICE_APP_AUTH, AUTH_LDAP},
        {21, SERVICE_APP_FTP, FTP_CONTROL},
        {139, SERVICE_APP_SMB, 0},
        {445, SERVICE_APP_SMB, 0},
    };
    if (port == 88U && (l4 == 6U || l4 == 17U)) {
        return (struct service_parser){.app = SERVICE_APP_AUTH, .type = AUTH_KERBEROS};
    }
    if (l4 == 17U && (port == 1812U || port == 1813U)) {
        return (struct service_parser){.app = SERVICE_APP_AUTH, .type = AUTH_RADIUS};
    }
    if (l4 == 6U) {
        for (unsigned i = 0U; i < RTE_DIM(tcp); i++) {
            if (tcp[i].port == port) {
                return (struct service_parser){.app = tcp[i].app, .type = tcp[i].type};
            }
        }
    }
    return (struct service_parser){0};
}

static struct service_parser parser_route(const struct pkt_flow_key *key)
{
    const struct service_parser dst = parser_port(rte_be_to_cpu_16(key->dst_port), key->l4_proto);
    if (dst.app != SERVICE_APP_NONE) {
        return dst;
    }
    struct service_parser src = parser_port(rte_be_to_cpu_16(key->src_port), key->l4_proto);
    src.flip = src.app != SERVICE_APP_NONE;
    return src;
}

static void auth_packet(struct service_worker *w, struct rte_mbuf *packet)
{
    struct pkt_meta *m = pkt_meta_from_mbuf(packet);
    if (m->flow == NULL || m->key.l4_proto != 17U) {
        return;
    }
    const struct service_parser route = parser_route(&m->key);
    if (route.app != SERVICE_APP_AUTH) {
        return;
    }
    const uint32_t index = flow_worker_index(w->flow, m->flow);
    if (m->flow->cl2.parser_state != NULL && w->flow_slots[index].parser.app != SERVICE_APP_AUTH) {
        return;
    }
    const uint8_t dir = m->direction;
    const uint16_t app = m->app_proto_id;
    m->direction = route.flip ? PKT_DIR_S2C : PKT_DIR_C2S;
    m->app_proto_id = auth_registry[route.type].parser->app_proto_id;
    struct dp_stage_ctx ctx = {.user_data = w->auth};
    uint8_t next;
    (void)auth_stage.process(&ctx, &packet, 1U, &next);
    if (m->flow->cl2.parser_state != NULL) {
        w->flow_slots[index].parser = route;
    }
    m->direction = dir;
    m->app_proto_id = app;
}

static struct ftp_session *ftp_retry_claim(struct service_worker *w, struct pkt_meta *tagged,
                                           uint64_t ticket)
{
    if (ticket == UINT64_MAX) {
        return NULL;
    }
    const struct pkt_meta *meta = w->packet_meta;
    const uint64_t start = rte_rdtsc();
    const uint64_t budget = clock_anchor.hz / 500U;
    for (unsigned i = 0U; i < SERVICE_FTP_WAIT_POLLS; ++i) {
        if (i % SERVICE_FTP_RETRY_INTERVAL == 0U) {
            const bool predecessors_done =
                atomic_load_explicit(&ordered.tail, memory_order_acquire) >= ticket;
            *tagged = *meta;
            struct ftp_session *s = ftp_attach_packet(w->ftp, tagged, NULL, 0U);
            if (s != NULL || predecessors_done) {
                return s;
            }
            if (rte_rdtsc() - start >= budget) {
                break;
            }
        }
        rte_pause();
    }
    w->ftp_ordered_timeout++;
    return NULL;
}

static void ftp_packet(struct service_worker *w, struct rte_mbuf *packet)
{
    const struct pkt_meta *meta = w->packet_meta;
    if (meta->flow == NULL || (meta->key.l4_proto != 6U && meta->key.l4_proto != 17U) ||
        (meta->flags & (PKT_META_F_TRUNCATED | PKT_META_F_FRAGMENT)) != 0U) {
        return;
    }
    const uint32_t index = flow_worker_index(w->flow, meta->flow);
    struct service_parser *p = &w->flow_slots[index].parser;
    if ((p->app != SERVICE_APP_NONE && p->app != SERVICE_APP_FTP) ||
        (p->app == SERVICE_APP_NONE && meta->flow->cl2.parser_state != NULL) ||
        w->flow_slots[index].web_slot != 0U || w->flow_slots[index].secure_slot != 0U) {
        return;
    }
    const bool tcp = meta->key.l4_proto == 6U;
    const uint8_t *data = NULL;
    if (!tcp) {
        if (meta->payload_length < 2U || meta->payload_length > sizeof(w->scratch) ||
            packet->nb_segs > DP_DECODE_MAX_SEGS) {
            return;
        }
        data = rte_pktmbuf_read(packet, meta->payload_offset, meta->payload_length, w->scratch);
        if (data == NULL) {
            return;
        }
    } else if (p->app == SERVICE_APP_FTP) {
        return;
    }
    struct pkt_meta tagged = *meta;
    struct ftp_session *s =
        ftp_attach_packet(w->ftp, &tagged, data, tcp ? 0U : meta->payload_length);
    const uint16_t active_port = rte_cpu_to_be_16(20U);
    if (s == NULL && tcp &&
        (meta->app_proto_id == FTP_DATA_APP_ID ||
         (meta->app_proto_id == 0U &&
          (meta->key.src_port == active_port || meta->key.dst_port == active_port)))) {
        s = ftp_retry_claim(w, &tagged, *entry_ticket(packet));
    }
    if (s != NULL && p->app == SERVICE_APP_NONE) {
        *p = (struct service_parser){.app = SERVICE_APP_FTP,
                                     .flip = tagged.direction != meta->direction};
    }
}

static bool parser_stream(struct service_worker *w, struct dp_flow *flow, uint8_t dir,
                          const uint8_t *data, uint32_t length)
{
    const uint32_t index = flow_worker_index(w->flow, flow);
    struct service_parser *p = &w->flow_slots[index].parser;
    void *state = flow->cl2.parser_state;
    const uint64_t tsc = flow->cl0.last_tsc;
    if (p->app == SERVICE_APP_NONE) {
        if (state != NULL || data == NULL) {
            return false;
        }
        struct pkt_flow_key key;
        if (!flow_worker_origin_key(w->flow, flow, &key)) {
            return false;
        }
        struct service_parser route = parser_route(&key);
        const struct pkt_meta origin = {
            .key = key,
            .direction = route.flip,
            .timestamp_tsc = flow->cl0.first_tsc,
        };
        switch (route.app) {
        case SERVICE_APP_REMOTE:
            state = remote_session_init(w->remote, route.type, flow, &origin);
            break;
        case SERVICE_APP_DB:
            state = db_registry[route.type].session_init(w->db, route.type, flow, &origin);
            break;
        case SERVICE_APP_AUTH:
            state = auth_registry[route.type].session_init(w->auth, route.type, flow, &origin);
            break;
        case SERVICE_APP_SMB:
            state = smb_session_init(w->smb, flow, &origin);
            if (state != NULL &&
                rte_be_to_cpu_16(route.flip ? key.src_port : key.dst_port) == 445U) {
                route.ntlm = auth_ntlm_open(w->auth, flow, &origin);
            }
            break;
        default:
            return false;
        }
        if (state == NULL) {
            return true;
        }
        *p = route;
    }
    if (data == NULL) {
        switch (p->app) {
        case SERVICE_APP_REMOTE:
            remote_gap(state, tsc);
            break;
        case SERVICE_APP_DB:
            db_registry[p->type].gap(state, tsc);
            break;
        case SERVICE_APP_AUTH:
            auth_registry[p->type].gap(state, tsc);
            break;
        case SERVICE_APP_FTP:
            ftp_gap(state, tsc);
            break;
        case SERVICE_APP_SMB:
            smb_gap(state, tsc);
            auth_registry[AUTH_NTLM].gap(p->ntlm, tsc);
            break;
        }
        return true;
    }
    struct pkt_meta meta = {.timestamp_tsc = tsc, .flow = flow};
    dir ^= p->flip;
    switch (p->app) {
    case SERVICE_APP_REMOTE: {
        struct proto_parse_ctx ctx = {.flow = flow, .meta = &meta, .session_state = state};
        (void)proto_parser_run(remote_registry[p->type].parser, &ctx, data, length, dir);
        break;
    }
    case SERVICE_APP_DB:
        (void)db_feed(state, &meta, dir, data, length);
        break;
    case SERVICE_APP_AUTH:
        (void)auth_feed(state, &meta, dir, data, length);
        break;
    case SERVICE_APP_FTP:
        (void)ftp_process(state, data, length, dir, tsc);
        break;
    case SERVICE_APP_SMB:
        (void)smb_process(state, data, length, dir, tsc);
        if (p->ntlm != NULL) {
            (void)auth_feed(p->ntlm, &meta, dir, data, length);
        }
        break;
    }
    return true;
}

static void parser_close(struct service_worker *w, struct dp_flow *flow, uint32_t index,
                         enum flow_end_reason reason)
{
    const struct service_parser p = w->flow_slots[index].parser;
    void *state = flow->cl2.parser_state;
    const uint64_t tsc = flow->cl0.last_tsc;
    switch (p.app) {
    case SERVICE_APP_REMOTE:
        remote_session_free(state, REMOTE_INCOMPLETE, tsc);
        break;
    case SERVICE_APP_DB:
        db_registry[p.type].session_free(state, DB_INCOMPLETE, tsc);
        break;
    case SERVICE_APP_AUTH:
        auth_registry[p.type].session_free(state, AUTH_INCOMPLETE, tsc);
        break;
    case SERVICE_APP_FTP:
        ftp_session_free(state, reason == FLOW_END_FIN ? FTP_COMPLETE : FTP_INCOMPLETE, tsc);
        break;
    case SERVICE_APP_SMB:
        auth_registry[AUTH_NTLM].session_free(p.ntlm, AUTH_INCOMPLETE, tsc);
        smb_session_free(state, SMB_INCOMPLETE, tsc);
        break;
    }
    w->flow_slots[index].parser = (struct service_parser){0};
}

static void tcp_deliver(void *arg, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                        uint32_t length, enum tcp_reasm_delivery mode)
{
    struct service_worker *w = arg;
    const uint64_t tsc = flow->cl0.last_tsc;
    const uint8_t *stream = mode == TCP_REASM_STREAM ? data : NULL;
    struct pkt_flow_key key;
    const uint16_t dns_port = rte_cpu_to_be_16(53U);
    const bool dns_port_match = flow->cl2.parser_state == NULL &&
                                flow_worker_origin_key(w->flow, flow, &key) &&
                                (key.src_port == dns_port || key.dst_port == dns_port);
    if (dns_port_match || flow->cl2.app_id == DNS_APP_ID) {
        if (dns_port_match) {
            flow->cl2.app_id = DNS_APP_ID;
        }
        if (!dns_port_match && !flow_worker_origin_key(w->flow, flow, &key)) {
            return;
        }
        dir ^= key.src_port == dns_port;
        if (mode == TCP_REASM_STREAM) {
            (void)dns_tcp_stream(w->dns, flow, data, length, dir, tsc);
        } else {
            dns_tcp_gap(w->dns, flow, tsc);
        }
    } else if (!parser_stream(w, flow, dir, stream, length) &&
               !tls_stream(w, flow, dir, stream, length) &&
               !http_reasm(w, flow, dir, stream, length)) {
        (void)mail_reasm(w, flow, dir, stream, length);
    }
}

static void tcp_gap(void *arg, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t length)
{
    struct service_worker *w = arg;
    (void)seq;
    tcp_deliver(w, flow, dir, NULL, length, TCP_REASM_PACKET);
}

static void session_close(void *arg, struct dp_flow *flow, enum flow_end_reason reason)
{
    struct service_worker *w = arg;
    const uint32_t index = flow_worker_index(w->flow, flow);
    const struct service_flow_slot *slot = &w->flow_slots[index];
    if (slot->parser.app != SERVICE_APP_NONE || flow->cl2.app_id == DNS_APP_ID ||
        slot->web_slot != 0U ||
        (slot->secure_slot != 0U && !w->secure[slot->secure_slot - 1U].quic)) {
        w->errors += !tcp_reasm_flush(w->tcp.worker, flow);
    }
    w->errors += !tcp_reasm_release(w->tcp.worker, flow);
    http_close(w, flow);
    secure_close(w, index);
    parser_close(w, flow, index, reason);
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
        .capacity = w->flow_capacity,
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

static uint16_t session_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    uint64_t created;
    uint8_t tcp_states[DP_MAX_BURST];
    const int state_offset = tcp_state_offset;
    const uint16_t done = flow_stage_process_state(ctx, packets, count, next, &created,
                                                   state_offset < 0 ? NULL : tcp_states);
    for (uint16_t i = 0U; i < done; ++i) {
        if (next[i] == DP_NEXT_CONTINUE) {
            if (state_offset >= 0) {
                *RTE_MBUF_DYNFIELD(packets[i], state_offset, uint8_t *) = tcp_states[i];
            }
            packets[i]->ol_flags &= ~new_flow_flag;
            if ((created & (UINT64_C(1) << i)) != 0U) {
                packets[i]->ol_flags |= new_flow_flag;
            }
        }
    }
    return done;
}

static bool start_event_queue(struct service_worker *w, uint16_t lcore, int socket)
{
    w->lcore = lcore;
    w->arena = rte_malloc_socket("probe-events", SERVICE_QUEUE * SERVICE_STRIDE,
                                 RTE_CACHE_LINE_SIZE, socket);
    w->ioc =
        (struct ioc_worker){.table = service_intel_table(intel), .hit_key = ioc_hit, .user = w};
    return w->arena != NULL &&
           dp_output_queue_init(&w->queue, w->ready, w->recycle, w->arena,
                                SERVICE_QUEUE * SERVICE_STRIDE, SERVICE_QUEUE, SERVICE_STRIDE);
}

static bool start_worker(struct service_worker *w, uint16_t i, uint16_t lcore,
                         uint32_t flow_capacity)
{
    int socket = (int)rte_socket_id();
    w->index = i;
    if (!start_event_queue(w, lcore, socket)) {
        return false;
    }
    w->flow_capacity = flow_capacity;
    w->flow_slots = rte_zmalloc_socket("probe-flow-slots", sizeof(*w->flow_slots) * flow_capacity,
                                      RTE_CACHE_LINE_SIZE, socket);
    if (w->flow_slots == NULL) {
        return false;
    }
    w->app = app_ndpi_worker_create(SERVICE_STATE_FLOWS, clock_anchor.hz, socket);
    struct dns_config dns;
    dns_config_default(&dns, clock_anchor.hz);
    dns.socket_id = socket;
    dns.emit = dns_emit;
    dns.inspect = dns_detect;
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
    struct remote_config remote;
    remote_config_default(&remote, clock_anchor.hz);
    remote.emit = remote_emit;
    remote.inspect = app_detect;
    remote.arg = w;
    w->remote = remote_worker_create(&remote);
    struct db_config db;
    db_config_default(&db, clock_anchor.hz);
    db.emit = db_emit;
    db.inspect = app_detect;
    db.arg = w;
    w->db = db_worker_create(&db);
    struct auth_config auth;
    auth_config_default(&auth, clock_anchor.hz);
    auth.emit = auth_emit;
    auth.inspect = app_detect;
    auth.arg = w;
    w->auth = auth_worker_create(&auth);
    struct ftp_config ftp;
    ftp_config_default(&ftp, clock_anchor.hz);
    ftp.emit = ftp_emit;
    ftp.inspect = app_detect;
    ftp.file = ftp_file;
    ftp.arg = w;
    w->ftp = ftp_worker_create(&ftp, ftp_expectations);
    struct smb_config smb;
    smb_config_default(&smb, clock_anchor.hz);
    smb.emit = smb_emit;
    smb.inspect = app_detect;
    smb.file = smb_file;
    smb.arg = w;
    w->smb = smb_worker_create(&smb);
    const struct http_config web_cfg = {
        .tsc_hz = clock_anchor.hz,
        .emit = http_emit,
        .detect = http_detect,
        .file = http_file,
        .arg = w,
    };
    if (!http_worker_init(&w->http, &web_cfg)) {
        return false;
    }
    w->http2 = (struct http2_config){
        .tsc_hz = clock_anchor.hz,
        .inflate_worker = &w->http,
        .emit = http2_emit,
        .detect = http_detect,
        .arg = w,
    };
    w->web =
        rte_malloc_socket(NULL, SERVICE_HTTP_FLOWS * sizeof(*w->web), RTE_CACHE_LINE_SIZE, socket);
    if (w->web == NULL) {
        return false;
    }
    for (uint16_t slot = 1U; slot <= SERVICE_HTTP_FLOWS; slot++) {
        w->web[slot - 1U].next = slot == SERVICE_HTTP_FLOWS ? 0U : slot + 1U;
    }
    w->web_free = 1U;
    w->secure = rte_malloc_socket(NULL, SERVICE_SECURE_FLOWS * sizeof(*w->secure),
                                  RTE_CACHE_LINE_SIZE, socket);
    w->certificates = rte_malloc_socket(NULL, SERVICE_CERT_SLOTS * sizeof(*w->certificates),
                                        RTE_CACHE_LINE_SIZE, socket);
    w->quic = quic_worker_create();
    if (w->secure == NULL || w->quic == NULL || w->certificates == NULL ||
        lcore >= RTE_DIM(certificates_by_lcore)) {
        return false;
    }
    for (size_t slot = 0U; slot < SERVICE_CERT_SLOTS; ++slot) {
        atomic_init(&w->certificates[slot].length, 0U);
    }
    certificates_by_lcore[lcore] = w->certificates;
    for (uint16_t slot = 1U; slot <= SERVICE_SECURE_FLOWS; slot++) {
        w->secure[slot - 1U].next = slot == SERVICE_SECURE_FLOWS ? 0U : slot + 1U;
    }
    w->secure_free = 1U;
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
                engine_worker_create_deferred(rule_db, socket, true, SERVICE_STATE_FLOWS,
                                              collect_match),
            .buffers = detect_buffers,
            .buffers_next = detect_buffers_next,
            .context = detect_context,
            .alert = detect_inline_alert,
            .arg = w,
        };
        if (w->detect.worker == NULL) {
            return false;
        }
    }
    struct tcp_reasm_config tcp;
    tcp_reasm_config_default(&tcp, clock_anchor.hz);
    tcp.socket_id = socket;
    tcp.state_capacity = SERVICE_STATE_FLOWS;
    tcp.segment_capacity = 4U * SERVICE_STATE_FLOWS;
    const struct tcp_reasm_output sink = {.deliver = tcp_deliver, .gap = tcp_gap, .opaque = w};
    w->tcp.worker = tcp_reasm_worker_create(&tcp, &sink);
    w->tcp.timer_budget = 16U;
    return w->app != NULL && w->dns != NULL && w->mail != NULL && w->basic != NULL &&
           w->tcp.worker != NULL && w->remote != NULL && w->db != NULL && w->auth != NULL &&
           w->ftp != NULL && w->smb != NULL;
}

static bool owns_sessions(uint8_t role)
{
    return role == DP_LCORE_ROLE_RTC_WORKER || role == DP_LCORE_ROLE_WORKER ||
           role == DP_LCORE_ROLE_SESSION;
}

bool dp_service_start(const struct dp_conf *conf, const struct dp_lcore_plan *plan,
                      const char *device_id)
{
    struct dp_output_queue *queues[DP_CONF_MAX_LCORES + 1U];
    struct dp_xdr_identity id;
    struct timespec now;
    size_t count = 0U;
    if (conf->ports[0].kind == DP_PORT_PCAP &&
        rte_mbuf_dyn_rx_timestamp_register(&pcap_timestamp_offset, &pcap_timestamp_flag) != 0) {
        return false;
    }
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || !app_ndpi_init() ||
        !dp_xdr_identity_init(&id, device_id) || !start_rules(conf->detect_rules)) {
        return false;
    }
    if (rules.tcp_state) {
        const struct rte_mbuf_dynfield state = {
            .name = "probe_tcp_rule_state", .size = sizeof(uint8_t), .align = _Alignof(uint8_t)};
        tcp_state_offset = rte_mbuf_dynfield_register(&state);
        if (tcp_state_offset < 0) {
            return false;
        }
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
    if (conf->ioc_dir[0] != '\0') {
        const struct rte_mbuf_dynflag new_flow = {.name = "probe_ioc_new_flow"};
        const int flag = rte_mbuf_dynflag_register(&new_flow);
        intel = service_intel_open(conf->ioc_dir, (int)rte_socket_id());
        if (flag < 0 || intel == NULL ||
            !start_event_queue(&file_ioc_worker, (uint16_t)rte_lcore_id(), (int)rte_socket_id())) {
            return false;
        }
        new_flow_flag = UINT64_C(1) << (unsigned int)flag;
        queues[count++] = &file_ioc_worker.queue;
    }
    const struct file_restore_config file_cfg = {
        .max_bytes = SERVICE_FILE_BYTES,
        .active_files = SERVICE_FILE_SLOTS,
        .queue_slots = SERVICE_FILE_QUEUE,
        .idle_ns = UINT64_C(30000000000),
        .socket_id = (int)rte_socket_id(),
        .complete = intel == NULL ? NULL : file_ioc,
        .arg = &file_ioc_worker,
    };
    restoration = file_restore_create(&file_cfg);
    ftp_expectations = ftp_expect_create(SERVICE_FTP_EXPECTATIONS);
    if (ordered_dhcp == NULL || (rule_db != NULL && threshold == NULL) || restoration == NULL ||
        ftp_expectations == NULL) {
        return false;
    }
    stages[DECODE] = dp_decode_stage;
    stages[DECODE].process = ingress_process;
    stages[FLOW] = flow_table_stage;
    stages[FLOW].init = session_init;
    if (intel != NULL || tcp_state_offset >= 0) {
        stages[FLOW].process = session_process;
    }
    stages[APP] = app_ndpi_stage;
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
            if (!start_worker(w, i, plan->slots[i].lcore_id, conf->flow_capacity)) {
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
    xdr_prepare = dp_xdr_prepare(xdr);
    struct dp_output_config out_cfg = {.prepare = xdr_prepare};
    out_cfg.prepare.process = prepare_service_event;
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
        totals->web_full += w->web_full;
        totals->web_buffer_limits += w->web_buffer_limits;
        totals->secure_full += w->secure_full;
        totals->ftp_ordered_timeout += w->ftp_ordered_timeout;
        ok &= w->pending_head == w->pending_tail;
        if (w->flow != NULL) {
            const struct flow_worker_stats *s = flow_worker_stats(w->flow);
            totals->flow_created += s->created;
            totals->flow_evicted += s->evicted;
            totals->flow_expired += s->expired;
            totals->flow_active += s->active;
            flow_worker_flush(w->flow);
            totals->ended += s->expired + s->evicted + s->flushed + s->closed_fin + s->closed_rst;
            ok &= s->active == 0U && s->final_dropped == 0U;
        }
        dns_worker_destroy(w->dns, rte_rdtsc());
        w->dns = NULL;
        mail_worker_destroy(w->mail, rte_rdtsc());
        w->mail = NULL;
        http_worker_fini(&w->http);
        rte_free(w->web);
        quic_worker_destroy(w->quic);
        rte_free(w->secure);
        remote_worker_destroy(w->remote);
        db_worker_destroy(w->db);
        auth_worker_destroy(w->auth);
    }
    for (uint16_t i = 0U; i < worker_count; i++) {
        ftp_expect_tick(workers[i].ftp, UINT64_MAX, SERVICE_FTP_EXPECTATIONS);
        ftp_worker_destroy(workers[i].ftp);
        smb_worker_destroy(workers[i].smb);
    }
    ftp_expect_destroy(ftp_expectations);
    (void)file_restore_drain(restoration, SERVICE_FILE_QUEUE, wall_ns(rte_rdtsc()));
    file_restore_finish(restoration);
    file_restore_destroy(restoration);
    if (output != NULL) {
        struct dp_output_stats stats = {0};
        dp_output_stop(output, &stats);
        totals->clickhouse = stats.clickhouse_delivered;
        ok &= stats.invalid == 0U && stats.prepare_errors == 0U;
        if (clickhouse) {
            ok &= stats.clickhouse_errors == 0U && stats.spool_errors == 0U &&
                  stats.spool_pending == 0U;
            for (size_t i = 0U; i < RTE_DIM(stats.spool_dropped); i++) {
                ok &= stats.spool_dropped[i] == 0U;
            }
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
        rte_free(w->flow_slots);
        rte_free(w->certificates);
        rte_free(w->arena);
        rte_free(w->pending);
        ok &= w->errors == 0U;
    }
    engine_threshold_destroy(threshold);
    ok &= file_ioc_worker.errors == 0U;
    rte_free(file_ioc_worker.arena);
    service_intel_close(intel);
    basic_worker_destroy(ordered_dhcp);
    engine_db_destroy(rule_db);
    for (size_t i = 0U; i < rules.count; i++) {
        rule_free(rules.entries[i]);
    }
    dp_xdr_destroy(xdr);
    dp_xdr_file_sink_destroy(files);
    return ok && totals->ended == totals->final &&
           (!clickhouse || totals->clickhouse >= totals->written);
}
