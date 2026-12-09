/* author : devin_ai */
#define _GNU_SOURCE

#include "decode.h"
#include "dp_port.h"
#include "engine.h"
#include "flow.h"
#include "flow_table.h"
#include "gen/xdr_fields.h"
#include "rule_file.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <pcap/pcap.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_hash.h>
#include <rte_mbuf_dyn.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <yyjson.h>

#define REPLAY_FLOW_CAPACITY 65536U
#define REPLAY_FRAME_CAPACITY UINT16_MAX
#define REPLAY_EXIT_OK 0
#define REPLAY_EXIT_ERROR 1
#define REPLAY_EXIT_UNSUPPORTED 2

/* 回扫进程独占此状态 / State owned by one replay process. */
struct replay {
    struct engine_worker *engine;
    struct flow_worker *flows;
    struct rte_hash *sessions;
    const char *detect_mode;
    uint64_t first_ns, clock_ns, packet_ns, sequence;
    uint8_t payload[REPLAY_FRAME_CAPACITY];
    bool failed;
};

struct rule_set {
    struct rule **items;
    uint32_t *target_sids;
    size_t count, parsed_count, target_count, unsupported_count;
    const char *unsupported_reason;
    bool retro, reads_flowbits, needs_suricata, failed;
};

static bool supported(const struct rule *r)
{
    for (uint8_t i = 0; i < r->option_count; i++) {
        const struct rule_option *o = &r->options[i];
        if ((o->kind == RULE_KW_CONTENT && o->data.content.buffer != RULE_BUFFER_PAYLOAD) ||
            (o->kind == RULE_KW_PCRE && o->data.pcre.buffer != RULE_BUFFER_PAYLOAD) ||
            (o->kind == RULE_KW_FLOW &&
             (o->data.number &
              (RULE_FLOW_ONLY_STREAM | RULE_FLOW_ESTABLISHED | RULE_FLOW_NOT_ESTABLISHED)) != 0U))
            return false;
    }
    return !r->has_unsupported &&
           !(r->protocol.length == 4U &&
             strncasecmp((const char *)r->bytes + r->protocol.offset, "http", 4U) == 0);
}

static bool uses_flowbits(const struct rule *r, bool reads)
{
    for (uint8_t i = 0; i < r->option_count; i++) {
        const struct rule_option *o = &r->options[i];
        if (o->kind != RULE_KW_FLOWBITS)
            continue;
        const enum rule_flowbit_op op = o->data.flowbits.operation;
        if (reads
                ? (op == RULE_FLOWBIT_ISSET || op == RULE_FLOWBIT_ISNOTSET)
                : (op == RULE_FLOWBIT_SET || op == RULE_FLOWBIT_UNSET || op == RULE_FLOWBIT_TOGGLE))
            return true;
    }
    return false;
}

static void mark_unsupported(struct rule_set *set, const char *reason)
{
    set->needs_suricata = true;
    set->unsupported_count++;
    if (set->unsupported_reason == NULL)
        set->unsupported_reason = reason;
}

static void add_rule(const struct rule_record *record, void *arg)
{
    struct rule_set *set = arg;
    if (set->failed)
        return;
    if (record->status != RULE_OK) {
        fprintf(stderr, "Invalid rule on line %zu: %s\n", record->first_line, record->reason);
        set->failed = true;
        return;
    }
    set->parsed_count++;
    const bool target = set->retro || record->rule->tier == RULE_T3;
    if (!target && !uses_flowbits(record->rule, false))
        return;
    if (target) {
        if (set->target_count == ENGINE_MAX_RULES) {
            fprintf(stderr, "Replay rule capacity exceeded on line %zu\n", record->first_line);
            set->failed = true;
            return;
        }
        set->target_sids[set->target_count++] = record->rule->sid;
        set->reads_flowbits |= uses_flowbits(record->rule, true);
        if (!supported(record->rule)) {
            mark_unsupported(set,
                             "rule uses unsupported keywords, app-layer buffer, or stream state");
            return;
        }
    }
    if (set->needs_suricata)
        return;
    if (set->count == ENGINE_MAX_RULES ||
        rule_parse(record->text, record->length, &set->items[set->count], NULL) != RULE_OK) {
        fprintf(stderr, "Replay capacity exceeded or rule copy failed on line %zu\n",
                record->first_line);
        set->failed = true;
        return;
    }
    set->count++;
}

static bool prepare_rules(struct rule_set *set)
{
    for (size_t i = 0; i < set->count; i++) {
        struct rule *r = set->items[i];
        if (!set->retro && r->tier != RULE_T3 && set->reads_flowbits && !supported(r)) {
            fprintf(stderr, "Unsupported flowbits producer in mixed-tier rules: SID %u\n", r->sid);
            mark_unsupported(set, "flowbits producer rule is unsupported by native replay");
            return false;
        }
    }
    size_t kept = 0;
    for (size_t i = 0; i < set->count; i++) {
        struct rule *r = set->items[i];
        if (set->retro || r->tier == RULE_T3) {
            r->tier = RULE_T1;
        } else if (set->reads_flowbits) {
            /* 保留状态变更，不输出非 T3 告警 / Retain state changes without non-T3 alerts. */
            r->action = RULE_PASS;
        } else {
            rule_free(r);
            continue;
        }
        set->items[kept++] = r;
    }
    set->count = kept;
    return true;
}

static struct engine_db *load_rules(const char *path, struct rule_set *set)
{
    FILE *input = fopen(path, "rb");
    if (input == NULL) {
        perror(path);
        set->failed = true;
        return NULL;
    }
    struct rule_file parser = {0};
    uint8_t chunk[4096];
    size_t size;
    while (!set->failed && (size = fread(chunk, 1, sizeof(chunk), input)) != 0U)
        rule_file_feed(&parser, chunk, size, add_rule, set);
    rule_file_finish(&parser, add_rule, set);
    const bool failed = set->failed || ferror(input);
    fclose(input);
    if (failed || set->parsed_count == 0U) {
        if (!set->failed)
            fprintf(stderr, "Could not read a nonempty replay rule set from %s\n", path);
        set->failed = true;
        return NULL;
    }
    if (set->target_count == 0U || set->needs_suricata)
        return NULL;
    if (!prepare_rules(set))
        return NULL;
    struct engine_error err = {0};
    struct engine_db *db = engine_compile((const struct rule *const *)set->items, set->count, &err);
    if (db == NULL) {
        fprintf(stderr, "Cannot compile replay rule %zu: %s\n", err.rule_index, err.reason);
        mark_unsupported(set, err.reason != NULL ? err.reason : "engine compilation unsupported");
    }
    return db;
}

static const char *field(unsigned int id)
{
    const unsigned int index = id < DP_XDR_ALERT_FIELD_ALERT_ID
                                   ? id - DP_XDR_ALERT_FIELD_BASE
                                   : id - DP_XDR_ALERT_FIELD_ALERT_ID + DP_XDR_ALERT_FIELD_GEO_DST -
                                         DP_XDR_ALERT_FIELD_BASE + 1U;
    return dp_xdr_alert_fields[index].name;
}

static void emit(void *arg, const struct engine_alert *alert)
{
    struct replay *r = arg;
    if (r->failed)
        return;
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (doc == NULL) {
        r->failed = true;
        return;
    }
    yyjson_mut_val *obj = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, obj);
    const struct pkt_flow_key *key = &alert->meta->key;
    const bool v4 = key->ip_version == 4U;
    const void *src = v4 ? (const void *)&key->address.ipv4.src : key->address.ipv6.src;
    const void *dst = v4 ? (const void *)&key->address.ipv4.dst : key->address.ipv6.dst;
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN], session[24];
    snprintf(session, sizeof(session), "%" PRIu64, alert->session_id);
    const bool ok =
        inet_ntop(v4 ? AF_INET : AF_INET6, src, src_ip, sizeof(src_ip)) != NULL &&
        inet_ntop(v4 ? AF_INET : AF_INET6, dst, dst_ip, sizeof(dst_ip)) != NULL &&
        yyjson_mut_obj_add_str(doc, obj, field(DP_XDR_ALERT_FIELD_RECORD_TYPE), "alert") &&
        yyjson_mut_obj_add_str(doc, obj, field(DP_XDR_ALERT_FIELD_SESSION_ID), session) &&
        yyjson_mut_obj_add_uint(doc, obj, field(DP_XDR_ALERT_FIELD_TS), r->packet_ns) &&
        yyjson_mut_obj_add_uint(doc, obj, field(DP_XDR_ALERT_FIELD_OUT_SEQ), ++r->sequence) &&
        yyjson_mut_obj_add_str(doc, obj, field(DP_XDR_ALERT_FIELD_SRC_IP), src_ip) &&
        yyjson_mut_obj_add_str(doc, obj, field(DP_XDR_ALERT_FIELD_DST_IP), dst_ip) &&
        yyjson_mut_obj_add_uint(doc, obj, field(DP_XDR_ALERT_FIELD_SRC_PORT),
                                ntohs(key->src_port)) &&
        yyjson_mut_obj_add_uint(doc, obj, field(DP_XDR_ALERT_FIELD_DST_PORT),
                                ntohs(key->dst_port)) &&
        yyjson_mut_obj_add_uint(doc, obj, field(DP_XDR_ALERT_FIELD_PROTO), key->l4_proto) &&
        yyjson_mut_obj_add_uint(doc, obj, field(DP_XDR_ALERT_FIELD_RULE_ID), alert->sid) &&
        yyjson_mut_obj_add_strn(doc, obj, field(DP_XDR_ALERT_FIELD_RULE_NAME),
                                (const char *)alert->rule_bytes + alert->msg.offset,
                                alert->msg.length) &&
        yyjson_mut_obj_add_strn(doc, obj, field(DP_XDR_ALERT_FIELD_CATEGORY),
                                (const char *)alert->rule_bytes + alert->classtype.offset,
                                alert->classtype.length) &&
        yyjson_mut_obj_add_str(doc, obj, "detect_mode", r->detect_mode) &&
        yyjson_mut_obj_add_uint(doc, obj, "rule_rev", alert->rev);
    yyjson_mut_val *hits = ok ? yyjson_mut_obj_add_arr(doc, obj, "hits") : NULL;
    r->failed = hits == NULL;
    for (uint8_t i = 0; !r->failed && i < alert->hit_count; i++) {
        const struct engine_hit *h = &alert->hits[i];
        yyjson_mut_val *hit = yyjson_mut_arr_add_obj(doc, hits);
        r->failed = !yyjson_mut_obj_add_uint(doc, hit, "buffer", h->buffer_id) ||
                    !yyjson_mut_obj_add_uint(doc, hit, "start", h->start) ||
                    !yyjson_mut_obj_add_uint(doc, hit, "end", h->end);
    }
    yyjson_write_err err;
    if (!r->failed)
        r->failed = !yyjson_mut_write_fp(stdout, doc, 0, NULL, &err) || putchar('\n') == EOF;
    yyjson_mut_doc_free(doc);
}

static bool release_session(void *arg, const struct flow_session_record *record)
{
    struct replay *r = arg;
    void *flow = NULL;
    if (rte_hash_lookup_data(r->sessions, &record->session_id, &flow) >= 0) {
        engine_flow_release(r->engine, flow);
        (void)rte_hash_del_key(r->sessions, &record->session_id);
    }
    return true;
}

static void scan(struct replay *r, struct rte_mbuf *packet, uint64_t ns)
{
    struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
    pkt_meta_init(meta);
    if (dp_decode_packet(packet, meta, NULL) != DP_DECODE_OK)
        return;
    r->packet_ns = ns;
    uint64_t relative = ns >= r->first_ns ? ns - r->first_ns : 0U;
    if (relative > r->clock_ns)
        r->clock_ns = relative;
    meta->timestamp_tsc = r->clock_ns;
    struct flow_packet info = {0};
    (void)flow_packet_from_mbuf(packet, meta, &info);
    flow_worker_process_ex(r->flows, &meta, &info, 1);
    if (meta->flow != NULL &&
        rte_hash_add_key_data(r->sessions, &meta->flow->cl0.session_id, meta->flow) < 0) {
        r->failed = true;
        return;
    }
    struct detect_buf buf;
    const void *payload =
        meta->payload_length <= sizeof(r->payload)
            ? rte_pktmbuf_read(packet, meta->payload_offset, meta->payload_length, r->payload)
            : NULL;
    const bool have_buf =
        payload != NULL &&
        detect_buf_init(&buf, RULE_BUFFER_PAYLOAD, payload, meta->payload_length,
                        meta->flags & PKT_META_F_TRUNCATED ? DETECT_BUF_F_TRUNCATED : 0);
    const struct engine_context ctx = {
        .time_ns = r->clock_ns,
        .flags = ENGINE_TIME_KNOWN | (info.tcp_valid ? ENGINE_TCP_FLAGS_KNOWN : 0U),
        .tcp_flags = info.tcp_flags,
    };
    engine_scan(r->engine, &buf, have_buf ? 1U : 0U, meta, &ctx, emit, r);
}

static int validate_pcap(const char *path)
{
    char pcap_error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, pcap_error);
    if (capture == NULL) {
        fprintf(stderr, "Cannot open PCAP: %s\n", pcap_error);
        return -1;
    }
    if (pcap_datalink(capture) != DLT_EN10MB) {
        fprintf(stderr, "PCAP must contain Ethernet frames\n");
        pcap_close(capture);
        return -1;
    }
    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    int status;
    while ((status = pcap_next_ex(capture, &hdr, &data)) == 1) {
    }
    pcap_close(capture);
    if (status != -2) {
        fprintf(stderr, "Truncated or invalid PCAP: %s\n", path);
        return -1;
    }
    return 0;
}

static int replay_pcap(struct replay *r, const char *path)
{
    char pcap_error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, pcap_error);
    if (capture == NULL) {
        fprintf(stderr, "Cannot open PCAP: %s\n", pcap_error);
        return -1;
    }
    const bool ethernet = pcap_datalink(capture) == DLT_EN10MB;
    pcap_close(capture);
    if (!ethernet) {
        fprintf(stderr, "PCAP must contain Ethernet frames\n");
        return -1;
    }
    cpu_set_t cpus;
    if (strchr(path, ',') != NULL || sched_getaffinity(0, sizeof(cpus), &cpus) != 0)
        return -1;
    int cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &cpus))
        cpu++;
    if (cpu == CPU_SETSIZE)
        return -1;
    char lcore[32], devarg[4096];
    snprintf(lcore, sizeof(lcore), "0@%d", cpu);
    if (snprintf(devarg, sizeof(devarg), "net_pcap0,rx_pcap=%s", path) >= (int)sizeof(devarg))
        return -1;
    char name[] = "probe-offline-replay", lcores[] = "--lcores", nohuge[] = "--no-huge",
         noshconf[] = "--no-shconf", nopci[] = "--no-pci", notelemetry[] = "--no-telemetry",
         vdev[] = "--vdev", memory[] = "-m", mb[] = "128";
    char *args[] = {name,        lcores, lcore, nohuge, noshconf, nopci,
                    notelemetry, memory, mb,    vdev,   devarg,   NULL};
    if (rte_eal_init((int)RTE_DIM(args) - 1, args) < 0)
        return -1;
    const int socket = (int)rte_socket_id();
    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "offline_packets", 1023, 0, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, socket);
    const struct rte_hash_parameters hash = {.name = "offline_sessions",
                                             .entries = 2U * REPLAY_FLOW_CAPACITY,
                                             .key_len = sizeof(uint64_t),
                                             .socket_id = socket};
    r->sessions = rte_hash_create(&hash);
    const struct flow_worker_params params = {
        .tsc_hz = UINT64_C(1000000000),
        .capacity = REPLAY_FLOW_CAPACITY,
        .tcp_timeout = 300,
        .udp_timeout = 60,
        .icmp_timeout = 30,
        .other_timeout = 60,
        .interim_interval = FLOW_INTERIM_DISABLED,
        .sink = {.emit = release_session, .arg = r},
        .socket_id = socket,
    };
    r->flows = flow_worker_create("offline_flows", &params);
    const struct dp_port_request request = {
        .rx_queues = 1, .rx_desc = 512, .mtu = 1500, .mbuf_data_len = RTE_MBUF_DEFAULT_DATAROOM};
    struct dp_port_info port;
    char error[DP_PORT_ERR_MAX] = {0};
    uint16_t id;
    int timestamp = -1;
    uint64_t timestamp_flag = 0;
    bool started = false;
    int result = -1;
    if (pool == NULL || r->sessions == NULL || r->flows == NULL ||
        rte_mbuf_dyn_rx_timestamp_register(&timestamp, &timestamp_flag) != 0 ||
        rte_eth_dev_get_port_by_name("net_pcap0", &id) != 0 ||
        dp_port_setup(id, &request, pool, &port, error, sizeof(error)) != 0) {
        fprintf(stderr, "Cannot start net_pcap replay: %s\n", error);
        goto done;
    }
    started = true;
    bool first = true;
    while (!r->failed) {
        struct rte_mbuf *packets[DP_MAX_BURST];
        const uint16_t count = rte_eth_rx_burst(id, 0, packets, RTE_DIM(packets));
        for (uint16_t i = 0; i < count; i++) {
            const uint64_t us = *RTE_MBUF_DYNFIELD(packets[i], timestamp, uint64_t *);
            if ((packets[i]->ol_flags & timestamp_flag) == 0 || us > UINT64_MAX / 1000U ||
                packets[i]->pkt_len > REPLAY_FRAME_CAPACITY)
                r->failed = true;
            if (!r->failed) {
                if (first) {
                    r->first_ns = us * 1000U;
                    first = false;
                }
                scan(r, packets[i], us * 1000U);
            }
            rte_pktmbuf_free(packets[i]);
        }
        if (count == 0U)
            break;
    }
    struct dp_port_counters counters;
    const struct engine_stats *stats = engine_worker_stats(r->engine);
    const struct flow_worker_stats *flows = flow_worker_stats(r->flows);
    if (!r->failed && dp_port_read_counters(id, &counters) == 0 && counters.ierrors == 0U &&
        counters.rx_nombuf == 0U && stats->scan_errors == 0U && stats->candidate_limits == 0U &&
        stats->work_limits == 0U && stats->flowbit_limits == 0U && stats->threshold_limits == 0U &&
        flows->evicted == 0U && flows->not_created_full == 0U &&
        flows->not_created_expired_busy == 0U && fflush(stdout) == 0)
        result = 0;
done:
    if (started)
        dp_port_shutdown(id);
    if (r->flows != NULL) {
        flow_worker_flush(r->flows);
        if (!flow_worker_destroy(r->flows))
            result = -1;
    }
    rte_hash_free(r->sessions);
    rte_mempool_free(pool);
    if (rte_eal_cleanup() != 0)
        result = -1;
    return result;
}

static bool emit_check_report(const struct rule_set *set, const char *mode)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (doc == NULL)
        return false;
    yyjson_mut_val *obj = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, obj);
    bool ok =
        yyjson_mut_obj_add_str(doc, obj, "engine", set->needs_suricata ? "suricata" : "native") &&
        yyjson_mut_obj_add_str(doc, obj, "mode", mode) &&
        yyjson_mut_obj_add_uint(doc, obj, "rule_count", set->target_count) &&
        yyjson_mut_obj_add_uint(doc, obj, "unsupported_count", set->unsupported_count);
    if (ok && set->unsupported_reason != NULL)
        ok = yyjson_mut_obj_add_str(doc, obj, "reason", set->unsupported_reason);
    yyjson_mut_val *sids = ok ? yyjson_mut_obj_add_arr(doc, obj, "target_sids") : NULL;
    ok = sids != NULL;
    for (size_t i = 0; ok && i < set->target_count; i++)
        ok = yyjson_mut_arr_add_uint(doc, sids, set->target_sids[i]);
    yyjson_write_err err;
    if (ok)
        ok = yyjson_mut_write_fp(stdout, doc, 0, NULL, &err) && putchar('\n') != EOF &&
             fflush(stdout) == 0;
    yyjson_mut_doc_free(doc);
    return ok;
}

int main(int argc, char **argv)
{
    bool check_only = false;
    const char *mode = "offline";
    int argi = 1;
    while (argi < argc && strncmp(argv[argi], "--", 2) == 0) {
        if (strcmp(argv[argi], "--check") == 0) {
            check_only = true;
        } else if (strcmp(argv[argi], "--mode=offline") == 0) {
            mode = "offline";
        } else if (strcmp(argv[argi], "--mode=retro") == 0) {
            mode = "retro";
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[argi]);
            return REPLAY_EXIT_ERROR;
        }
        argi++;
    }
    const int remaining = argc - argi;
    if ((check_only && remaining != 1) || (!check_only && remaining != 2)) {
        fprintf(stderr, "Usage: %s [--check] [--mode=offline|retro] <rules> [<pcap>]\n", argv[0]);
        return REPLAY_EXIT_ERROR;
    }
    const char *rules_path = argv[argi];
    const char *pcap_path = check_only ? NULL : argv[argi + 1];
    struct rule_set set = {
        .items = calloc(ENGINE_MAX_RULES, sizeof(*set.items)),
        .target_sids = calloc(ENGINE_MAX_RULES, sizeof(*set.target_sids)),
        .retro = strcmp(mode, "retro") == 0,
    };
    struct engine_db *db = NULL;
    if (set.items == NULL || set.target_sids == NULL) {
        set.failed = true;
    } else {
        db = load_rules(rules_path, &set);
    }
    int exit_code = REPLAY_EXIT_ERROR;
    if (check_only) {
        if (!set.failed && (db != NULL || set.needs_suricata || set.target_count == 0U) &&
            emit_check_report(&set, mode))
            exit_code = set.needs_suricata ? REPLAY_EXIT_UNSUPPORTED : REPLAY_EXIT_OK;
    } else if (set.needs_suricata && !set.failed) {
        exit_code = REPLAY_EXIT_UNSUPPORTED;
    } else if (!set.failed && set.target_count == 0U) {
        if (validate_pcap(pcap_path) == 0)
            exit_code = REPLAY_EXIT_OK;
    } else if (db != NULL) {
        struct replay *r = calloc(1, sizeof(*r));
        if (r != NULL) {
            r->detect_mode = mode;
            r->engine = engine_worker_create_with_flowbit_slots(db, 0, false, REPLAY_FLOW_CAPACITY);
            if (r->engine != NULL && replay_pcap(r, pcap_path) == 0)
                exit_code = REPLAY_EXIT_OK;
            engine_worker_destroy(r->engine);
            free(r);
        }
    }
    engine_db_destroy(db);
    for (size_t i = 0; i < set.count; i++)
        rule_free(set.items[i]);
    free(set.items);
    free(set.target_sids);
    if (exit_code != REPLAY_EXIT_OK && !check_only)
        fprintf(stderr, "Replay failed: %s\n", pcap_path);
    return exit_code;
}
