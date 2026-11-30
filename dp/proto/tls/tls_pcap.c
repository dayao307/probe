#define _GNU_SOURCE
#include <pcap/pcap.h>

#include "../../flow/test_support.h"
#include "decode.h"
#include "dp_pipeline.h"
#include "output.h"
#include "quic.h"
#include "tls_event.h"

#define MAX_RECORDS 4U
#define MAX_PACKETS 256U

struct observation {
    union {
        struct tls_record record;
        struct quic_record quic;
    };
    struct pkt_meta meta;
    uint8_t der[TLS_HANDSHAKE_MAX];
};

struct replay {
    struct tls_session *session;
    struct quic_session *quic;
    struct pkt_meta meta;
    struct observation out[MAX_RECORDS];
    size_t count, malformed;
    bool failed;
};

static struct observation *next_record(struct replay *state)
{
    if (state->count == MAX_RECORDS) {
        return NULL;
    }
    struct observation *out = &state->out[state->count++];
    out->meta = state->meta;
    return out;
}

static bool collect(void *arg, const struct tls_record *r)
{
    struct observation *out = next_record(arg);
    if (!out) {
        return false;
    }
    out->record = *r;
    if (r->cert.present) {
        memcpy(out->der, r->cert.der, r->cert.der_len);
        out->record.cert.der = out->der;
    }
    return true;
}

static bool collect_quic(void *arg, const struct quic_record *r)
{
    struct observation *out = next_record(arg);
    if (!out) {
        return false;
    }
    out->quic = *r;
    return true;
}

static uint16_t tls_stage(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                          uint8_t *next)
{
    struct replay *state = ctx->user_data;
    for (uint16_t i = 0; i < count; ++i) {
        struct rte_mbuf *packet = packets[i];
        struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
        next[i] = DP_NEXT_CONTINUE;
        if (meta->key.l4_proto != (state->quic ? 17 : 6) || !meta->payload_length) {
            continue;
        }
        if (rte_pktmbuf_is_contiguous(packet) == 0 ||
            meta->payload_offset > rte_pktmbuf_data_len(packet) ||
            meta->payload_length > rte_pktmbuf_data_len(packet) - meta->payload_offset) {
            state->failed = true;
            continue;
        }
        meta->direction = rte_be_to_cpu_16(meta->key.src_port) == 443 ? PKT_DIR_S2C : PKT_DIR_C2S;
        state->meta = *meta;
        struct proto_parse_ctx parse_ctx = {.meta = meta};
        const struct proto_parser *parser;
        if (state->quic) {
            quic_session_time(state->quic, meta->timestamp_tsc);
            parse_ctx.session_state = state->quic;
            parser = quic_parser_registry[0].parser;
        } else {
            tls_session_time(state->session, meta->timestamp_tsc);
            parse_ctx.session_state = state->session;
            parser = tls_parser_registry[0].parser;
        }
        const uint8_t *payload =
            rte_pktmbuf_mtod_offset(packet, const uint8_t *, meta->payload_offset);
        enum proto_parse_status status =
            proto_parser_run(parser, &parse_ctx, payload, meta->payload_length, meta->direction);
        state->malformed += status == PROTO_PARSE_REJECT || status == PROTO_PARSE_LIMIT;
    }
    return count;
}

static bool replay_packets(struct replay *state, struct rte_mempool *pool, pcap_t *pcap,
                           bool pipeline3)
{
    static struct dp_pipeline pipeline;
    static const struct dp_stage tls = {.name = "tls-reassembled", .process = tls_stage};
    struct dp_decode_worker decoder;
    _Atomic bool stop = false;
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {&dp_decode_stage, &tls, NULL},
        .stage_count = {1U, 1U, 0U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = &stop,
    };
    char error[DP_PIPE_ERR_MAX];
    if (!dp_decode_worker_init(&decoder, NULL, 0, 0, 0, false) ||
        (pipeline3 && dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0)) {
        return false;
    }
    if (pipeline3) {
        dp_pipeline_core(&pipeline, 0, 0)->ctx.user_data = &decoder;
        dp_pipeline_core(&pipeline, 1, 0)->ctx.user_data = state;
    }
    bool ok = false;
    for (unsigned i = 0; i < MAX_PACKETS; ++i) {
        struct pcap_pkthdr *header;
        const uint8_t *bytes;
        int status = pcap_next_ex(pcap, &header, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = i != 0;
            break;
        }
        if (status != 1 || header->caplen != header->len ||
            header->caplen > RTE_MBUF_DEFAULT_DATAROOM) {
            break;
        }
        struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
        if (!packet) {
            break;
        }
        void *dest = rte_pktmbuf_append(packet, (uint16_t)header->caplen);
        if (!dest) {
            rte_pktmbuf_free(packet);
            break;
        }
        memcpy(dest, bytes, header->caplen);
        struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
        pkt_meta_init(meta);
        const uint64_t ns = (uint64_t)header->ts.tv_sec * 1000000000U + header->ts.tv_usec * 1000U;
        if (pipeline3) {
            dp_pipe_ingest(dp_pipeline_core(&pipeline, 0, 0), &packet, 1, 0, ns);
            if (dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 1, 0)) != 1 ||
                dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 2, 0)) != 1) {
                break;
            }
        } else {
            struct dp_stage_ctx decode_ctx = {.user_data = &decoder},
                                tls_ctx = {.user_data = state};
            struct dp_stage_run_result result;
            meta->timestamp_tsc = ns;
            bool parsed = dp_stage_run_rtc(&decode_ctx, &dp_decode_stage, 1, &packet, 1, &result) ==
                              DP_STAGE_OK &&
                          result.completed == 1 &&
                          dp_stage_run_rtc(&tls_ctx, &tls, 1, &packet, 1, &result) == DP_STAGE_OK &&
                          result.completed == 1;
            rte_pktmbuf_free(packet);
            if (!parsed) {
                break;
            }
        }
    }
    if (pipeline3) {
        struct dp_pipeline_totals totals;
        dp_pipeline_totals(&pipeline, &totals);
        ok = ok && totals.drops == 0 && totals.stage_errors == 0;
        dp_pipeline_free(&pipeline);
    }
    return ok && !state->failed;
}

static bool records_json(struct replay *state, bool quic)
{
    putchar('[');
    for (size_t i = 0; i < state->count; ++i) {
        struct observation *obs = &state->out[i];
        if (!quic && obs->record.cert.present && !tls_cert_verify_signature(&obs->record.cert)) {
            return false;
        }
        uint8_t bytes[DP_EVENT_MAX_BYTES];
        size_t written;
        struct dp_output_json json;
        bool encoded =
            quic ? quic_event_encode(&obs->quic, 1, &obs->meta, 0, bytes, sizeof(bytes), &written)
                 : tls_event_encode(&obs->record, 1, &obs->meta, 0, bytes, sizeof(bytes), &written);
        if (!encoded || !dp_output_serialize(bytes, written, &json)) {
            return false;
        }
        if (i != 0) {
            putchar(',');
        }
        fputs(json.data, stdout);
        dp_output_json_clear(&json);
    }
    return puts("]") != EOF;
}

static bool replay_capture(const char *path, struct rte_mempool *packets,
                           struct rte_mempool *sessions, struct quic_worker *worker, bool pipeline3)
{
    static struct replay state;
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *pcap = pcap_open_offline(path, error);
    if (!pcap) {
        fprintf(stderr, "%s: %s\n", path, error);
        return false;
    }
    memset(&state, 0, sizeof(state));
    const struct tls_parser_entry *entry = &tls_parser_registry[0];
    const struct quic_parser_entry *quic = &quic_parser_registry[0];
    if (worker) {
        state.quic = quic->session_init(sessions, worker, NULL, NULL, collect_quic, &state);
    } else {
        state.session = entry->session_init(sessions, NULL, NULL, collect, &state);
    }
    bool ok = (state.session || state.quic) && pcap_datalink(pcap) == DLT_EN10MB &&
              replay_packets(&state, packets, pcap, pipeline3);
    if (worker) {
        quic->session_free(sessions, state.quic, false);
    } else {
        entry->session_free(sessions, state.session, false);
    }
    pcap_close(pcap);
    if (!ok || !records_json(&state, worker != NULL)) {
        fprintf(stderr, "%s (%s): 回放或话单输出失败\n", path, pipeline3 ? "pipeline3" : "rtc");
        return false;
    }
    return true;
}

int main(int argc, char **argv)
{
    bool quic = argc > 1 && strcmp(argv[1], "--quic") == 0;
    int first = quic ? 2 : 1;
    if (argc <= first || flow_test_eal("64") < 0) {
        return 1;
    }
    struct rte_mempool *packets = rte_pktmbuf_pool_create("tls_packets", 63, 0, PKT_META_PRIV_SIZE,
                                                          RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct rte_mempool *sessions = rte_mempool_create(
        "tls_sessions", 3, quic ? sizeof(struct quic_session) : sizeof(struct tls_session), 0, 0,
        NULL, NULL, NULL, NULL, SOCKET_ID_ANY, 0);
    struct quic_worker *worker = quic ? quic_worker_create() : NULL;
    bool ok = packets && sessions && (!quic || worker);
    for (int i = first; ok && i < argc; ++i) {
        ok = replay_capture(argv[i], packets, sessions, worker, false) &&
             replay_capture(argv[i], packets, sessions, worker, true);
    }
    quic_worker_destroy(worker);
    rte_mempool_free(sessions);
    rte_mempool_free(packets);
    int cleanup = rte_eal_cleanup();
    return !(ok && cleanup == 0);
}
