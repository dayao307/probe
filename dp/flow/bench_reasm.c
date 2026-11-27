#define _GNU_SOURCE

#include <inttypes.h>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <string.h>
#include <time.h>

#include "decode.h"
#include "pkt_meta.h"
#include "reasm_test_eal.h"
#include "tcp_reasm_stage.h"

#define BENCH_PACKETS 1000000U

struct sample {
    uint8_t frame[RTE_MBUF_DEFAULT_DATAROOM];
    uint16_t size;
};

static void deliver(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                    uint32_t len, enum tcp_reasm_delivery mode)
{
    (void)flow;
    (void)dir;
    (void)data;
    uint64_t *bytes = opaque;
    if (mode == TCP_REASM_STREAM) {
        *bytes += len;
    }
}

static bool read_samples(const char *path, struct sample samples[2])
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, error);
    if (capture == NULL) {
        return false;
    }
    unsigned found = 0U;
    if (pcap_datalink(capture) == DLT_EN10MB) {
        for (unsigned i = 0U; i < 3U; ++i) {
            struct pcap_pkthdr *header;
            const u_char *data;
            if (pcap_next_ex(capture, &header, &data) != 1 || header->caplen != header->len ||
                header->caplen > sizeof(samples[0].frame)) {
                break;
            }
            if (i != 0U) {
                samples[found].size = (uint16_t)header->caplen;
                memcpy(samples[found].frame, data, header->caplen);
                ++found;
            }
        }
    }
    pcap_close(capture);
    return found == 2U;
}

static bool prepare(struct rte_mbuf *packet, struct dp_flow *flow, const struct sample *sample)
{
    char *data = rte_pktmbuf_append(packet, sample->size);
    if (data == NULL) {
        return false;
    }
    memcpy(data, sample->frame, sample->size);
    struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
    pkt_meta_init(meta);
    if (dp_decode_packet(packet, meta, NULL) != DP_DECODE_OK || meta->key.l4_proto != IPPROTO_TCP ||
        meta->payload_length == 0U) {
        return false;
    }
    meta->flow = flow;
    return true;
}

static bool push(struct dp_stage_ctx *ctx, struct rte_mbuf *packet, uint32_t seq)
{
    uint16_t tcp = pkt_meta_from_mbuf(packet)->offsets.outer_l4;
    uint8_t *data = rte_pktmbuf_mtod_offset(packet, uint8_t *, tcp);
    uint32_t network_seq = htonl(seq);
    memcpy(data + 4U, &network_seq, sizeof(network_seq));
    uint8_t next;
    return dp_tcp_reasm_stage.process(ctx, &packet, 1U, &next) == 1U && next == DP_NEXT_CONTINUE;
}

static bool run(struct rte_mempool *pool, const struct sample samples[2], bool reorder)
{
    struct dp_flow flow = {0};
    uint64_t bytes = 0U;
    const struct tcp_reasm_config config = {
        .segment_capacity = 16U,
        .state_capacity = 1U,
        .policy = TCP_REASM_FIRST,
        .socket_id = SOCKET_ID_ANY,
    };
    const struct tcp_reasm_output output = {.deliver = deliver, .opaque = &bytes};
    struct tcp_reasm_stage_state state = {.worker = tcp_reasm_worker_create(&config, &output)};
    struct rte_mbuf *a = rte_pktmbuf_alloc(pool);
    struct rte_mbuf *b = rte_pktmbuf_alloc(pool);
    struct dp_stage_ctx ctx = {.user_data = &state};
    struct timespec start, end;
    bool ok = state.worker != NULL && a != NULL && b != NULL && prepare(a, &flow, &samples[0]) &&
              prepare(b, &flow, &samples[1]);
    const uint32_t payload = ok ? pkt_meta_from_mbuf(a)->payload_length : 0U;
    ok = ok && payload <= UINT32_MAX / (BENCH_PACKETS + 1U) &&
         payload == pkt_meta_from_mbuf(b)->payload_length && push(&ctx, a, 0U) &&
         clock_gettime(CLOCK_MONOTONIC, &start) == 0;
    if (ok) {
        uint32_t stride = reorder ? 2U : 1U;
        for (uint32_t i = 0U; i < BENCH_PACKETS; i += stride) {
            const uint32_t seq = (i + 1U) * payload;
            ok = (!reorder || push(&ctx, b, seq + payload)) && push(&ctx, a, seq);
            if (!ok) {
                break;
            }
        }
        ok =
            ok && clock_gettime(CLOCK_MONOTONIC, &end) == 0 &&
            bytes == (uint64_t)(BENCH_PACKETS + 1U) * payload && state.invalid == 0U &&
            tcp_reasm_worker_stats(state.worker)->ooo_queued == (reorder ? BENCH_PACKETS / 2U : 0U);
    }
    if (ok) {
        const double ns =
            (double)(end.tv_sec - start.tv_sec) * 1e9 + (double)(end.tv_nsec - start.tv_nsec);
        printf("tcp-reasm %-8s %.2f ns/packet (%u packets, %" PRIu64 " bytes)\n",
               reorder ? "reorder" : "in-order", ns / BENCH_PACKETS, BENCH_PACKETS,
               bytes - payload);
    }
    if (state.worker != NULL) {
        ok = tcp_reasm_release(state.worker, &flow) && tcp_reasm_worker_destroy(state.worker) && ok;
    }
    rte_pktmbuf_free(a);
    rte_pktmbuf_free(b);
    return ok && rte_mempool_full(pool);
}

int main(int argc, char **argv)
{
    struct sample samples[2];
    if (argc != 2 || !read_samples(argv[1], samples) || reasm_test_eal_init(argv[0]) < 0) {
        return 1;
    }
    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "bench_tcp_reasm", 63U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    bool ok = pool != NULL && run(pool, samples, false) && run(pool, samples, true);
    if (pool != NULL) {
        rte_mempool_free(pool);
    }
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
