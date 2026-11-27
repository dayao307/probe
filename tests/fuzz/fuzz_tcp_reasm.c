#define _GNU_SOURCE

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#include "pkt_meta.h"
#include "reasm_test_eal.h"
#include "tcp_reasm_stage.h"

#define FUZZ_MAX_SEGMENTS 48U
#define FUZZ_TCP_OFFSET 1U
#define FUZZ_PAYLOAD_OFFSET 21U
#define FUZZ_PROFILES 8U

struct observations {
    uint64_t bytes[2][2];
    uint64_t digest[2][2];
    uint64_t alerts;
    uint64_t gaps;
};

static struct observations observed[2];
static struct tcp_reasm_worker *workers[TCP_REASM_WINDOWS + 1U][FUZZ_PROFILES][2];
static struct rte_mempool *pool;

static void deliver(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                    uint32_t len, enum tcp_reasm_delivery mode)
{
    (void)flow;
    struct observations *obs = opaque;
    obs->bytes[mode][dir] += len;
    for (uint32_t i = 0; i < len; ++i) {
        obs->digest[mode][dir] = obs->digest[mode][dir] * 257U + data[i] + 1U;
    }
}

static void alert(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len)
{
    (void)flow;
    struct observations *obs = opaque;
    obs->alerts = obs->alerts * 257U + seq + len + dir;
}

static void on_gap(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len)
{
    (void)flow;
    struct observations *obs = opaque;
    obs->gaps = obs->gaps * 257U + seq + len + dir + 1U;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    if (reasm_test_eal_init((*argv)[0]) < 0) {
        abort();
    }
    pool = rte_pktmbuf_pool_create("fuzz_tcp_reasm", 255U, 0U, PKT_META_PRIV_SIZE,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (pool == NULL) {
        abort();
    }
    for (unsigned p = 0; p <= TCP_REASM_WINDOWS; ++p) {
        for (unsigned prof = 0; prof < FUZZ_PROFILES; ++prof) {
            const struct tcp_reasm_config config = {
                .segment_capacity = 32U,
                .state_capacity = 1U,
                .direction_capacity = 16U,
                .policy = (enum tcp_reasm_policy)p,
                .socket_id = SOCKET_ID_ANY,
                .flow_max_bytes = (prof & 1U) != 0U ? 64U : 0U,
                .global_max_bytes = (prof & 2U) != 0U ? 96U : 0U,
                .gap_timeout_tsc = (prof & 4U) != 0U ? 10U : 0U,
                .gap_window_bytes = prof == 3U ? 32U : 0U,
                .inspect_depth_bytes = prof == 5U ? 48U : (prof == 7U ? 16U : 0U),
            };
            for (unsigned i = 0; i < 2U; ++i) {
                const struct tcp_reasm_output output = {
                    .deliver = deliver,
                    .inconsistent = alert,
                    .opaque = &observed[i],
                    .gap = prof == 6U ? NULL : on_gap,
                };
                workers[p][prof][i] = tcp_reasm_worker_create(&config, &output);
                if (workers[p][prof][i] == NULL) {
                    abort();
                }
            }
        }
    }
    return 0;
}

static struct rte_mbuf *packet(const uint8_t *bytes, uint16_t len)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    if (m == NULL) {
        abort();
    }
    void *dst = rte_pktmbuf_append(m, len);
    if (dst == NULL) {
        abort();
    }
    memcpy(dst, bytes, len);
    return m;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3U) {
        return 0;
    }
    const unsigned policy = data[0] % (TCP_REASM_WINDOWS + 1U);
    const unsigned profile = data[1] % FUZZ_PROFILES;
    const uint64_t time_step = (uint64_t)(data[2] & 0x0FU);
    struct tcp_reasm_worker **w = workers[policy][profile];
    struct tcp_reasm_stage_state state = {.worker = w[1]};
    struct dp_stage_ctx ctx = {.user_data = &state};
    struct dp_flow flows[2] = {0};
    memset(observed, 0, sizeof(observed));
    data += 3U;
    size -= 3U;
    uint64_t now_tsc = 100U;
    for (unsigned i = 0; i < FUZZ_MAX_SEGMENTS && size >= 7U; ++i) {
        uint8_t dir = data[0] & 1U;
        bool tick = (data[0] & 0x80U) != 0U;
        uint8_t flags = data[5];
        uint8_t len = data[6];
        if ((size_t)len > size - 7U) {
            break;
        }
        now_tsc += time_step;
        const uint32_t seq =
            (uint32_t)data[1] << 24U | (uint32_t)data[2] << 16U | (uint32_t)data[3] << 8U | data[4];
        uint8_t frame[FUZZ_PAYLOAD_OFFSET + UINT8_MAX] = {0};
        memcpy(frame + FUZZ_TCP_OFFSET + 4U, data + 1U, 4U);
        frame[FUZZ_TCP_OFFSET + 12U] = 0x50U;
        frame[FUZZ_TCP_OFFSET + 13U] = flags;
        memcpy(frame + FUZZ_PAYLOAD_OFFSET, data + 7U, len);

        struct rte_mbuf *linear = packet(data + 7U, len);
        const uint16_t frame_len = (uint16_t)(FUZZ_PAYLOAD_OFFSET + len);
        const uint16_t split = (uint16_t)(((data[0] >> 1U) & 0x3FU) % (frame_len + 1U));
        struct rte_mbuf *scatter = packet(frame, split);
        struct rte_mbuf *tail = packet(frame + split, frame_len - split);
        if (rte_pktmbuf_chain(scatter, tail) != 0) {
            abort();
        }
        struct pkt_meta *meta = pkt_meta_from_mbuf(scatter);
        *meta = (struct pkt_meta){.flow = &flows[1],
                                  .direction = dir,
                                  .key.l4_proto = IPPROTO_TCP,
                                  .offsets.inner_l4 = FUZZ_TCP_OFFSET,
                                  .payload_offset = FUZZ_PAYLOAD_OFFSET,
                                  .payload_length = len,
                                  .timestamp_tsc = now_tsc};
        const enum tcp_reasm_result result = tcp_reasm_push_ts(
            w[0], &flows[0], dir, linear, seq, (flags & 2U) != 0U, 0U, len, now_tsc);
        uint64_t invalid = state.invalid;
        uint8_t next;
        if (dp_tcp_reasm_stage.process(&ctx, &scatter, 1U, &next) != 1U ||
            next != DP_NEXT_CONTINUE || state.invalid - invalid != (result == TCP_REASM_INVALID)) {
            abort();
        }
        if (tick) {
            (void)tcp_reasm_timer(w[0], now_tsc, 0U);
            dp_tcp_reasm_stage.timer(&ctx, now_tsc);
        }
        if (memcmp(&observed[0], &observed[1], sizeof(observed[0])) != 0) {
            abort();
        }
        rte_pktmbuf_free(linear);
        rte_pktmbuf_free(scatter);
        data += 7U + len;
        size -= 7U + len;
    }
    if (!tcp_reasm_release(w[0], &flows[0]) || !tcp_reasm_release(w[1], &flows[1]) ||
        tcp_reasm_worker_cached_bytes(w[0]) != 0U || tcp_reasm_worker_cached_bytes(w[1]) != 0U ||
        tcp_reasm_worker_active_states(w[0]) != 0U || tcp_reasm_worker_active_states(w[1]) != 0U ||
        !rte_mempool_full(pool)) {
        abort();
    }
    return 0;
}
