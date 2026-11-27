#include "tcp_reasm_stage.h"

#include <netinet/in.h>
#include <string.h>

#include <rte_tcp.h>

#include "pkt_meta.h"

static const uint8_t *tcp_header(const struct rte_mbuf *m, uint32_t offset,
                                 uint8_t scratch[sizeof(struct rte_tcp_hdr)])
{
    const uint32_t length = sizeof(struct rte_tcp_hdr);
    uint32_t copied = 0U;
    for (uint16_t i = 0; i < TCP_REASM_MAX_MBUF_SEGS && m != NULL; ++i, m = m->next) {
        if (m->buf_addr == NULL || m->data_off > m->buf_len ||
            m->data_len > m->buf_len - m->data_off) {
            return NULL;
        }
        if (offset >= m->data_len) {
            offset -= m->data_len;
            continue;
        }
        const uint8_t *src = rte_pktmbuf_mtod_offset(m, const uint8_t *, offset);
        const uint32_t n = RTE_MIN((uint32_t)m->data_len - offset, length - copied);
        if (n == length) {
            return src;
        }
        memcpy(scratch + copied, src, n);
        copied += n;
        if (copied == length) {
            return scratch;
        }
        offset = 0U;
    }
    return NULL;
}

static bool process_tcp(struct tcp_reasm_stage_state *state, struct rte_mbuf *m,
                        const struct pkt_meta *meta)
{
    /* T21 未解封装时只填 outer_l4。 / T21 sets only outer_l4 without decapsulation. */
    const uint32_t offset =
        meta->offsets.inner_l4 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
    if (offset == 0U || meta->direction >= 2U || offset > m->pkt_len ||
        m->pkt_len - offset < sizeof(struct rte_tcp_hdr) || m->nb_segs == 0U ||
        m->nb_segs > TCP_REASM_MAX_MBUF_SEGS) {
        return false;
    }
    uint8_t scratch[sizeof(struct rte_tcp_hdr)];
    const uint8_t *tcp = tcp_header(m, offset, scratch);
    if (tcp == NULL) {
        return false;
    }
    const uint32_t header_length = (tcp[12] >> 4U) * 4U;
    if (header_length < sizeof(struct rte_tcp_hdr) || header_length > m->pkt_len - offset ||
        meta->payload_offset != offset + header_length ||
        meta->payload_length > m->pkt_len - meta->payload_offset) {
        return false;
    }
    const uint32_t seq =
        (uint32_t)tcp[4] << 24U | (uint32_t)tcp[5] << 16U | (uint32_t)tcp[6] << 8U | tcp[7];
    const uint8_t flags = tcp[13];
    if (tcp_reasm_push_ts(state->worker, meta->flow, meta->direction, m, seq,
                          (flags & RTE_TCP_SYN_FLAG) != 0U, meta->payload_offset,
                          meta->payload_length, meta->timestamp_tsc) == TCP_REASM_INVALID) {
        return false;
    }
    state->fin += (flags & RTE_TCP_FIN_FLAG) != 0U;
    state->rst += (flags & RTE_TCP_RST_FLAG) != 0U;
    return true;
}

static uint16_t process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                        uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    struct tcp_reasm_stage_state *state = ctx->user_data;
    if (state->worker == NULL) {
        return 0U;
    }
    for (uint16_t i = 0; i < count; ++i) {
        next[i] = DP_NEXT_CONTINUE;
        struct rte_mbuf *m = packets[i];
        if (m == NULL || m->pool == NULL || rte_pktmbuf_priv_size(m->pool) < PKT_META_PRIV_SIZE) {
            ++state->invalid;
            next[i] = DP_NEXT_DROP;
            continue;
        }
        const struct pkt_meta *meta = pkt_meta_from_mbuf(m);
        if (meta->flow != NULL && meta->key.l4_proto == IPPROTO_TCP &&
            (meta->flags & PKT_META_F_FRAGMENT) == 0U && !process_tcp(state, m, meta)) {
            ++state->invalid;
        }
    }
    return count;
}

static void timer_tick(struct dp_stage_ctx *ctx, uint64_t now_tsc)
{
    if (ctx == NULL || ctx->user_data == NULL) {
        return;
    }
    struct tcp_reasm_stage_state *state = ctx->user_data;
    if (state->worker == NULL) {
        return;
    }
    (void)tcp_reasm_timer(state->worker, now_tsc, state->timer_budget);
}

const struct dp_stage dp_tcp_reasm_stage = {
    .name = "tcp_reasm",
    .process = process,
    .timer = timer_tick,
    .flags = DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE,
};
