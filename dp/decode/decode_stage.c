#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "reasm.h"

#include <string.h>

#include <rte_hash_crc.h>

bool dp_decode_worker_init(struct dp_decode_worker *worker, struct dp_decode_dedup_entry *entries,
                           uint32_t entry_count, uint16_t window_ms, uint64_t tsc_hz,
                           bool drop_bad_checksum)
{
    if (worker == NULL || window_ms > 100U ||
        (entry_count != 0U &&
         (entries == NULL || entry_count < DP_DECODE_DEDUP_WAYS ||
          entry_count > DP_DECODE_DEDUP_MAX_ENTRIES || (entry_count & (entry_count - 1U)) != 0U)) ||
        (entry_count != 0U && window_ms != 0U && tsc_hz < 1000U)) {
        return false;
    }
    memset(worker, 0, sizeof(*worker));
    worker->drop_bad_checksum = drop_bad_checksum;
    if (entry_count != 0U && window_ms != 0U) {
        memset(entries, 0, entry_count * sizeof(*entries));
        worker->entries = entries;
        worker->buckets = entry_count / DP_DECODE_DEDUP_WAYS;
        worker->window_tsc = (tsc_hz / 1000U) * window_ms + (tsc_hz % 1000U) * window_ms / 1000U;
    }
    return true;
}

static uint64_t tsc_delta(uint64_t one, uint64_t other)
{
    uint64_t forward = one - other;
    uint64_t reverse = other - one;
    return forward < reverse ? forward : reverse;
}

static bool duplicate(struct dp_decode_worker *worker, const struct rte_mbuf *mbuf, uint64_t tsc)
{
    uint32_t length = mbuf->pkt_len;
    uint32_t crc = 0U;
    uint64_t fingerprint = UINT64_C(0xcbf29ce484222325);
    for (uint32_t offset = 0; offset < length; offset += 8U) {
        uint32_t n = length - offset < 8U ? length - offset : 8U;
        uint64_t word = 0U;
        uint8_t scratch[8];
        const void *data = rte_pktmbuf_read(mbuf, offset, n, scratch);
        if (data == NULL) {
            return false;
        }
        memcpy(&word, data, n);
        crc = rte_hash_crc_8byte(word, crc);
        fingerprint = (fingerprint ^ word) * UINT64_C(0x100000001b3);
    }
    uint32_t bucket = crc & (worker->buckets - 1U);
    struct dp_decode_dedup_entry *entries = worker->entries + bucket * DP_DECODE_DEDUP_WAYS;
    unsigned oldest = 0U;
    uint64_t max_age = 0U;
    for (unsigned i = 0; i < DP_DECODE_DEDUP_WAYS; ++i) {
        uint64_t age = entries[i].length == 0U ? UINT64_MAX : tsc_delta(tsc, entries[i].timestamp);
        if (age <= worker->window_tsc && entries[i].length == length && entries[i].crc == crc &&
            entries[i].fingerprint == fingerprint) {
            return true;
        }
        if (age > max_age) {
            oldest = i;
            max_age = age;
        }
    }
    if (max_age <= worker->window_tsc) {
        worker->counters.dedup_evictions++;
    }
    entries[oldest] = (struct dp_decode_dedup_entry){
        .timestamp = tsc, .fingerprint = fingerprint, .crc = crc, .length = length};
    return false;
}

static enum dp_decode_drop reassemble(struct dp_decode_worker *worker, struct rte_mbuf **slot,
                                      struct pkt_meta **meta, struct dp_decode_detail *d)
{
    struct dp_decode_resume resume;
    switch (dp_reasm_insert(worker, slot, *meta, d, &resume)) {
    case DP_REASM_HELD:
        return DP_DECODE_FRAG_HELD;
    case DP_REASM_DONE:
        break;
    default:
        return DP_DECODE_DROP_FRAGMENT;
    }
    *meta = pkt_meta_from_mbuf(*slot);
    enum dp_decode_drop result = dp_decode_packet_detail(*slot, *meta, d, &resume);
    if (result == DP_DECODE_OK && d->fragmented) {
        worker->counters.reasm_nested++;
    }
    return result;
}

static uint16_t decode_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                               uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    struct dp_decode_worker *worker = ctx->user_data;
    uint16_t dest[DP_MAX_BURST];
    uint32_t moving = 0U;
    uint64_t now = 0U;
    worker->counters.packets += count;
    for (uint16_t i = 0; i < count; ++i) {
        enum dp_decode_drop result = DP_DECODE_DROP_TRUNCATED;
        if (packets[i] != NULL) {
            struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
            struct dp_decode_detail detail;
            result = dp_decode_packet_detail(packets[i], meta, &detail, NULL);
            if (result == DP_DECODE_OK && (meta->flags & PKT_META_F_CKSUM_ERROR) != 0U) {
                worker->counters.checksum_errors++;
                if (worker->drop_bad_checksum) {
                    result = DP_DECODE_DROP_CHECKSUM;
                }
            }
            if (result == DP_DECODE_OK && worker->entries != NULL &&
                (meta->flags & PKT_META_F_CKSUM_ERROR) == 0U &&
                duplicate(worker, packets[i], meta->timestamp_tsc)) {
                meta->flags |= PKT_META_F_DUPLICATE;
                result = DP_DECODE_DROP_DUPLICATE;
            }
            now = meta->timestamp_tsc;
            if (result == DP_DECODE_OK && detail.fragmented && worker->reasm.entries != NULL) {
                result = reassemble(worker, &packets[i], &meta, &detail);
            }
            meta->drop_reason = (uint16_t)result;
            if (result == DP_DECODE_OK && (meta->flags & PKT_META_F_TUNNEL) != 0U) {
                worker->counters.tunnels[meta->tunnel_type]++;
                if (worker->redist != NULL) {
                    dest[i] =
                        dp_decode_redist_target(meta->symmetric_hash, worker->redist->workers);
                    if (dest[i] != worker->index) {
                        moving |= 1U << i;
                    }
                }
            }
        }
        next[i] = result == DP_DECODE_OK ? DP_NEXT_CONTINUE : DP_NEXT_DROP;
        if (result != DP_DECODE_OK && result != DP_DECODE_FRAG_HELD) {
            worker->counters.dropped[result]++;
        }
    }
    if (moving != 0U) {
        dp_decode_redist_send(worker, packets, next, dest, count, moving);
    }
    if (worker->reasm.entries != NULL) {
        dp_decode_reasm_expire(worker, now, 2U);
    }
    return count;
}

static void decode_timer(struct dp_stage_ctx *ctx, uint64_t now_tsc)
{
    if (ctx != NULL) {
        dp_decode_reasm_expire(ctx->user_data, now_tsc, 64U);
    }
}

const struct dp_stage dp_decode_stage = {
    .name = "decode",
    .process = decode_process,
    .timer = decode_timer,
    .flags = DP_STAGE_F_MULTI_INSTANCE,
};
