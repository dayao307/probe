#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "reasm.h"

#include <string.h>

#include <rte_hash_crc.h>

#define REASM_MAX_DATAGRAM 65535U

bool dp_decode_reasm_attach(struct dp_decode_worker *worker,
                            const struct dp_decode_reasm_config *config, uint64_t tsc_hz)
{
    if (worker == NULL || config == NULL || config->entries == NULL || config->frags == NULL ||
        config->entry_count < DP_DECODE_REASM_WAYS ||
        config->entry_count > DP_DECODE_REASM_MAX_ENTRIES ||
        (config->entry_count & (config->entry_count - 1U)) != 0U || config->max_frags < 2U ||
        config->max_frags > DP_DECODE_REASM_MAX_FRAGS || config->timeout_ms == 0U ||
        config->timeout_ms > DP_DECODE_REASM_MAX_MS || tsc_hz < 1000U ||
        (config->escape_capacity & (config->escape_capacity - 1U)) != 0U ||
        (config->escape_capacity != 0U && config->escapes == NULL) ||
        worker->reasm.entries != NULL) {
        return false;
    }
    struct dp_decode_reasm *r = &worker->reasm;
    memset(config->entries, 0, config->entry_count * sizeof(*config->entries));
    memset(config->frags, 0,
           (size_t)config->entry_count * config->max_frags * sizeof(*config->frags));
    memset(r, 0, sizeof(*r));
    r->entries = config->entries;
    r->frags = config->frags;
    r->buckets = config->entry_count / DP_DECODE_REASM_WAYS;
    r->max_frags = config->max_frags;
    r->timeout_tsc =
        (tsc_hz / 1000U) * config->timeout_ms + (tsc_hz % 1000U) * config->timeout_ms / 1000U;
    if (config->escape_capacity != 0U) {
        r->escapes = config->escapes;
        r->escape_mask = config->escape_capacity - 1U;
    }
    return true;
}

static struct dp_decode_frag *slots(struct dp_decode_reasm *r,
                                    const struct dp_decode_reasm_entry *e)
{
    return r->frags + (size_t)(e - r->entries) * r->max_frags;
}

static bool expired(const struct dp_decode_reasm *r, const struct dp_decode_reasm_entry *e,
                    uint64_t now)
{
    return now > e->first_tsc && now - e->first_tsc > r->timeout_tsc;
}

static void release(struct dp_decode_reasm *r, struct dp_decode_reasm_entry *e)
{
    struct dp_decode_frag *f = slots(r, e);
    for (uint8_t i = 0; i < e->count; ++i) {
        rte_pktmbuf_free(f[i].mbuf);
        f[i].mbuf = NULL;
    }
    e->used = 0U;
    e->count = 0U;
}

void dp_decode_reasm_expire(struct dp_decode_worker *worker, uint64_t now_tsc, uint32_t budget)
{
    if (worker == NULL || worker->reasm.entries == NULL) {
        return;
    }
    struct dp_decode_reasm *r = &worker->reasm;
    uint32_t total = r->buckets * DP_DECODE_REASM_WAYS;
    if (budget > total) {
        budget = total;
    }
    for (uint32_t i = 0; i < budget; ++i) {
        struct dp_decode_reasm_entry *e = &r->entries[r->cursor];
        r->cursor = (r->cursor + 1U) & (total - 1U);
        if (e->used != 0U && expired(r, e, now_tsc)) {
            release(r, e);
            worker->counters.reasm_timeouts++;
        }
    }
}

void dp_decode_worker_flush(struct dp_decode_worker *worker)
{
    if (worker == NULL || worker->reasm.entries == NULL) {
        return;
    }
    struct dp_decode_reasm *r = &worker->reasm;
    for (uint32_t i = 0; i < r->buckets * DP_DECODE_REASM_WAYS; ++i) {
        if (r->entries[i].used != 0U) {
            release(r, &r->entries[i]);
        }
    }
}

bool dp_decode_escape_pop(struct dp_decode_worker *worker, struct dp_decode_escape *event)
{
    if (worker == NULL || event == NULL || worker->reasm.escapes == NULL) {
        return false;
    }
    struct dp_decode_reasm *r = &worker->reasm;
    if (r->escape_head == r->escape_tail) {
        return false;
    }
    *event = r->escapes[r->escape_tail & r->escape_mask];
    r->escape_tail++;
    return true;
}

static void key_of(const struct pkt_meta *meta, uint8_t src[16], uint8_t dst[16])
{
    memset(src, 0, 16U);
    memset(dst, 0, 16U);
    if (meta->key.ip_version == 4U) {
        memcpy(src, &meta->key.address.ipv4.src, 4U);
        memcpy(dst, &meta->key.address.ipv4.dst, 4U);
    } else {
        memcpy(src, meta->key.address.ipv6.src, 16U);
        memcpy(dst, meta->key.address.ipv6.dst, 16U);
    }
}

static bool same_bytes(const struct rte_mbuf *a, uint32_t a_off, const struct rte_mbuf *b,
                       uint32_t b_off, uint32_t length)
{
    uint8_t one[64];
    uint8_t two[64];
    for (uint32_t done = 0; done < length; done += sizeof(one)) {
        uint32_t n = length - done < sizeof(one) ? length - done : (uint32_t)sizeof(one);
        const void *x = rte_pktmbuf_read(a, a_off + done, n, one);
        const void *y = rte_pktmbuf_read(b, b_off + done, n, two);
        if (x == NULL || y == NULL || memcmp(x, y, n) != 0) {
            return false;
        }
    }
    return true;
}

static void escape(struct dp_decode_worker *worker, const struct pkt_meta *meta,
                   const struct dp_decode_detail *d, uint8_t kind, uint32_t ov_offset,
                   uint32_t ov_length)
{
    struct dp_decode_reasm *r = &worker->reasm;
    worker->counters.escape_events++;
    if (r->escapes == NULL || r->escape_head - r->escape_tail > r->escape_mask) {
        worker->counters.escape_lost++;
        return;
    }
    struct dp_decode_escape *ev = &r->escapes[r->escape_head & r->escape_mask];
    memset(ev, 0, sizeof(*ev));
    ev->tsc = meta->timestamp_tsc;
    key_of(meta, ev->src, ev->dst);
    ev->ident = d->frag.ident;
    ev->offset = d->frag.offset;
    ev->length = d->frag.data_length;
    ev->overlap_offset = ov_offset;
    ev->overlap_length = ov_length;
    ev->port_id = meta->port_id;
    ev->version = d->frag.version;
    ev->proto = meta->key.l4_proto;
    ev->kind = kind;
    ev->tunnel_depth = d->tunnel_count;
    r->escape_head++;
}

static struct dp_decode_reasm_entry *lookup(struct dp_decode_worker *worker,
                                            const struct pkt_meta *meta,
                                            const struct dp_decode_detail *d)
{
    struct dp_decode_reasm *r = &worker->reasm;
    uint8_t src[16];
    uint8_t dst[16];
    key_of(meta, src, dst);
    uint32_t crc = rte_hash_crc(src, 16U, d->frag.ident ^ d->frag.context);
    crc = rte_hash_crc(dst, 16U, crc ^ ((uint32_t)d->frag.version << 8 | meta->key.l4_proto));
    struct dp_decode_reasm_entry *ways =
        r->entries + (crc & (r->buckets - 1U)) * DP_DECODE_REASM_WAYS;
    struct dp_decode_reasm_entry *victim = NULL;
    uint64_t now = meta->timestamp_tsc;
    for (unsigned i = 0; i < DP_DECODE_REASM_WAYS; ++i) {
        struct dp_decode_reasm_entry *e = &ways[i];
        if (e->used != 0U && e->ident == d->frag.ident && e->context == d->frag.context &&
            e->version == d->frag.version && e->proto == meta->key.l4_proto &&
            memcmp(e->src, src, 16U) == 0 && memcmp(e->dst, dst, 16U) == 0) {
            if (!expired(r, e, now)) {
                return e;
            }
            release(r, e);
            worker->counters.reasm_timeouts++;
        }
        if (victim == NULL ||
            (victim->used != 0U && (e->used == 0U || e->first_tsc < victim->first_tsc))) {
            victim = e;
        }
    }
    if (victim->used != 0U) {
        release(r, victim);
        worker->counters.reasm_evictions++;
    }
    memset(victim, 0, sizeof(*victim));
    memcpy(victim->src, src, 16U);
    memcpy(victim->dst, dst, 16U);
    victim->ident = d->frag.ident;
    victim->context = d->frag.context;
    victim->version = d->frag.version;
    victim->proto = meta->key.l4_proto;
    victim->first_tsc = now;
    victim->used = 1U;
    return victim;
}

/* 截断报文链到 length 字节并释放多余段。 / Truncate a chain to length bytes. */
static void chain_trim(struct rte_mbuf *m, uint32_t length)
{
    struct rte_mbuf *seg = m;
    uint32_t left = length;
    uint16_t segs = 1U;
    while (seg->data_len < left && seg->next != NULL) {
        left -= seg->data_len;
        seg = seg->next;
        segs++;
    }
    seg->data_len = (uint16_t)left;
    if (seg->next != NULL) {
        struct rte_mbuf *rest = seg->next;
        rest->nb_segs = (uint16_t)(m->nb_segs - segs);
        rest->pkt_len = 0U;
        seg->next = NULL;
        rte_pktmbuf_free(rest);
    }
    m->nb_segs = segs;
    m->pkt_len = length;
}

/* 去掉报文链前 length 字节，返回新的首段。 / Strip leading bytes and return the new head. */
static struct rte_mbuf *chain_strip(struct rte_mbuf *m, uint32_t length)
{
    uint32_t pkt_len = m->pkt_len - length;
    uint16_t segs = m->nb_segs;
    while (length >= m->data_len && m->next != NULL) {
        struct rte_mbuf *next = m->next;
        length -= m->data_len;
        m->next = NULL;
        m->nb_segs = 1U;
        rte_pktmbuf_free_seg(m);
        m = next;
        segs--;
    }
    m->data_off = (uint16_t)(m->data_off + length);
    m->data_len = (uint16_t)(m->data_len - length);
    m->nb_segs = segs;
    m->pkt_len = pkt_len;
    return m;
}

static struct rte_mbuf *assemble(struct dp_decode_reasm *r, struct dp_decode_reasm_entry *e)
{
    struct dp_decode_frag *f = slots(r, e);
    struct rte_mbuf *head = f[0].mbuf;
    chain_trim(head, f[0].data_offset + f[0].length);
    for (uint8_t i = 1; i < e->count; ++i) {
        struct rte_mbuf *part = f[i].mbuf;
        chain_trim(part, f[i].data_offset + f[i].length);
        part = chain_strip(part, f[i].data_offset);
        if (part->pkt_len == 0U) {
            rte_pktmbuf_free(part);
        } else {
            struct rte_mbuf *last = rte_pktmbuf_lastseg(head);
            last->next = part;
            head->nb_segs = (uint16_t)(head->nb_segs + part->nb_segs);
            head->pkt_len += part->pkt_len;
            part->nb_segs = 1U;
            part->pkt_len = part->data_len;
        }
        f[i].mbuf = NULL;
    }
    f[0].mbuf = NULL;
    e->used = 0U;
    e->count = 0U;
    return head;
}

enum dp_reasm_result dp_reasm_insert(struct dp_decode_worker *worker, struct rte_mbuf **slot,
                                     struct pkt_meta *meta, const struct dp_decode_detail *d,
                                     struct dp_decode_resume *resume)
{
    struct dp_decode_reasm *r = &worker->reasm;
    struct rte_mbuf *mbuf = *slot;
    uint32_t offset = d->frag.offset;
    uint32_t length = d->frag.data_length;
    uint32_t end = offset + length;
    if (length == 0U || end > REASM_MAX_DATAGRAM) {
        return DP_REASM_DROP;
    }
    struct dp_decode_reasm_entry *e = lookup(worker, meta, d);
    struct dp_decode_frag *f = slots(r, e);
    if (d->frag.more == 0U) {
        bool bad = e->total != 0U && e->total != end;
        for (uint8_t i = 0; !bad && i < e->count; ++i) {
            bad = f[i].offset + f[i].length > end;
        }
        if (bad) {
            escape(worker, meta, d, DP_ESCAPE_FRAG_LENGTH, end, 0U);
            return DP_REASM_DROP;
        }
    } else if (e->total != 0U && end > e->total) {
        escape(worker, meta, d, DP_ESCAPE_FRAG_LENGTH, end, 0U);
        return DP_REASM_DROP;
    }
    uint8_t at = e->count;
    uint8_t kind = DP_ESCAPE_NONE;
    uint32_t ov_lo = 0U;
    uint32_t ov_hi = 0U;
    for (uint8_t i = 0; i < e->count; ++i) {
        uint32_t other = f[i].offset + f[i].length;
        if (offset < other && f[i].offset < end && kind != DP_ESCAPE_FRAG_CONFLICT) {
            uint32_t lo = offset > f[i].offset ? offset : f[i].offset;
            uint32_t hi = end < other ? end : other;
            bool same = same_bytes(f[i].mbuf, f[i].data_offset + (lo - f[i].offset), mbuf,
                                   d->frag.data_offset + (lo - offset), hi - lo);
            if (!same || kind == DP_ESCAPE_NONE) {
                ov_lo = lo;
                ov_hi = hi;
            } else {
                ov_hi = hi;
            }
            kind = same ? DP_ESCAPE_FRAG_OVERLAP : DP_ESCAPE_FRAG_CONFLICT;
        }
        if (at == e->count && f[i].offset > offset) {
            at = i;
        }
    }
    if (kind != DP_ESCAPE_NONE) {
        escape(worker, meta, d, kind, ov_lo, ov_hi - ov_lo);
        return DP_REASM_DROP;
    }
    if (e->count == r->max_frags || e->segs + mbuf->nb_segs > DP_DECODE_MAX_SEGS ||
        (offset == 0U && d->frag.data_offset + REASM_MAX_DATAGRAM > DP_DECODE_MAX_FRAME * 2U)) {
        release(r, e);
        worker->counters.reasm_limits++;
        return DP_REASM_DROP;
    }
    memmove(&f[at + 1U], &f[at], (size_t)(e->count - at) * sizeof(*f));
    f[at] = (struct dp_decode_frag){
        .mbuf = mbuf, .offset = offset, .length = length, .data_offset = d->frag.data_offset};
    e->count++;
    e->segs = (uint16_t)(e->segs + mbuf->nb_segs);
    e->received += length;
    if (offset == 0U) {
        e->l3_offset = d->frag.l3_offset;
    }
    if (d->frag.more == 0U) {
        e->total = end;
    }
    *slot = NULL;
    if (e->total == 0U || e->received != e->total) {
        worker->counters.reasm_held++;
        return DP_REASM_HELD;
    }
    uint64_t tsc = meta->timestamp_tsc;
    resume->l3_offset = e->l3_offset;
    resume->end = f[0].data_offset + e->total;
    struct rte_mbuf *head = assemble(r, e);
    pkt_meta_from_mbuf(head)->timestamp_tsc = tsc;
    *slot = head;
    worker->counters.reasm_completed++;
    return DP_REASM_DONE;
}
