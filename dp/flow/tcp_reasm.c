#include "tcp_reasm.h"

#include <string.h>
#include <sys/types.h>

#include <rte_malloc.h>
#include <rte_mbuf.h>

#include "mempool_limits.h"

#define TCP_REASM_SEQ_HALF UINT32_C(0x80000000)
#define TCP_REASM_MAX_PAYLOAD UINT16_MAX

struct tcp_reasm_seg {
    struct tcp_reasm_seg *prev;
    struct tcp_reasm_seg *next;
    struct rte_mbuf *mbuf;
    uint32_t seq;
    uint32_t length;
    uint32_t offset;
    uint32_t original_seq;
    uint32_t original_length;
} __rte_cache_aligned;

struct tcp_reasm_dir {
    struct tcp_reasm_seg *head;
    struct tcp_reasm_seg *tail;
    uint32_t next_seq;
    uint32_t bytes;
    uint16_t count;
    bool initialized;
    bool bypass;
};

struct tcp_reasm_state {
    struct tcp_reasm_dir dirs[2];
    struct tcp_reasm_worker *owner;
    struct tcp_reasm_state *next;
} __rte_cache_aligned;

struct tcp_reasm_worker {
    struct tcp_reasm_seg *free_segments;
    struct tcp_reasm_state *free_states;
    struct tcp_reasm_config config;
    struct tcp_reasm_output output;
    struct tcp_reasm_stats stats;
    struct tcp_reasm_seg *segments;
    struct tcp_reasm_state *states;
    uint32_t active_states;
} __rte_cache_aligned;

struct tcp_reasm_input {
    struct rte_mbuf *mbuf;
    uint32_t seq;
    uint32_t offset;
    uint32_t length;
};

struct tcp_reasm_cursor {
    const struct rte_mbuf *mbuf;
    uint32_t offset;
};

static char bypass_handle;

struct tcp_reasm_worker *tcp_reasm_worker_create(const struct tcp_reasm_config *config,
                                                 const struct tcp_reasm_output *output)
{
    if (config == NULL || output == NULL || output->deliver == NULL ||
        config->segment_capacity == 0U || config->segment_capacity > DP_MEMPOOL_MAX_MBUFS ||
        config->state_capacity == 0U || config->state_capacity > DP_MEMPOOL_MAX_FLOWS ||
        config->direction_capacity > TCP_REASM_MAX_SEGS_PER_DIR ||
        (unsigned)config->policy > TCP_REASM_WINDOWS) {
        return NULL;
    }
    const int socket = config->socket_id;
    struct tcp_reasm_worker *w =
        rte_zmalloc_socket("tcp_reasm_worker", sizeof(*w), RTE_CACHE_LINE_SIZE, socket);
    if (w == NULL) {
        return NULL;
    }
    w->segments =
        rte_zmalloc_socket("tcp_reasm_segments", config->segment_capacity * sizeof(*w->segments),
                           RTE_CACHE_LINE_SIZE, socket);
    w->states = rte_zmalloc_socket("tcp_reasm_states", config->state_capacity * sizeof(*w->states),
                                   RTE_CACHE_LINE_SIZE, socket);
    if (w->segments == NULL || w->states == NULL) {
        rte_free(w->states);
        rte_free(w->segments);
        rte_free(w);
        return NULL;
    }

    w->config = *config;
    w->output = *output;
    if (w->config.direction_capacity == 0U) {
        w->config.direction_capacity = TCP_REASM_MAX_SEGS_PER_DIR;
    }
    for (uint32_t i = 0; i < config->segment_capacity; ++i) {
        w->segments[i].next = w->free_segments;
        w->free_segments = &w->segments[i];
    }
    for (uint32_t i = 0; i < config->state_capacity; ++i) {
        w->states[i].next = w->free_states;
        w->free_states = &w->states[i];
    }
    return w;
}

bool tcp_reasm_worker_destroy(struct tcp_reasm_worker *w)
{
    if (w == NULL || w->active_states != 0U) {
        return false;
    }
    rte_free(w->states);
    rte_free(w->segments);
    rte_free(w);
    return true;
}

const struct tcp_reasm_stats *tcp_reasm_worker_stats(const struct tcp_reasm_worker *w)
{
    return w == NULL ? NULL : &w->stats;
}

bool tcp_reasm_detect_buf(struct detect_buf *buf, uint16_t buffer_id, const uint8_t *data,
                          uint32_t len)
{
    return detect_buf_init(buf, buffer_id, data, len, 0U);
}

static bool input_valid(const struct rte_mbuf *mbuf, uint32_t offset, uint32_t length)
{
    if (mbuf == NULL || mbuf->nb_segs == 0U || mbuf->nb_segs > TCP_REASM_MAX_MBUF_SEGS ||
        length > TCP_REASM_MAX_PAYLOAD || offset > mbuf->pkt_len ||
        length > mbuf->pkt_len - offset) {
        return false;
    }
    uint32_t total = 0U;
    const struct rte_mbuf *seg = mbuf;
    for (uint16_t i = 0; i < mbuf->nb_segs; ++i) {
        if (seg == NULL || seg->buf_addr == NULL || seg->data_off > seg->buf_len ||
            seg->data_len > seg->buf_len - seg->data_off) {
            return false;
        }
        total += seg->data_len;
        seg = seg->next;
    }
    return seg == NULL && total == mbuf->pkt_len;
}

static bool cursor_span(struct tcp_reasm_cursor *c, const uint8_t **data, uint32_t *length)
{
    for (unsigned i = 0; i < TCP_REASM_MAX_MBUF_SEGS && c->mbuf != NULL; ++i) {
        if (c->offset < c->mbuf->data_len) {
            *data = rte_pktmbuf_mtod_offset(c->mbuf, const uint8_t *, c->offset);
            *length = c->mbuf->data_len - c->offset;
            return true;
        }
        c->offset -= c->mbuf->data_len;
        c->mbuf = c->mbuf->next;
    }
    return false;
}

static void deliver(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                    const struct tcp_reasm_input *in, enum tcp_reasm_delivery mode)
{
    struct tcp_reasm_cursor c = {in->mbuf, in->offset};
    uint32_t remaining = in->length;
    for (unsigned i = 0; i < TCP_REASM_MAX_MBUF_SEGS && remaining != 0U; ++i) {
        const uint8_t *data;
        uint32_t span;
        if (!cursor_span(&c, &data, &span)) {
            break;
        }
        const uint32_t n = RTE_MIN(span, remaining);
        w->output.deliver(w->output.opaque, flow, dir, data, n, mode);
        w->stats.delivered_bytes += n;
        remaining -= n;
        c.offset += n;
    }
}

static bool overlap_equal(const struct tcp_reasm_input *in, uint32_t input_delta,
                          const struct tcp_reasm_seg *old, uint32_t old_delta, uint32_t length)
{
    struct tcp_reasm_cursor a = {in->mbuf, in->offset + input_delta};
    struct tcp_reasm_cursor b = {old->mbuf, old->offset + old_delta};
    for (unsigned i = 0; i < 2U * TCP_REASM_MAX_MBUF_SEGS && length != 0U; ++i) {
        const uint8_t *data_a;
        const uint8_t *data_b;
        uint32_t span_a, span_b;
        if (!cursor_span(&a, &data_a, &span_a) || !cursor_span(&b, &data_b, &span_b)) {
            return false;
        }
        const uint32_t span = RTE_MIN(span_a, span_b);
        const uint32_t n = RTE_MIN(length, span);
        if (memcmp(data_a, data_b, n) != 0) {
            return false;
        }
        a.offset += n;
        b.offset += n;
        length -= n;
    }
    return length == 0U;
}

static void seg_remove(struct tcp_reasm_worker *w, struct tcp_reasm_dir *d, struct tcp_reasm_seg *n)
{
    if (n->prev != NULL) {
        n->prev->next = n->next;
    } else {
        d->head = n->next;
    }
    if (n->next != NULL) {
        n->next->prev = n->prev;
    } else {
        d->tail = n->prev;
    }
    d->bytes -= n->length;
    --d->count;
    rte_pktmbuf_free(n->mbuf);
    n->next = w->free_segments;
    w->free_segments = n;
}

static bool seg_insert(struct tcp_reasm_worker *w, struct tcp_reasm_dir *d,
                       struct tcp_reasm_seg *before, const struct tcp_reasm_input *in,
                       uint32_t delta, uint32_t length)
{
    if (d->count == w->config.direction_capacity) {
        ++w->stats.direction_limit;
        return false;
    }
    struct tcp_reasm_seg *n = w->free_segments;
    if (n == NULL) {
        ++w->stats.seg_pool_exhausted;
        return false;
    }
    const struct rte_mbuf *seg = in->mbuf;
    if (seg == NULL || seg->nb_segs == 0U || seg->nb_segs > TCP_REASM_MAX_MBUF_SEGS) {
        return false;
    }
    const uint16_t nb_segs = seg->nb_segs;
    for (uint16_t i = 0; i < nb_segs; ++i, seg = seg->next) {
        if (seg == NULL) {
            return false;
        }
        if (rte_mbuf_refcnt_read(seg) == UINT16_MAX) {
            ++w->stats.ref_limit;
            return false;
        }
    }
    rte_pktmbuf_refcnt_update(in->mbuf, 1);
    w->free_segments = n->next;
    *n = (struct tcp_reasm_seg){.prev = before != NULL ? before->prev : d->tail,
                                .next = before,
                                .mbuf = in->mbuf,
                                .seq = in->seq + delta,
                                .offset = in->offset + delta,
                                .length = length,
                                .original_seq = in->seq,
                                .original_length = in->length};
    if (n->prev != NULL) {
        n->prev->next = n;
    } else {
        d->head = n;
    }
    if (before != NULL) {
        before->prev = n;
    } else {
        d->tail = n;
    }
    d->bytes += length;
    ++d->count;
    return true;
}

static void clear(struct tcp_reasm_worker *w, struct tcp_reasm_dir *d)
{
    for (unsigned i = 0; i < TCP_REASM_MAX_SEGS_PER_DIR && d->head != NULL; ++i) {
        seg_remove(w, d, d->head);
    }
}

bool tcp_reasm_release(struct tcp_reasm_worker *w, struct dp_flow *flow)
{
    if (w == NULL || flow == NULL) {
        return false;
    }
    struct tcp_reasm_state *s = flow->cl1.reassembly_handle;
    if (s != NULL && flow->cl1.reassembly_handle != &bypass_handle) {
        if (s->owner != w) {
            return false;
        }
        clear(w, &s->dirs[0]);
        clear(w, &s->dirs[1]);
        s->next = w->free_states;
        w->free_states = s;
        --w->active_states;
    }
    flow->cl1.reassembly_handle = NULL;
    return true;
}

static void deliver_cached(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                           struct tcp_reasm_dir *d, struct tcp_reasm_seg *n)
{
    const struct tcp_reasm_input in = {n->mbuf, n->seq, n->offset, n->length};
    deliver(w, flow, dir, &in, TCP_REASM_STREAM);
    d->next_seq += n->length;
    seg_remove(w, d, n);
}

static void drain(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                  struct tcp_reasm_dir *d)
{
    for (unsigned i = 0; i < TCP_REASM_MAX_SEGS_PER_DIR; ++i) {
        struct tcp_reasm_seg *n = d->head;
        if (n == NULL || n->seq != d->next_seq) {
            break;
        }
        deliver_cached(w, flow, dir, d, n);
    }
}

static void retransmit(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir)
{
    ++w->stats.retransmit;
    if (flow->cl1.retransmits[dir] < UINT16_MAX) {
        ++flow->cl1.retransmits[dir];
    }
}

static bool new_wins(enum tcp_reasm_policy policy, const struct tcp_reasm_input *in,
                     const struct tcp_reasm_seg *old)
{
    if (policy == TCP_REASM_LAST) {
        return true;
    }
    if (policy == TCP_REASM_BSD || policy == TCP_REASM_LINUX) {
        /* 只比较未裁剪的原始报文起点。 / Compare original, unclipped starts. */
        const uint32_t delta = in->seq - old->original_seq;
        return delta > TCP_REASM_SEQ_HALF ||
               (policy == TCP_REASM_LINUX && delta == 0U && in->length > old->original_length);
    }
    return false;
}

static void trim_left(struct tcp_reasm_dir *d, struct tcp_reasm_seg *n, uint32_t bytes)
{
    n->seq += bytes;
    n->offset += bytes;
    n->length -= bytes;
    d->bytes -= bytes;
}

static bool retain_right(struct tcp_reasm_worker *w, struct tcp_reasm_dir *d,
                         struct tcp_reasm_seg *old, uint32_t seq)
{
    const struct tcp_reasm_input original = {old->mbuf, old->original_seq,
                                             old->offset - (old->seq - old->original_seq),
                                             old->original_length};
    return seg_insert(w, d, old->next, &original, seq - original.seq, old->seq + old->length - seq);
}

static void deliver_slice(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                          struct tcp_reasm_dir *d, const struct tcp_reasm_input *in,
                          uint32_t offset, uint32_t length)
{
    const struct tcp_reasm_input chunk = {in->mbuf, in->seq + offset, in->offset + offset, length};
    deliver(w, flow, dir, &chunk, TCP_REASM_STREAM);
    d->next_seq += length;
}

static bool merge_segment(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                          struct tcp_reasm_dir *d, const struct tcp_reasm_input *in, uint32_t begin,
                          uint32_t end, uint32_t trim)
{
    const uint32_t base_seq = d->next_seq;
    const bool contiguous = begin == 0U;
    struct tcp_reasm_seg *old = d->head;
    uint32_t cursor = begin;
    uint32_t covered = 0U;
    bool inconsistent = false;
    for (unsigned i = 0; i < TCP_REASM_MAX_SEGS_PER_DIR && old != NULL; ++i) {
        const uint32_t left = old->seq - base_seq;
        const uint32_t right = left + old->length;
        if (left >= end || cursor >= end) {
            break;
        }
        if (right <= cursor) {
            old = old->next;
            continue;
        }
        const uint32_t a = RTE_MAX(left, cursor);
        const uint32_t b = RTE_MIN(right, end);
        if (covered == 0U) {
            ++w->stats.overlap;
        }
        covered += b - a;
        if (!inconsistent && !overlap_equal(in, trim + a - begin, old, a - left, b - a)) {
            inconsistent = true;
            ++w->stats.overlap_inconsistent;
            if (w->output.inconsistent != NULL) {
                w->output.inconsistent(w->output.opaque, flow, dir, base_seq + a, b - a);
            }
        }

        if (!new_wins(w->config.policy, in, old)) {
            if (contiguous) {
                if (cursor < left) {
                    deliver_slice(w, flow, dir, d, in, trim + cursor, left - cursor);
                }
                struct tcp_reasm_seg *next = old->next;
                deliver_cached(w, flow, dir, d, old);
                cursor = right;
                old = next;
                continue;
            }
            if (cursor < left && !seg_insert(w, d, old, in, trim + cursor - begin, left - cursor)) {
                return false;
            }
            cursor = b;
            old = old->next;
        } else if (left < cursor) {
            if (right > end && !retain_right(w, d, old, base_seq + end)) {
                return false;
            }
            old->length = cursor - left;
            d->bytes -= right - cursor;
            old = old->next;
        } else if (right > end) {
            trim_left(d, old, end - left);
            break;
        } else {
            struct tcp_reasm_seg *next = old->next;
            seg_remove(w, d, old);
            old = next;
        }
    }
    if (cursor < end) {
        if (contiguous) {
            deliver_slice(w, flow, dir, d, in, trim + cursor, end - cursor);
        } else if (!seg_insert(w, d, old, in, trim + cursor - begin, end - cursor)) {
            return false;
        }
    }
    if (trim != 0U || (covered == in->length && !inconsistent)) {
        retransmit(w, flow, dir);
    }
    return true;
}

static enum tcp_reasm_result bypass(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                                    const struct tcp_reasm_input *in)
{
    deliver(w, flow, dir, in, TCP_REASM_PACKET);
    return TCP_REASM_BYPASS;
}

enum tcp_reasm_result tcp_reasm_push(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                                     struct rte_mbuf *mbuf, uint32_t seq, bool syn, uint32_t offset,
                                     uint32_t length)
{
    if (w == NULL || flow == NULL || dir >= 2U || !input_valid(mbuf, offset, length)) {
        return TCP_REASM_INVALID;
    }
    const struct tcp_reasm_input in = {mbuf, seq + (uint32_t)syn, offset, length};
    if (flow->cl1.reassembly_handle == &bypass_handle) {
        ++w->stats.segments;
        return bypass(w, flow, dir, &in);
    }
    struct tcp_reasm_state *s = flow->cl1.reassembly_handle;
    if (s != NULL && s->owner != w) {
        return TCP_REASM_INVALID;
    }
    ++w->stats.segments;
    if (length == 0U && !syn) {
        return TCP_REASM_OK;
    }
    if (s == NULL) {
        s = w->free_states;
        if (s == NULL) {
            ++w->stats.state_pool_exhausted;
            flow->cl1.reassembly_handle = &bypass_handle;
            return bypass(w, flow, dir, &in);
        }
        w->free_states = s->next;
        *s = (struct tcp_reasm_state){.owner = w};
        flow->cl1.reassembly_handle = s;
        ++w->active_states;
    }
    struct tcp_reasm_dir *d = &s->dirs[dir];
    if (d->bypass) {
        return bypass(w, flow, dir, &in);
    }
    if (!d->initialized) {
        d->next_seq = in.seq;
        d->initialized = true;
    }
    if (length == 0U) {
        return TCP_REASM_OK;
    }

    uint32_t begin = in.seq - d->next_seq;
    if (begin == TCP_REASM_SEQ_HALF) {
        return TCP_REASM_INVALID;
    }
    uint32_t trim = 0U;
    if (begin > TCP_REASM_SEQ_HALF) {
        trim = d->next_seq - in.seq;
        if (trim >= length) {
            retransmit(w, flow, dir);
            return TCP_REASM_OK;
        }
        begin = 0U;
    }
    const uint32_t end = begin + length - trim;
    if (end > TCP_REASM_SEQ_HALF) {
        return TCP_REASM_INVALID;
    }
    if (begin == 0U && (d->head == NULL || end <= d->head->seq - d->next_seq)) {
        if (trim != 0U) {
            retransmit(w, flow, dir);
        }
        ++w->stats.in_order_fast;
        deliver_slice(w, flow, dir, d, &in, trim, length - trim);
        drain(w, flow, dir, d);
        return TCP_REASM_OK;
    }
    if (begin != 0U && flow->cl1.out_of_order[dir] < UINT16_MAX) {
        ++flow->cl1.out_of_order[dir];
    }
    if (!merge_segment(w, flow, dir, d, &in, begin, end, trim)) {
        clear(w, d);
        d->bypass = true;
        return bypass(w, flow, dir, &in);
    }
    if (begin != 0U) {
        ++w->stats.ooo_queued;
    }
    drain(w, flow, dir, d);
    return TCP_REASM_OK;
}
