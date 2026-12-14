#include "tcp_reasm.h"

#include <string.h>
#include <sys/types.h>

#include <rte_malloc.h>
#include <rte_mbuf.h>

#include "mempool_limits.h"

#define TCP_REASM_SEQ_HALF UINT32_C(0x80000000)
#define TCP_REASM_MAX_PAYLOAD UINT16_MAX
#define TCP_REASM_BUDGET_CAS_RETRIES 64U

enum tcp_reasm_fail {
    TCP_REASM_FAIL_NONE = 0,
    TCP_REASM_FAIL_DIR_LIMIT,
    TCP_REASM_FAIL_SEG_POOL,
    TCP_REASM_FAIL_REF_LIMIT,
    TCP_REASM_FAIL_FLOW_MEM,
    TCP_REASM_FAIL_GLOBAL_MEM,
};

struct tcp_reasm_seg {
    struct tcp_reasm_seg *prev;
    struct tcp_reasm_seg *next;
    struct rte_mbuf *mbuf;
    uint32_t seq;
    uint32_t length;
    uint32_t offset;
    uint32_t original_seq;
    uint32_t original_length;
    uint64_t rx_tsc;
} __rte_cache_aligned;

struct tcp_reasm_dir {
    struct tcp_reasm_seg *head;
    struct tcp_reasm_seg *tail;
    uint64_t gap_since_tsc;
    uint32_t next_seq;
    uint32_t bytes;
    uint16_t count;
    bool initialized;
    bool bypass;
    bool gap_ts_valid;
};

struct tcp_reasm_state {
    struct tcp_reasm_dir dirs[2];
    struct dp_flow *flow;
    struct tcp_reasm_worker *owner;
    struct tcp_reasm_state *next;
    struct tcp_reasm_state *gap_prev;
    struct tcp_reasm_state *gap_next;
    uint64_t inspected_bytes;
    bool in_gap_list;
} __rte_cache_aligned;

struct tcp_reasm_worker {
    struct tcp_reasm_seg *free_segments;
    struct tcp_reasm_state *free_states;
    struct tcp_reasm_state *gap_head;
    struct tcp_reasm_state *gap_tail;
    struct tcp_reasm_state *gap_cursor;
    struct tcp_reasm_config config;
    struct tcp_reasm_output output;
    struct tcp_reasm_stats stats;
    struct tcp_reasm_seg *segments;
    struct tcp_reasm_state *states;
    uint64_t cached_bytes;
    uint32_t active_states;
    uint32_t gap_states;
} __rte_cache_aligned;

struct tcp_reasm_input {
    struct rte_mbuf *mbuf;
    uint32_t seq;
    uint32_t offset;
    uint32_t length;
    uint64_t rx_tsc;
};

struct tcp_reasm_cursor {
    const struct rte_mbuf *mbuf;
    uint32_t offset;
};

static char bypass_handle;
static char depth_done_handle;

void tcp_reasm_config_default(struct tcp_reasm_config *config, uint64_t tsc_hz)
{
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->direction_capacity = TCP_REASM_MAX_SEGS_PER_DIR;
    config->policy = TCP_REASM_FIRST;
    config->socket_id = SOCKET_ID_ANY;
    config->flow_max_bytes = DP_MEMPOOL_MAX_FLOW_BYTES;
    config->global_max_bytes = DP_MEMPOOL_MAX_REASSEMBLY_BYTES;
    config->gap_timeout_tsc = tsc_hz <= UINT64_MAX / TCP_REASM_DEFAULT_GAP_TIMEOUT_SEC
                                  ? tsc_hz * TCP_REASM_DEFAULT_GAP_TIMEOUT_SEC
                                  : UINT64_MAX;
}

bool tcp_reasm_budget_init(struct tcp_reasm_budget *budget, uint64_t limit_bytes)
{
    if (budget == NULL || limit_bytes == 0U || limit_bytes > DP_MEMPOOL_MAX_REASSEMBLY_BYTES) {
        return false;
    }
    atomic_init(&budget->used_bytes, 0U);
    budget->limit_bytes = limit_bytes;
    return true;
}

uint64_t tcp_reasm_budget_used(const struct tcp_reasm_budget *budget)
{
    return budget == NULL ? 0U : atomic_load_explicit(&budget->used_bytes, memory_order_acquire);
}

struct tcp_reasm_worker *tcp_reasm_worker_create(const struct tcp_reasm_config *config,
                                                 const struct tcp_reasm_output *output)
{
    if (config == NULL || output == NULL || output->deliver == NULL ||
        config->segment_capacity == 0U || config->segment_capacity > DP_MEMPOOL_MAX_MBUFS ||
        config->state_capacity == 0U || config->state_capacity > DP_MEMPOOL_MAX_FLOWS ||
        config->direction_capacity > TCP_REASM_MAX_SEGS_PER_DIR ||
        (unsigned)config->policy > TCP_REASM_WINDOWS ||
        config->flow_max_bytes > DP_MEMPOOL_MAX_FLOW_BYTES ||
        config->global_max_bytes > DP_MEMPOOL_MAX_REASSEMBLY_BYTES ||
        (config->global_budget != NULL &&
         (config->global_budget->limit_bytes == 0U ||
          config->global_budget->limit_bytes > DP_MEMPOOL_MAX_REASSEMBLY_BYTES))) {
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
    if (w->config.flow_max_bytes == 0U) {
        w->config.flow_max_bytes = DP_MEMPOOL_MAX_FLOW_BYTES;
    }
    if (w->config.global_max_bytes == 0U) {
        w->config.global_max_bytes = DP_MEMPOOL_MAX_REASSEMBLY_BYTES;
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

uint64_t tcp_reasm_worker_cached_bytes(const struct tcp_reasm_worker *w)
{
    return w == NULL ? 0U : w->cached_bytes;
}

uint32_t tcp_reasm_worker_active_states(const struct tcp_reasm_worker *w)
{
    return w == NULL ? 0U : w->active_states;
}

bool tcp_reasm_detect_buf(struct detect_buf *buf, uint16_t buffer_id, const uint8_t *data,
                          uint32_t len)
{
    return detect_buf_init(buf, buffer_id, data, len, 0U);
}

static bool global_reserve(struct tcp_reasm_worker *w, uint32_t bytes)
{
    if (bytes > w->config.global_max_bytes ||
        w->cached_bytes > w->config.global_max_bytes - bytes) {
        return false;
    }
    struct tcp_reasm_budget *b = w->config.global_budget;
    if (b != NULL) {
        uint64_t cur = atomic_load_explicit(&b->used_bytes, memory_order_relaxed);
        bool reserved = false;
        for (unsigned i = 0; i < TCP_REASM_BUDGET_CAS_RETRIES; ++i) {
            if (bytes > b->limit_bytes || cur > b->limit_bytes - bytes) {
                return false;
            }
            if (atomic_compare_exchange_weak_explicit(&b->used_bytes, &cur, cur + bytes,
                                                      memory_order_acq_rel, memory_order_relaxed)) {
                reserved = true;
                break;
            }
        }
        if (!reserved) {
            return false;
        }
    }
    w->cached_bytes += bytes;
    return true;
}

static void global_release(struct tcp_reasm_worker *w, uint32_t bytes)
{
    w->cached_bytes -= bytes;
    struct tcp_reasm_budget *b = w->config.global_budget;
    if (b != NULL) {
        atomic_fetch_sub_explicit(&b->used_bytes, bytes, memory_order_release);
    }
}

static void gap_list_remove(struct tcp_reasm_worker *w, struct tcp_reasm_state *s)
{
    if (!s->in_gap_list) {
        return;
    }
    if (w->gap_cursor == s) {
        w->gap_cursor = s->gap_next;
    }
    if (s->gap_prev != NULL) {
        s->gap_prev->gap_next = s->gap_next;
    } else {
        w->gap_head = s->gap_next;
    }
    if (s->gap_next != NULL) {
        s->gap_next->gap_prev = s->gap_prev;
    } else {
        w->gap_tail = s->gap_prev;
    }
    s->gap_prev = NULL;
    s->gap_next = NULL;
    s->in_gap_list = false;
    --w->gap_states;
}

static void gap_list_sync(struct tcp_reasm_worker *w, struct tcp_reasm_state *s)
{
    const bool has_gap = s->dirs[0].head != NULL || s->dirs[1].head != NULL;
    if (has_gap && !s->in_gap_list) {
        s->gap_prev = w->gap_tail;
        s->gap_next = NULL;
        if (w->gap_tail != NULL) {
            w->gap_tail->gap_next = s;
        } else {
            w->gap_head = s;
        }
        w->gap_tail = s;
        s->in_gap_list = true;
        ++w->gap_states;
    } else if (!has_gap && s->in_gap_list) {
        gap_list_remove(w, s);
    }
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
    global_release(w, n->length);
    --d->count;
    rte_pktmbuf_free(n->mbuf);
    n->next = w->free_segments;
    w->free_segments = n;
}

static enum tcp_reasm_fail seg_insert(struct tcp_reasm_worker *w, const struct tcp_reasm_state *s,
                                      struct tcp_reasm_dir *d, struct tcp_reasm_seg *before,
                                      const struct tcp_reasm_input *in, uint32_t delta,
                                      uint32_t length)
{
    if (d->count == w->config.direction_capacity) {
        ++w->stats.direction_limit;
        return TCP_REASM_FAIL_DIR_LIMIT;
    }
    const uint32_t flow_bytes = s->dirs[0].bytes + s->dirs[1].bytes;
    if (length > w->config.flow_max_bytes || flow_bytes > w->config.flow_max_bytes - length) {
        ++w->stats.flow_mem_limit;
        return TCP_REASM_FAIL_FLOW_MEM;
    }
    struct tcp_reasm_seg *n = w->free_segments;
    if (n == NULL) {
        ++w->stats.seg_pool_exhausted;
        return TCP_REASM_FAIL_SEG_POOL;
    }
    const struct rte_mbuf *seg = in->mbuf;
    if (seg == NULL || seg->nb_segs == 0U || seg->nb_segs > TCP_REASM_MAX_MBUF_SEGS) {
        return TCP_REASM_FAIL_REF_LIMIT;
    }
    const uint16_t nb_segs = seg->nb_segs;
    for (uint16_t i = 0; i < nb_segs; ++i, seg = seg->next) {
        if (seg == NULL) {
            return TCP_REASM_FAIL_REF_LIMIT;
        }
        if (rte_mbuf_refcnt_read(seg) == UINT16_MAX) {
            ++w->stats.ref_limit;
            return TCP_REASM_FAIL_REF_LIMIT;
        }
    }
    if (!global_reserve(w, length)) {
        ++w->stats.global_mem_limit;
        return TCP_REASM_FAIL_GLOBAL_MEM;
    }
    const bool was_empty = d->head == NULL;
    rte_pktmbuf_refcnt_update(in->mbuf, 1);
    w->free_segments = n->next;
    *n = (struct tcp_reasm_seg){.prev = before != NULL ? before->prev : d->tail,
                                .next = before,
                                .mbuf = in->mbuf,
                                .seq = in->seq + delta,
                                .offset = in->offset + delta,
                                .length = length,
                                .original_seq = in->seq,
                                .original_length = in->length,
                                .rx_tsc = in->rx_tsc};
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
    if (was_empty) {
        d->gap_since_tsc = in->rx_tsc;
        d->gap_ts_valid = in->rx_tsc != 0U;
    }
    return TCP_REASM_FAIL_NONE;
}

static void clear(struct tcp_reasm_worker *w, struct tcp_reasm_dir *d)
{
    for (unsigned i = 0; i < TCP_REASM_MAX_SEGS_PER_DIR && d->head != NULL; ++i) {
        seg_remove(w, d, d->head);
    }
    d->gap_since_tsc = 0U;
    d->gap_ts_valid = false;
}

static void state_free(struct tcp_reasm_worker *w, struct tcp_reasm_state *s)
{
    clear(w, &s->dirs[0]);
    clear(w, &s->dirs[1]);
    gap_list_remove(w, s);
    s->flow = NULL;
    s->next = w->free_states;
    w->free_states = s;
    --w->active_states;
}

static void release_to_depth_done(struct tcp_reasm_worker *w, struct dp_flow *flow,
                                  struct tcp_reasm_state *s)
{
    state_free(w, s);
    flow->cl1.reassembly_handle = &depth_done_handle;
    ++w->stats.depth_reached;
}

static void degrade_flow(struct tcp_reasm_worker *w, struct dp_flow *flow,
                         struct tcp_reasm_state *s)
{
    state_free(w, s);
    flow->cl1.reassembly_handle = &bypass_handle;
    ++w->stats.degraded_flows;
}

bool tcp_reasm_release(struct tcp_reasm_worker *w, struct dp_flow *flow)
{
    if (w == NULL || flow == NULL) {
        return false;
    }
    struct tcp_reasm_state *s = flow->cl1.reassembly_handle;
    if (s != NULL && flow->cl1.reassembly_handle != &bypass_handle &&
        flow->cl1.reassembly_handle != &depth_done_handle) {
        if (s->owner != w) {
            return false;
        }
        state_free(w, s);
    }
    flow->cl1.reassembly_handle = NULL;
    return true;
}

static bool depth_reached(const struct tcp_reasm_worker *w, const struct tcp_reasm_state *s)
{
    return w->config.inspect_depth_bytes != 0U &&
           s->inspected_bytes >= w->config.inspect_depth_bytes;
}

static bool deliver_stream_bounded(struct tcp_reasm_worker *w, struct dp_flow *flow,
                                   struct tcp_reasm_state *s, uint8_t dir,
                                   const struct tcp_reasm_input *in)
{
    uint32_t len = in->length;
    if (w->config.inspect_depth_bytes != 0U) {
        if (s->inspected_bytes >= w->config.inspect_depth_bytes) {
            return true;
        }
        const uint64_t rem = w->config.inspect_depth_bytes - s->inspected_bytes;
        if (len > rem) {
            len = (uint32_t)rem;
        }
    }
    if (len != 0U) {
        const struct tcp_reasm_input chunk = {in->mbuf, in->seq, in->offset, len, in->rx_tsc};
        deliver(w, flow, dir, &chunk, TCP_REASM_STREAM);
        s->inspected_bytes += len;
    }
    return depth_reached(w, s);
}

static bool deliver_cached(struct tcp_reasm_worker *w, struct dp_flow *flow,
                           struct tcp_reasm_state *s, uint8_t dir, struct tcp_reasm_dir *d,
                           struct tcp_reasm_seg *n)
{
    const struct tcp_reasm_input in = {n->mbuf, n->seq, n->offset, n->length, n->rx_tsc};
    const bool done = deliver_stream_bounded(w, flow, s, dir, &in);
    d->next_seq += n->length;
    seg_remove(w, d, n);
    return done;
}

static bool drain(struct tcp_reasm_worker *w, struct dp_flow *flow, struct tcp_reasm_state *s,
                  uint8_t dir, struct tcp_reasm_dir *d)
{
    bool drained = false;
    for (unsigned i = 0; i < TCP_REASM_MAX_SEGS_PER_DIR; ++i) {
        struct tcp_reasm_seg *n = d->head;
        if (n == NULL || n->seq != d->next_seq) {
            break;
        }
        drained = true;
        if (deliver_cached(w, flow, s, dir, d, n)) {
            return true;
        }
    }
    if (drained) {
        if (d->head == NULL) {
            d->gap_since_tsc = 0U;
            d->gap_ts_valid = false;
        } else {
            d->gap_since_tsc = d->head->rx_tsc;
            d->gap_ts_valid = d->head->rx_tsc != 0U;
        }
    }
    return false;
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

static void trim_left(struct tcp_reasm_worker *w, struct tcp_reasm_dir *d, struct tcp_reasm_seg *n,
                      uint32_t bytes)
{
    n->seq += bytes;
    n->offset += bytes;
    n->length -= bytes;
    d->bytes -= bytes;
    global_release(w, bytes);
}

static enum tcp_reasm_fail retain_right(struct tcp_reasm_worker *w, const struct tcp_reasm_state *s,
                                        struct tcp_reasm_dir *d, struct tcp_reasm_seg *before,
                                        const struct tcp_reasm_input *original, uint32_t seq,
                                        uint32_t length)
{
    return seg_insert(w, s, d, before, original, seq - original->seq, length);
}

static bool deliver_slice(struct tcp_reasm_worker *w, struct dp_flow *flow,
                          struct tcp_reasm_state *s, uint8_t dir, struct tcp_reasm_dir *d,
                          const struct tcp_reasm_input *in, uint32_t offset, uint32_t length)
{
    const struct tcp_reasm_input chunk = {in->mbuf, in->seq + offset, in->offset + offset, length,
                                          in->rx_tsc};
    const bool done = deliver_stream_bounded(w, flow, s, dir, &chunk);
    d->next_seq += length;
    return done;
}

static bool gap_check_dir(struct tcp_reasm_worker *w, struct dp_flow *flow,
                          struct tcp_reasm_state *s, uint8_t dir, struct tcp_reasm_dir *d,
                          uint64_t now_tsc, uint32_t *skipped_out, bool flush)
{
    for (unsigned i = 0; i < TCP_REASM_MAX_SEGS_PER_DIR && d->head != NULL; ++i) {
        const bool timed_out = w->config.gap_timeout_tsc != 0U && now_tsc != 0U &&
                               d->gap_ts_valid && now_tsc >= d->gap_since_tsc &&
                               now_tsc - d->gap_since_tsc >= w->config.gap_timeout_tsc;
        const uint32_t ooo_span = (d->tail->seq + d->tail->length) - d->next_seq;
        const bool window_exceeded =
            w->config.gap_window_bytes != 0U && ooo_span > w->config.gap_window_bytes;
        if (!flush && !timed_out && !window_exceeded) {
            break;
        }
        const uint32_t gap_seq = d->next_seq;
        const uint32_t gap_len = d->head->seq - d->next_seq;
        ++w->stats.gaps;
        w->stats.gap_bytes += gap_len;
        if (skipped_out != NULL) {
            ++(*skipped_out);
        }
        if (w->output.gap == NULL) {
            clear(w, d);
            d->bypass = true;
            ++w->stats.degraded_flows;
            return false;
        }
        w->output.gap(w->output.opaque, flow, dir, gap_seq, gap_len);
        d->next_seq = d->head->seq;
        if (drain(w, flow, s, dir, d)) {
            return true;
        }
    }
    return false;
}

bool tcp_reasm_flush(struct tcp_reasm_worker *w, struct dp_flow *flow)
{
    if (w == NULL || flow == NULL) {
        return false;
    }
    struct tcp_reasm_state *s = flow->cl1.reassembly_handle;
    if (s == NULL || flow->cl1.reassembly_handle == &bypass_handle ||
        flow->cl1.reassembly_handle == &depth_done_handle) {
        return true;
    }
    if (s->owner != w) {
        return false;
    }
    for (uint8_t dir = 0U; dir < 2U; dir++) {
        if (gap_check_dir(w, flow, s, dir, &s->dirs[dir], 0U, NULL, true)) {
            release_to_depth_done(w, flow, s);
            break;
        }
    }
    return true;
}

static enum tcp_reasm_fail merge_segment(struct tcp_reasm_worker *w, struct dp_flow *flow,
                                         struct tcp_reasm_state *s, uint8_t dir,
                                         struct tcp_reasm_dir *d, const struct tcp_reasm_input *in,
                                         uint32_t begin, uint32_t end, uint32_t trim,
                                         bool *done_out)
{
    const uint32_t base_seq = d->next_seq;
    const bool contiguous = begin == 0U;
    struct tcp_reasm_seg *old = d->head;
    uint32_t cursor = begin;
    uint32_t covered = 0U;
    bool inconsistent = false;
    *done_out = false;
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
                if (cursor < left &&
                    deliver_slice(w, flow, s, dir, d, in, trim + cursor, left - cursor)) {
                    *done_out = true;
                    return TCP_REASM_FAIL_NONE;
                }
                struct tcp_reasm_seg *next = old->next;
                if (deliver_cached(w, flow, s, dir, d, old)) {
                    *done_out = true;
                    return TCP_REASM_FAIL_NONE;
                }
                cursor = right;
                old = next;
                continue;
            }
            if (cursor < left) {
                const enum tcp_reasm_fail fail =
                    seg_insert(w, s, d, old, in, trim + cursor - begin, left - cursor);
                if (fail != TCP_REASM_FAIL_NONE) {
                    return fail;
                }
            }
            cursor = b;
            old = old->next;
        } else if (left < cursor) {
            const struct tcp_reasm_input original = {old->mbuf, old->original_seq,
                                                     old->offset - (old->seq - old->original_seq),
                                                     old->original_length, old->rx_tsc};
            struct tcp_reasm_seg *next = old->next;
            const uint32_t removed = right - cursor;
            old->length = cursor - left;
            d->bytes -= removed;
            global_release(w, removed);
            if (right > end) {
                const enum tcp_reasm_fail fail =
                    retain_right(w, s, d, next, &original, base_seq + end, right - end);
                if (fail != TCP_REASM_FAIL_NONE) {
                    return fail;
                }
            }
            old = old->next;
        } else if (right > end) {
            trim_left(w, d, old, end - left);
            break;
        } else {
            struct tcp_reasm_seg *next = old->next;
            seg_remove(w, d, old);
            old = next;
        }
    }
    if (cursor < end) {
        if (contiguous) {
            if (deliver_slice(w, flow, s, dir, d, in, trim + cursor, end - cursor)) {
                *done_out = true;
                return TCP_REASM_FAIL_NONE;
            }
        } else {
            const enum tcp_reasm_fail fail =
                seg_insert(w, s, d, old, in, trim + cursor - begin, end - cursor);
            if (fail != TCP_REASM_FAIL_NONE) {
                return fail;
            }
        }
    }
    if (trim != 0U || (covered == in->length && !inconsistent)) {
        retransmit(w, flow, dir);
    }
    return TCP_REASM_FAIL_NONE;
}

static enum tcp_reasm_result bypass(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                                    const struct tcp_reasm_input *in)
{
    ++w->stats.bypass_packets;
    deliver(w, flow, dir, in, TCP_REASM_PACKET);
    return TCP_REASM_BYPASS;
}

enum tcp_reasm_result tcp_reasm_push(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                                     struct rte_mbuf *mbuf, uint32_t seq, bool syn, uint32_t offset,
                                     uint32_t length)
{
    return tcp_reasm_push_ts(w, flow, dir, mbuf, seq, syn, offset, length, 0U);
}

enum tcp_reasm_result tcp_reasm_push_ts(struct tcp_reasm_worker *w, struct dp_flow *flow,
                                        uint8_t dir, struct rte_mbuf *mbuf, uint32_t seq, bool syn,
                                        uint32_t offset, uint32_t length, uint64_t now_tsc)
{
    if (w == NULL || flow == NULL || dir >= 2U || !input_valid(mbuf, offset, length)) {
        return TCP_REASM_INVALID;
    }
    const struct tcp_reasm_input in = {mbuf, seq + (uint32_t)syn, offset, length, now_tsc};
    if (flow->cl1.reassembly_handle == &depth_done_handle) {
        ++w->stats.segments;
        ++w->stats.depth_skipped;
        return TCP_REASM_DEPTH_DONE;
    }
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
        if (s != NULL) {
            struct tcp_reasm_dir *d = &s->dirs[dir];
            if (!d->bypass && d->head != NULL) {
                if (gap_check_dir(w, flow, s, dir, d, now_tsc, NULL, false)) {
                    release_to_depth_done(w, flow, s);
                    return TCP_REASM_OK;
                }
                gap_list_sync(w, s);
            }
        }
        return TCP_REASM_OK;
    }
    if (s == NULL) {
        s = w->free_states;
        if (s == NULL) {
            ++w->stats.state_pool_exhausted;
            ++w->stats.degraded_flows;
            flow->cl1.reassembly_handle = &bypass_handle;
            return bypass(w, flow, dir, &in);
        }
        w->free_states = s->next;
        *s = (struct tcp_reasm_state){.flow = flow, .owner = w};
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
            if (d->head != NULL) {
                if (gap_check_dir(w, flow, s, dir, d, now_tsc, NULL, false)) {
                    release_to_depth_done(w, flow, s);
                    return TCP_REASM_OK;
                }
                gap_list_sync(w, s);
            }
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
        if (deliver_slice(w, flow, s, dir, d, &in, trim, length - trim) ||
            drain(w, flow, s, dir, d) ||
            (d->head != NULL && gap_check_dir(w, flow, s, dir, d, now_tsc, NULL, false))) {
            release_to_depth_done(w, flow, s);
            return TCP_REASM_OK;
        }
        gap_list_sync(w, s);
        return TCP_REASM_OK;
    }
    if (begin != 0U && flow->cl1.out_of_order[dir] < UINT16_MAX) {
        ++flow->cl1.out_of_order[dir];
    }
    bool done = false;
    const enum tcp_reasm_fail fail =
        merge_segment(w, flow, s, dir, d, &in, begin, end, trim, &done);
    if (fail != TCP_REASM_FAIL_NONE) {
        if (fail == TCP_REASM_FAIL_FLOW_MEM || fail == TCP_REASM_FAIL_GLOBAL_MEM) {
            degrade_flow(w, flow, s);
        } else {
            clear(w, d);
            d->bypass = true;
            ++w->stats.degraded_flows;
            gap_list_sync(w, s);
        }
        return bypass(w, flow, dir, &in);
    }
    if (begin != 0U) {
        ++w->stats.ooo_queued;
    }
    if (done || drain(w, flow, s, dir, d) ||
        (d->head != NULL && gap_check_dir(w, flow, s, dir, d, now_tsc, NULL, false))) {
        release_to_depth_done(w, flow, s);
        return TCP_REASM_OK;
    }
    gap_list_sync(w, s);
    return TCP_REASM_OK;
}

uint32_t tcp_reasm_timer(struct tcp_reasm_worker *w, uint64_t now_tsc, uint32_t budget)
{
    if (w == NULL || now_tsc == 0U || w->config.gap_timeout_tsc == 0U || w->gap_states == 0U) {
        return 0U;
    }
    uint32_t limit = budget == 0U ? TCP_REASM_DEFAULT_TIMER_BUDGET : budget;
    if (limit > w->gap_states) {
        limit = w->gap_states;
    }
    uint32_t skipped = 0U;
    for (uint32_t i = 0; i < limit && w->gap_head != NULL; ++i) {
        struct tcp_reasm_state *s = w->gap_cursor != NULL ? w->gap_cursor : w->gap_head;
        w->gap_cursor = s->gap_next;
        bool released = false;
        for (uint8_t dir = 0; dir < 2U; ++dir) {
            struct tcp_reasm_dir *d = &s->dirs[dir];
            if (d->bypass || d->head == NULL) {
                continue;
            }
            if (!d->gap_ts_valid) {
                d->gap_since_tsc = now_tsc;
                d->gap_ts_valid = true;
                continue;
            }
            if (gap_check_dir(w, s->flow, s, dir, d, now_tsc, &skipped, false)) {
                release_to_depth_done(w, s->flow, s);
                released = true;
                break;
            }
        }
        if (!released) {
            gap_list_sync(w, s);
        }
    }
    return skipped;
}
