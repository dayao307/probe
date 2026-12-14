/* author : devin_ai */

#include "engine_internal.h"
#include "../pcap/pcap_trigger.h"
#include "flow.h"
#include "pkt_meta.h"

#include <netinet/in.h>
#include <rte_cycles.h>
#include <rte_malloc.h>
#include <stdlib.h>
#include <string.h>

#define ENGINE_LITERAL_WORK (4U * DETECT_BUF_MAX_SIZE)
#define ENGINE_REGEX_WORK 256U
#define ENGINE_TERM_WORK 16384U

struct engine_frame {
    uint32_t from, to, next;
    bool initialized;
};

struct engine_worker {
    const struct engine_db *db;
    engine_match_fn match;
    struct mpm_scratch_pool *pool;
    struct mpm_worker_scratch *mpm;
    struct engine_regex_scratch *regex;
    struct engine_state state;
    uint64_t ready;
    uint32_t candidates, literal_work, regex_work, term_work;
    uint32_t profile_next;
    bool hugepages, candidate_limit, work_limit;
    struct engine_stats stats;
    struct engine_rule_profile *profile;
    struct engine_frame frames[RULE_MAX_OPTIONS];
    struct engine_hit hits[RULE_MAX_OPTIONS];
    uint32_t ids[ENGINE_MAX_CANDIDATES];
    uint32_t sort_ids[ENGINE_MAX_CANDIDATES];
} __rte_cache_aligned;

static void *state_alloc(const char *name, size_t size, int socket_id, bool hugepages)
{
    return hugepages ? rte_zmalloc_socket(name, size, RTE_CACHE_LINE_SIZE, socket_id)
                     : calloc(1, size);
}

static void state_free(void *ptr, bool hugepages)
{
    if (hugepages)
        rte_free(ptr);
    else
        free(ptr);
}

struct engine_threshold_table *engine_threshold_create(int socket_id, bool hugepages)
{
    struct engine_threshold_table *table =
        state_alloc("detect-threshold", sizeof(*table), socket_id, hugepages);
    if (table != NULL) {
        table->hugepages = hugepages;
        for (size_t i = 0U; i < ENGINE_THRESHOLD_BUCKETS; i++) {
            for (size_t j = 0U; j < ENGINE_THRESHOLD_WAYS; j++) {
                atomic_init(&table->buckets[i][j].count, 0U);
            }
        }
    }
    return table;
}

void engine_threshold_destroy(struct engine_threshold_table *table)
{
    if (table != NULL) {
        state_free(table, table->hugepages);
    }
}

struct engine_worker *engine_worker_create(const struct engine_db *db, int socket_id,
                                           bool hugepages)
{
    return engine_worker_create_with_flowbit_slots(db, socket_id, hugepages, ENGINE_FLOW_SLOTS);
}

struct engine_worker *engine_worker_create_with_flowbit_slots(const struct engine_db *db,
                                                              int socket_id, bool hugepages,
                                                              size_t flowbit_slots)
{
    return engine_worker_create_deferred(db, socket_id, hugepages, flowbit_slots, NULL);
}

struct engine_worker *engine_worker_create_deferred(const struct engine_db *db, int socket_id,
                                                    bool hugepages, size_t flowbit_slots,
                                                    engine_match_fn match)
{
    if (db == NULL)
        return NULL;
    struct engine_worker *w =
        hugepages ? rte_zmalloc_socket("detect-worker", sizeof(*w), RTE_CACHE_LINE_SIZE, socket_id)
                  : aligned_alloc(RTE_CACHE_LINE_SIZE, sizeof(*w));
    if (w == NULL)
        return NULL;
    memset(w, 0, sizeof(*w));
    w->hugepages = hugepages;
    w->db = db;
    w->match = match;
    if (db->name_count != 0) {
        if (flowbit_slots == 0 || flowbit_slots > SIZE_MAX / sizeof(*w->state.flow_bits))
            goto fail;
        w->state.flow_bits = state_alloc(
            "detect-flowbits", flowbit_slots * sizeof(*w->state.flow_bits), socket_id, hugepages);
        if (w->state.flow_bits == NULL)
            goto fail;
        for (size_t i = 0; i < flowbit_slots; i++) {
            w->state.flow_bits[i].next = w->state.free_bits;
            w->state.free_bits = &w->state.flow_bits[i];
        }
    }
    if (db->has_threshold && match == NULL) {
        w->state.threshold = engine_threshold_create(socket_id, hugepages);
        if (w->state.threshold == NULL)
            goto fail;
    }
    if (db->mpm != NULL) {
        if (mpm_scratch_pool_create(db->mpm, 1, &w->pool) != MPM_OK)
            goto fail;
        w->mpm = mpm_scratch_pool_get(w->pool, 0);
    }
    if (db->regex_count != 0) {
        w->regex = mpm_pcre_scratch_create();
        if (w->regex == NULL)
            goto fail;
    }
    return w;

fail:
    engine_worker_destroy(w);
    return NULL;
}

void engine_worker_destroy(struct engine_worker *w)
{
    if (w != NULL) {
        mpm_scratch_pool_destroy(w->pool);
        mpm_pcre_scratch_destroy(w->regex);
        state_free(w->state.flow_bits, w->hugepages);
        engine_threshold_destroy(w->state.threshold);
        state_free(w->profile, w->hugepages);
        state_free(w, w->hugepages);
    }
}

void engine_flow_release(struct engine_worker *w, struct dp_flow *flow)
{
    if (w != NULL)
        engine_bits_release(&w->state, flow);
}

const struct engine_stats *engine_worker_stats(const struct engine_worker *w)
{
    return w == NULL ? NULL : &w->stats;
}

bool engine_worker_set_profiling(struct engine_worker *w, bool enabled, int socket_id)
{
    if (w == NULL)
        return false;
    if (enabled && w->profile == NULL) {
        w->profile = state_alloc("detect-profile", w->db->count * sizeof(*w->profile), socket_id,
                                 w->hugepages);
        if (w->profile == NULL)
            return false;
    }
    w->profile_next = enabled ? ENGINE_PROFILE_PERIOD : 0;
    return true;
}

bool engine_worker_rule_profile(const struct engine_worker *w, uint32_t rule_index,
                                struct engine_rule_profile *out)
{
    if (w == NULL || w->profile == NULL || rule_index >= w->db->count || out == NULL)
        return false;
    const struct rule *rule = w->db->programs[rule_index].rule;
    if (rule == NULL)
        return false;
    *out = w->profile[rule_index];
    out->sid = rule->sid;
    out->rev = rule->rev;
    return true;
}

static int collect_candidate(const struct mpm_match *match, void *arg)
{
    struct engine_worker *w = arg;
    if (match->id >= w->db->count) {
        w->stats.scan_errors++;
        return 1;
    }
    const uint64_t required = w->db->programs[match->id].buffers;
    if ((w->ready & required) != required)
        return 0;
    if (w->candidates == ENGINE_MAX_CANDIDATES) {
        w->candidate_limit = true;
        return 1;
    }
    w->ids[w->candidates++] = match->id;
    return 0;
}

static bool find_literal(struct engine_worker *w, const struct engine_term *t, const uint8_t *data,
                         uint32_t len, struct engine_frame *f)
{
    if (f->next > len || t->length > len - f->next)
        return false;
    uint16_t matched = 0;
    for (uint32_t i = f->next; i < len; i++) {
        if (w->literal_work == 0) {
            w->work_limit = true;
            return false;
        }
        w->literal_work--;
        const uint8_t c = t->nocase ? engine_fold(data[i]) : data[i];
        while (matched > 0 && c != (t->nocase ? engine_fold(t->bytes[matched]) : t->bytes[matched]))
            matched = t->prefix[matched - 1U];
        if (c == (t->nocase ? engine_fold(t->bytes[matched]) : t->bytes[matched]))
            matched++;
        if (matched == t->length) {
            f->to = i + 1U;
            f->from = f->to - matched;
            f->next = f->from + 1U;
            return true;
        }
    }
    return false;
}

static bool test_term(struct engine_worker *w, const struct engine_term *t,
                      const struct detect_buf *b, struct engine_frame *f)
{
    uint32_t limit = b->length;
    const uint32_t prev = t->relative ? w->frames[t->previous].to : 0;
    const int64_t start = t->relative ? (int64_t)prev + t->distance : t->offset;
    if (!f->initialized) {
        f->next = start > 0 ? (uint32_t)start : 0;
        f->initialized = true;
    }
    if ((t->positions & ENGINE_DEPTH) != 0 && (uint64_t)t->offset + t->depth < limit)
        limit = (uint32_t)t->offset + (uint32_t)t->depth;
    if ((t->positions & ENGINE_WITHIN) != 0 && (uint64_t)prev + t->within < limit)
        limit = prev + (uint32_t)t->within;

    bool found = false;
    if (t->regex == NULL) {
        found = find_literal(w, t, b->data, limit, f);
    } else if (f->next <= limit) {
        if (w->regex_work == 0) {
            w->work_limit = true;
            return false;
        }
        w->regex_work--;
        const uint8_t *data = limit != 0 ? b->data : (const uint8_t *)"";
        const enum engine_regex_result rc =
            mpm_pcre_match(t->regex, w->regex, data, limit, f->next, &f->from, &f->to, &f->next);
        if (rc == ENGINE_REGEX_LIMIT || rc == ENGINE_REGEX_ERROR) {
            if (rc == ENGINE_REGEX_LIMIT)
                w->stats.work_limits++;
            else
                w->stats.scan_errors++;
            return false;
        }
        found = rc == ENGINE_REGEX_HIT;
    }

    return !w->work_limit && found != t->negated;
}

static bool verify(struct engine_worker *w, const struct engine_program *p,
                   const struct detect_buf *const *views)
{
    int i = 0;
    w->frames[0].initialized = false;
    /* 只回溯作为相对锚点的正项；迭代次数受本次扫描预算约束。 */
    while (i >= 0 && i < p->count) {
        if (w->term_work == 0) {
            w->work_limit = true;
            return false;
        }
        w->term_work--;
        const struct engine_term *t = &p->terms[i];
        if (test_term(w, t, views[t->buffer], &w->frames[i])) {
            i++;
            if (i < p->count)
                w->frames[i].initialized = false;
            continue;
        }
        if (w->work_limit)
            return false;
        for (i--; i >= 0 && !p->terms[i].retry; i--)
            ;
    }
    return i == p->count;
}

static void report_alert(struct engine_worker *w, const struct engine_program *p,
                         const struct pkt_meta *meta, const struct engine_hit *hits,
                         uint8_t hit_count, engine_alert_fn emit, void *arg)
{
    struct dp_flow *flow = meta->flow;
    if (flow != NULL && flow->cl3.alert_count != UINT32_MAX)
        flow->cl3.alert_count++;
    w->stats.alerts++;
    const struct engine_alert alert = {
        .meta = meta,
        .hits = hits,
        .session_id = flow == NULL ? 0 : flow->cl0.session_id,
        .sid = p->rule->sid,
        .rev = p->rule->rev,
        .action = p->rule->action,
        .msg = p->msg,
        .classtype = p->classtype,
        .rule_bytes = p->rule->bytes,
        .hit_count = hit_count,
    };
    emit(arg, &alert);
}

void engine_report_deferred(struct engine_worker *w, uint32_t id, const struct pkt_meta *meta,
                            engine_alert_fn emit, void *arg)
{
    if (w != NULL && w->match != NULL && id < w->db->count && meta != NULL && emit != NULL)
        report_alert(w, &w->db->programs[id], meta, NULL, 0U, emit, arg);
}

static void report(struct engine_worker *w, const struct engine_program *p,
                   const struct pkt_meta *meta, engine_alert_fn emit, void *arg)
{
    uint8_t hit_count = 0;
    for (uint8_t i = 0; i < p->count; i++) {
        const struct engine_term *t = &p->terms[i];
        if (!t->negated)
            w->hits[hit_count++] =
                (struct engine_hit){w->frames[i].from, w->frames[i].to, t->buffer, t->option};
    }
    report_alert(w, p, meta, w->hits, hit_count, emit, arg);
}

static void sort_candidates(const struct engine_worker *w, const uint32_t *from, uint32_t *to,
                            unsigned int shift)
{
    uint16_t positions[256] = {0};
    for (uint32_t i = 0; i < w->candidates; i++)
        positions[(from[i] >> shift) & 255U]++;
    uint16_t next = 0;
    for (size_t i = 0; i < RTE_DIM(positions); i++) {
        uint16_t count = positions[i];
        positions[i] = next;
        next += count;
    }
    for (uint32_t i = 0; i < w->candidates; i++)
        to[positions[(from[i] >> shift) & 255U]++] = from[i];
}

static __rte_always_inline void
check_candidates(struct engine_worker *w, const struct detect_buf *const *views,
                 const struct pkt_meta *meta, const struct engine_context *context,
                 engine_alert_fn emit, void *arg, bool sampled, uint64_t *matched)
{
    for (uint32_t i = 0; i < w->candidates && !w->work_limit; i++) {
        const uint32_t id = w->ids[i];
        const uint64_t bit = UINT64_C(1) << (id % 64U);
        if (matched != NULL && (matched[id / 64U] & bit) != 0U)
            continue;
        const struct engine_program *p = &w->db->programs[id];
        const uint64_t start = sampled ? rte_rdtsc_precise() : 0;
        const bool match = engine_header_flow(p, meta, context) &&
                           engine_bits_test(p, meta->flow) && verify(w, p, views);
        if (sampled) {
            const uint64_t end = rte_rdtsc_precise();
            w->profile[id].checks++;
            w->profile[id].matches += match;
            w->profile[id].cycles += end - start;
        }
        if (!match)
            continue;
        if (!engine_bits_apply(&w->state, p, meta->flow)) {
            w->stats.flowbit_limits++;
            continue;
        }
        if (matched != NULL)
            matched[id / 64U] |= bit;
        if (p->noalert || p->rule->action == RULE_PASS)
            continue;
        if (w->match != NULL)
            w->match(arg, id, meta, context);
        else if (engine_threshold_allow(w->state.threshold, p, id, meta, context, &w->stats))
            report(w, p, meta, emit, arg);
    }
}

static void scan(struct engine_worker *w, const struct detect_buf *buffers, uint32_t count,
                 const struct pkt_meta *meta, const struct engine_context *context,
                 engine_alert_fn emit, void *arg, uint64_t *matched)
{
    if (w == NULL || meta == NULL || emit == NULL)
        return;
    if (count > ENGINE_BUFFER_COUNT || (count != 0 && buffers == NULL)) {
        w->stats.invalid_buffers++;
        return;
    }
    const struct detect_buf *views[ENGINE_BUFFER_COUNT] = {0};
    uint64_t seen = 0, ready = 0;
    for (uint32_t i = 0; i < count; i++) {
        const struct detect_buf *b = &buffers[i];
        if (b->buffer_id >= ENGINE_BUFFER_COUNT || !detect_buf_valid(b)) {
            w->stats.invalid_buffers++;
            continue;
        }
        const uint64_t bit = UINT64_C(1) << b->buffer_id;
        if ((seen & bit) != 0) {
            w->stats.invalid_buffers++;
            return;
        }
        seen |= bit;
        if ((b->flags & DETECT_BUF_F_TRUNCATED) != 0) {
            w->stats.truncated_buffers++;
            continue;
        }
        ready |= bit;
        views[b->buffer_id] = b;
    }
    w->candidates = 0;
    w->ready = ready;
    w->literal_work = ENGINE_LITERAL_WORK;
    w->regex_work = ENGINE_REGEX_WORK;
    w->term_work = ENGINE_TERM_WORK;
    w->candidate_limit = false;
    w->work_limit = false;

    if (w->mpm != NULL) {
        for (uint16_t i = 0; i < ENGINE_BUFFER_COUNT && !w->candidate_limit; i++) {
            const struct detect_buf *b = views[i];
            if (b == NULL || b->length == 0)
                continue;
            const uint32_t before = w->candidates;
            if (mpm_group_scan_buf(w->db->mpm, w->mpm, b, collect_candidate, w, NULL) != MPM_OK) {
                w->stats.scan_errors++;
                w->candidates = before;
            }
        }
    }
    for (uint32_t i = 0; i < w->db->fallback_count && !w->candidate_limit; i++) {
        const uint32_t id = w->db->fallback[i];
        if ((w->db->programs[id].buffers & ready) == w->db->programs[id].buffers) {
            const struct mpm_match candidate = {.id = id};
            collect_candidate(&candidate, w);
        }
    }
    if (w->db->name_count != 0 && w->candidates > 1) {
        sort_candidates(w, w->ids, w->sort_ids, 0);
        sort_candidates(w, w->sort_ids, w->ids, 8);
    }
    if (unlikely(w->profile_next != 0 && --w->profile_next == 0)) {
        w->profile_next = ENGINE_PROFILE_PERIOD;
        check_candidates(w, views, meta, context, emit, arg, true, matched);
    } else {
        check_candidates(w, views, meta, context, emit, arg, false, matched);
    }
    w->stats.candidate_limits += w->candidate_limit;
    w->stats.work_limits += w->work_limit;
}

void engine_scan(struct engine_worker *w, const struct detect_buf *buffers, uint32_t count,
                 const struct pkt_meta *meta, const struct engine_context *context,
                 engine_alert_fn emit, void *arg)
{
    scan(w, buffers, count, meta, context, emit, arg, NULL);
}

static inline void packet_tcp_flags(struct engine_context *context, const struct pkt_meta *meta,
                                    const struct rte_mbuf *packet)
{
    context->flags &= ~ENGINE_TCP_FLAGS_KNOWN;
    if (meta->key.l4_proto != IPPROTO_TCP ||
        (meta->flags & (PKT_META_F_FRAGMENT | PKT_META_F_TRUNCATED)) != 0)
        return;
    const uint16_t l4 =
        meta->offsets.inner_l4 != 0 ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
    if (l4 == 0)
        return;
    uint8_t scratch;
    const uint8_t *flags = rte_pktmbuf_read(packet, (uint32_t)l4 + 13U, sizeof(scratch), &scratch);
    if (flags != NULL) {
        context->tcp_flags = *flags;
        context->flags |= ENGINE_TCP_FLAGS_KNOWN;
    }
}

static uint16_t stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    const struct engine_stage_ctx *cfg = ctx == NULL ? NULL : ctx->user_data;
    if (count > DP_MAX_BURST || packets == NULL || next == NULL || cfg == NULL ||
        cfg->worker == NULL || cfg->buffers == NULL || cfg->alert == NULL)
        return 0;
    for (uint16_t i = 0; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
        if (packets[i] == NULL || packets[i]->pool == NULL ||
            rte_pktmbuf_priv_size(packets[i]->pool) < PKT_META_PRIV_SIZE)
            continue;
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        struct detect_buf buffers[ENGINE_BUFFER_COUNT];
        const uint32_t size =
            cfg->buffers(cfg->arg, packets[i], meta, buffers, ENGINE_BUFFER_COUNT);
        struct engine_context context = {0};
        if (cfg->context != NULL)
            cfg->context(cfg->arg, packets[i], meta, &context);
        if (unlikely(cfg->worker->db->has_tcp_flags))
            packet_tcp_flags(&context, meta, packets[i]);
        const uint64_t before = cfg->worker->stats.alerts;
        struct detect_buf extra[ENGINE_BUFFER_COUNT];
        uint32_t extra_count = cfg->buffers_next == NULL
                                   ? 0U
                                   : cfg->buffers_next(cfg->arg, 1U, extra, ENGINE_BUFFER_COUNT);
        if (extra_count == 0U || size > ENGINE_BUFFER_COUNT) {
            engine_scan(cfg->worker, buffers, size, meta, &context, cfg->alert, cfg->arg);
        } else {
            uint64_t matched[ENGINE_MAX_RULES / 64U] = {0};
            scan(cfg->worker, buffers, size, meta, &context, cfg->alert, cfg->arg, matched);
            const uint32_t raw =
                size != 0U && buffers[0].buffer_id == RULE_BUFFER_PAYLOAD ? 1U : 0U;
            for (uint32_t view = 2U; view <= ENGINE_MAX_VIEWS && extra_count != 0U; view++) {
                if (extra_count > ENGINE_BUFFER_COUNT - raw)
                    break;
                memcpy(buffers + raw, extra, extra_count * sizeof(*buffers));
                scan(cfg->worker, buffers, raw + extra_count, meta, &context, cfg->alert, cfg->arg,
                     matched);
                if (view < ENGINE_MAX_VIEWS)
                    extra_count = cfg->buffers_next(cfg->arg, view, extra, ENGINE_BUFFER_COUNT);
            }
        }
        if (cfg->worker->stats.alerts != before)
            meta->flags |= DP_PCAP_PKT_ALERT;
    }
    return count;
}

const struct dp_stage dp_detect_stage = {
    .name = "detect",
    .process = stage_process,
};
