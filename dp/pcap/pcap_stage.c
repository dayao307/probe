/* Worker 侧：每会话预触发缓存与存储策略判定（热路径，无锁、无系统调用、无分配）。
 * Worker side: per-session pre-trigger cache and policy evaluation (lock/syscall/alloc free). */
#include <string.h>

#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_malloc.h>

#include "dp_pcap.h"
#include "filter.h"
#include "pcap_trigger.h"

#define PCAP_STAGE_BATCH 64U

/* 会话键：flow 指针 + 首包 TSC，避免 flow 槽复用串话。 / Key: flow pointer + first TSC. */
struct pcap_session_key {
    uintptr_t flow;
    uint64_t first_tsc;
};

/* 批量入环暂存。 / Pending batch for the writer ring. */
struct pcap_batch {
    struct dp_pcap_req reqs[PCAP_STAGE_BATCH];
    uint32_t count;
};

static inline uint64_t load48(const uint8_t *bytes)
{
    uint64_t value = 0U;

    for (unsigned int i = 0U; i < 6U; i++) {
        value |= (uint64_t)bytes[i] << (8U * i);
    }
    return value;
}

/* 为整条 mbuf 链每段加一个引用（rte_pktmbuf_free 逐段减引用）。
 * Add one reference to every segment, matching rte_pktmbuf_free's per-segment release. */
static inline void ref_get(struct rte_mbuf *m)
{
    struct rte_mbuf *seg = m;

    for (uint16_t i = 0U; i < m->nb_segs && seg != NULL; i++) {
        rte_mbuf_refcnt_update(seg, 1);
        seg = seg->next;
    }
}

static void batch_flush(struct dp_pcap_worker *worker, struct pcap_batch *batch)
{
    unsigned int done;

    if (batch->count == 0U) {
        return;
    }
    done = rte_ring_sp_enqueue_burst_elem(worker->ring, batch->reqs, sizeof(batch->reqs[0]),
                                          batch->count, NULL);
    worker->stats.queued += done;
    for (uint32_t i = done; i < batch->count; i++) {
        rte_pktmbuf_free(batch->reqs[i].mbuf);
        worker->stats.ring_full_drop++;
    }
    batch->count = 0U;
}

/* req 拥有一个 mbuf 引用；入环失败时释放。 / Each req owns one reference. */
static inline void batch_push(struct dp_pcap_worker *worker, struct pcap_batch *batch,
                              struct rte_mbuf *m, uint64_t session_id, uint32_t reason,
                              uint32_t snaplen)
{
    if (batch->count >= PCAP_STAGE_BATCH) {
        batch_flush(worker, batch);
    }
    batch->reqs[batch->count++] = (struct dp_pcap_req){
        .mbuf = m, .session_id = session_id, .reason = reason, .snaplen = snaplen};
    worker->stats.by_reason[reason < DP_PCAP_REASON_COUNT ? reason : 0U]++;
}

static inline struct rte_mbuf **session_slots(struct dp_pcap_worker *worker, uint32_t index)
{
    return &worker->slots[(size_t)index * worker->pre_capacity];
}

static void session_release(struct dp_pcap_worker *worker, struct dp_pcap_session *session,
                            uint32_t index)
{
    struct rte_mbuf **slots = session_slots(worker, index);
    uint16_t count = RTE_MIN(session->count, worker->pre_capacity);

    for (uint16_t i = 0U; i < count; i++) {
        uint16_t pos =
            (uint16_t)((session->head + worker->pre_capacity - count + i) % worker->pre_capacity);

        if (slots[pos] != NULL) {
            rte_pktmbuf_free(slots[pos]);
            slots[pos] = NULL;
            worker->held--;
        }
    }
    session->count = 0U;
    session->head = 0U;
}

static struct dp_pcap_session *session_get(struct dp_pcap_worker *worker,
                                           const struct dp_flow *flow, uint64_t now,
                                           uint32_t *index)
{
    struct pcap_session_key key = {.flow = (uintptr_t)flow, .first_tsc = flow->cl0.first_tsc};
    int32_t pos = rte_hash_lookup(worker->table, &key);

    if (pos < 0) {
        pos = rte_hash_add_key(worker->table, &key);
        if (pos < 0 || (uint32_t)pos >= worker->capacity) {
            if (pos >= 0) {
                (void)rte_hash_del_key(worker->table, &key);
            }
            worker->stats.session_table_full++;
            return NULL;
        }
        struct dp_pcap_session *created = &worker->sessions[pos];

        session_release(worker, created, (uint32_t)pos);
        memset(created, 0, sizeof(*created));
        created->flow = key.flow;
        created->first_tsc = key.first_tsc;
        created->in_use = 1U;
        worker->stats.sessions_created++;
    }
    worker->sessions[pos].last_tsc = now;
    *index = (uint32_t)pos;
    return &worker->sessions[pos];
}

/* 缓存一个未写盘报文；满则挤出最旧。 / Cache a not-yet-stored packet, evicting the oldest. */
static void session_cache(struct dp_pcap_worker *worker, struct dp_pcap_session *session,
                          uint32_t index, struct rte_mbuf *m, uint16_t depth)
{
    struct rte_mbuf **slots = session_slots(worker, index);

    if (depth == 0U) {
        return;
    }
    if (session->count >= depth) {
        uint16_t oldest = (uint16_t)((session->head + worker->pre_capacity - session->count) %
                                     worker->pre_capacity);

        if (slots[oldest] != NULL) {
            rte_pktmbuf_free(slots[oldest]);
            slots[oldest] = NULL;
            worker->held--;
        }
        session->count--;
        worker->stats.cache_evicted++;
    }
    if (worker->held >= worker->held_budget) {
        worker->stats.cache_budget_drop++;
        return;
    }
    ref_get(m);
    slots[session->head] = m;
    session->head = (uint16_t)((session->head + 1U) % worker->pre_capacity);
    session->count++;
    worker->held++;
    worker->stats.cached++;
}

/* 单会话字节上限检查；超限计数。 / Per-session byte cap; counts drops. */
static bool bytes_room(struct dp_pcap_worker *worker, const struct dp_pcap_policy *policy,
                       const struct dp_pcap_session *session, uint32_t length)
{
    if (session == NULL || policy->session_max_bytes == 0U ||
        session->written_bytes + length <= policy->session_max_bytes) {
        return true;
    }
    worker->stats.session_cap_drop++;
    return false;
}

/* 触发：按时间顺序回放缓存（引用所有权转移给请求）。 / Replay cache in arrival order. */
static void session_replay(struct dp_pcap_worker *worker, struct pcap_batch *batch,
                           const struct dp_pcap_policy *policy, struct dp_pcap_session *session,
                           uint32_t index, uint64_t session_id, uint32_t snaplen)
{
    struct rte_mbuf **slots = session_slots(worker, index);
    uint16_t count = RTE_MIN(session->count, worker->pre_capacity);

    for (uint16_t i = 0U; i < count; i++) {
        uint16_t pos =
            (uint16_t)((session->head + worker->pre_capacity - count + i) % worker->pre_capacity);
        struct rte_mbuf *m = slots[pos];

        if (m == NULL) {
            continue;
        }
        uint32_t length = RTE_MIN(rte_pktmbuf_pkt_len(m), snaplen);

        slots[pos] = NULL;
        worker->held--;
        if (!bytes_room(worker, policy, session, length)) {
            rte_pktmbuf_free(m);
            continue;
        }
        session->written_bytes += length;
        batch_push(worker, batch, m, session_id, DP_PCAP_REASON_PRE_TRIGGER, snaplen);
    }
    session->count = 0U;
    session->head = 0U;
}

static inline bool rule_store(const struct pkt_meta *meta)
{
    struct dp_filter_pkt_decision decision;

    dp_filter_meta_get(meta, &decision);
    return decision.action == DP_FILTER_ACT_DETECT_STORE ||
           (decision.flags & DP_FILTER_META_F_STORE) != 0U;
}

/* 触发类原因优先级：告警 > IOC > 指定会话 > 过滤规则。有会话条目时告警/IOC 只由带
 * PKT_META_F_PCAP_CANDIDATE 的触发包启动，避免 pipeline 下 flow 标志被后续报文提前置位；
 * T24 对 detect_store 报文同样置该位，此时按过滤决策归为 RULE。
 * Trigger priority; with a session entry alert/IOC start only on the flagged trigger packet. */
static uint32_t trigger_reason(const struct dp_pcap_policy *policy, uint32_t policy_flags,
                               uint16_t flow_flags, bool session_match, bool filter_store,
                               uint32_t packet_flags, bool stateful)
{
    uint32_t enabled = policy->enable_mask;
    const bool candidate = (packet_flags & PKT_META_F_PCAP_CANDIDATE) != 0U;
    bool alert = (policy_flags & DP_PCAP_FLOW_ALERT) != 0U || (flow_flags & DP_FLOW_F_ALERT) != 0U;
    bool ioc = (policy_flags & DP_PCAP_FLOW_IOC) != 0U;

    if (stateful && !candidate) {
        alert = false;
        ioc = false;
    } else if (candidate && !alert && !ioc && !filter_store) {
        alert = true;
    }
    if ((enabled & (1U << DP_PCAP_REASON_ALERT)) != 0U && alert) {
        return DP_PCAP_REASON_ALERT;
    }
    if ((enabled & (1U << DP_PCAP_REASON_IOC)) != 0U && ioc) {
        return DP_PCAP_REASON_IOC;
    }
    if ((enabled & (1U << DP_PCAP_REASON_SESSION)) != 0U &&
        ((policy_flags & DP_PCAP_FLOW_PIN) != 0U || (flow_flags & DP_FLOW_F_PCAP) != 0U ||
         session_match)) {
        return DP_PCAP_REASON_SESSION;
    }
    if ((enabled & (1U << DP_PCAP_REASON_RULE)) != 0U && filter_store) {
        return DP_PCAP_REASON_RULE;
    }
    return DP_PCAP_REASON_NONE;
}

static void process_one(struct dp_pcap_worker *worker, const struct dp_pcap_policy *policy,
                        struct pcap_batch *batch, struct rte_mbuf *m)
{
    struct pkt_meta *meta = rte_mbuf_to_priv(m);
    const struct dp_flow *flow = meta->flow;
    struct dp_pcap_session *session = NULL;
    uint32_t index = 0U;
    uint32_t policy_flags = 0U;
    uint16_t flow_flags = 0U;
    uint64_t session_id = 0U;
    uint64_t seen = 0U;
    uint32_t snaplen = policy->snaplen;
    uint32_t length = RTE_MIN(rte_pktmbuf_pkt_len(m), snaplen);
    bool session_match;
    uint32_t reason;

    worker->stats.packets++;
    if (flow != NULL) {
        policy_flags = flow->cl3.pcap_policy_flags;
        flow_flags = flow->cl0.flags;
        session_id = flow->cl0.session_id;
        if ((policy_flags & DP_PCAP_FLOW_SUPPRESS) != 0U) {
            worker->stats.suppressed++;
            return;
        }
        session = session_get(worker, flow, meta->timestamp_tsc, &index);
        /* 本阶段自计数，避免 pipeline 下 flow 计数被后续报文推进。 / Own counter, see README. */
        if (session != NULL) {
            seen = session->seen < UINT32_MAX ? ++session->seen : UINT32_MAX;
        } else {
            seen = load48(flow->cl0.packets[0]) + load48(flow->cl0.packets[1]);
        }
    }
    if (session != NULL && session->policy_version == policy->version &&
        session->policy_version != 0U) {
        session_match = session->rule_match != 0U;
    } else {
        session_match = policy->rule_count > 0U && dp_pcap_policy_match(policy, &meta->key);
        if (session != NULL) {
            session->policy_version = policy->version;
            session->rule_match = session_match ? 1U : 0U;
        }
    }
    const bool new_alert = (meta->flags & DP_PCAP_PKT_ALERT) != 0U &&
                           (policy->enable_mask & (1U << DP_PCAP_REASON_ALERT)) != 0U;
    if (new_alert) {
        reason = DP_PCAP_REASON_ALERT;
    } else if (session != NULL && session->triggered != 0U) {
        reason = session->triggered; /* 已触发会话沿用触发原因 / keep the trigger reason */
    } else {
        reason = trigger_reason(policy, policy_flags, flow_flags, session_match, rule_store(meta),
                                meta->flags, session != NULL);
    }
    if (reason != DP_PCAP_REASON_NONE) {
        if (session != NULL) {
            bool post = session->triggered != 0U && !new_alert;

            if (!post) {
                session->triggered = reason;
                session->written_post = 0U;
                session_replay(worker, batch, policy, session, index, session_id, snaplen);
            } else if (policy->post_packets != 0U &&
                       session->written_post >= policy->post_packets) {
                worker->stats.session_cap_drop++;
                return;
            }
            if (!bytes_room(worker, policy, session, length)) {
                return;
            }
            /* post_packets 不含触发包本身。 / post_packets excludes the trigger packet. */
            session->written_post += post ? 1U : 0U;
            session->written_bytes += length;
        }
        ref_get(m);
        batch_push(worker, batch, m, session_id, reason, snaplen);
        return;
    }
    if ((policy->enable_mask & (1U << DP_PCAP_REASON_FIRST_N)) != 0U && flow != NULL &&
        seen <= policy->first_n) {
        if (!bytes_room(worker, policy, session, length)) {
            return;
        }
        if (session != NULL) {
            session->written_bytes += length;
        }
        ref_get(m);
        batch_push(worker, batch, m, session_id, DP_PCAP_REASON_FIRST_N, snaplen);
        return;
    }
    if (session != NULL) {
        session_cache(worker, session, index, m,
                      RTE_MIN(policy->pre_packets, worker->pre_capacity));
    }
}

void dp_pcap_worker_process(struct dp_pcap_worker *worker, struct rte_mbuf **packets,
                            uint16_t count)
{
    struct pcap_batch batch;
    struct dp_rcu_reader reader;
    const struct dp_pcap_policy *policy;
    bool locked = false;

    if (worker == NULL || packets == NULL) {
        return;
    }
    count = RTE_MIN(count, (uint16_t)DP_MAX_BURST);
    if (worker->rcu != NULL) {
        dp_rcu_reader_init(&reader);
        locked = dp_rcu_read_lock(worker->rcu, &reader, worker->rcu_slot);
    }
    policy = dp_pcap_policy_load(worker->policies);
    batch.count = 0U;
    for (uint16_t i = 0U; i < count; i++) {
        if (packets[i] == NULL) {
            worker->stats.invalid++;
            continue;
        }
        if (policy == NULL) {
            worker->stats.packets++;
            continue;
        }
        process_one(worker, policy, &batch, packets[i]);
    }
    batch_flush(worker, &batch);
    if (locked) {
        dp_rcu_read_unlock(worker->rcu, &reader);
    }
}

void dp_pcap_worker_tick(struct dp_pcap_worker *worker, uint64_t now_tsc)
{
    uint32_t budget;

    if (worker == NULL || worker->capacity == 0U) {
        return;
    }
    budget = RTE_MIN(worker->sweep_budget, worker->capacity);
    for (uint32_t i = 0U; i < budget; i++) {
        uint32_t index = worker->sweep_cursor;
        struct dp_pcap_session *session = &worker->sessions[index];

        worker->sweep_cursor = (index + 1U) % worker->capacity;
        if (session->in_use == 0U || now_tsc < session->last_tsc ||
            now_tsc - session->last_tsc < worker->idle_tsc) {
            continue;
        }
        struct pcap_session_key key = {.flow = session->flow, .first_tsc = session->first_tsc};

        session_release(worker, session, index);
        (void)rte_hash_del_key(worker->table, &key);
        session->in_use = 0U;
        worker->stats.sessions_expired++;
    }
}

static bool params_valid(const struct dp_pcap_worker_params *params)
{
    return params != NULL && params->sessions >= 8U && params->sessions <= DP_PCAP_MAX_SESSIONS &&
           rte_is_power_of_2(params->sessions) && params->pre_capacity > 0U &&
           params->pre_capacity <= DP_PCAP_MAX_PRE_PACKETS && params->sweep_budget > 0U &&
           params->held_budget > 0U;
}

bool dp_pcap_worker_init(struct dp_pcap_worker *worker, const char *name,
                         const struct dp_pcap_worker_params *params,
                         const struct dp_pcap_policy_store *policies, struct rte_ring *ring)
{
    struct rte_hash_parameters hp = {0};

    if (worker == NULL || name == NULL || name[0] == '\0' || strlen(name) >= RTE_HASH_NAMESIZE ||
        !params_valid(params) || policies == NULL || ring == NULL) {
        return false;
    }
    memset(worker, 0, sizeof(*worker));
    hp.name = name;
    hp.entries = params->sessions;
    hp.key_len = sizeof(struct pcap_session_key);
    hp.hash_func = rte_jhash;
    hp.socket_id = params->socket_id;
    worker->table = rte_hash_create(&hp);
    worker->sessions =
        rte_zmalloc_socket("pcap_sessions", sizeof(*worker->sessions) * params->sessions,
                           RTE_CACHE_LINE_SIZE, params->socket_id);
    worker->slots = rte_zmalloc_socket(
        "pcap_slots", sizeof(*worker->slots) * params->sessions * params->pre_capacity,
        RTE_CACHE_LINE_SIZE, params->socket_id);
    if (worker->table == NULL || worker->sessions == NULL || worker->slots == NULL) {
        dp_pcap_worker_destroy(worker);
        return false;
    }
    worker->policies = policies;
    worker->ring = ring;
    worker->capacity = params->sessions;
    worker->pre_capacity = params->pre_capacity;
    worker->held_budget = params->held_budget;
    worker->idle_tsc = params->idle_tsc;
    worker->sweep_budget = params->sweep_budget;
    return true;
}

void dp_pcap_worker_set_rcu(struct dp_pcap_worker *worker, struct dp_rcu_domain *rcu, uint16_t slot)
{
    if (worker != NULL) {
        worker->rcu = rcu;
        worker->rcu_slot = slot;
    }
}

void dp_pcap_worker_destroy(struct dp_pcap_worker *worker)
{
    if (worker == NULL) {
        return;
    }
    if (worker->sessions != NULL && worker->slots != NULL) {
        for (uint32_t i = 0U; i < worker->capacity; i++) {
            session_release(worker, &worker->sessions[i], i);
        }
    }
    rte_hash_free(worker->table);
    rte_free(worker->sessions);
    rte_free(worker->slots);
    worker->table = NULL;
    worker->sessions = NULL;
    worker->slots = NULL;
    worker->capacity = 0U;
}

void dp_pcap_worker_stats_read(const struct dp_pcap_worker *worker,
                               struct dp_pcap_worker_stats *out)
{
    if (worker != NULL && out != NULL) {
        *out = worker->stats;
    }
}

static uint16_t pcap_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                   uint16_t count, uint8_t *next)
{
    if (ctx != NULL && ctx->user_data != NULL) {
        dp_pcap_worker_process(ctx->user_data, packets, count);
    }
    if (next != NULL) {
        for (uint16_t i = 0U; i < RTE_MIN(count, (uint16_t)DP_MAX_BURST); i++) {
            next[i] = DP_NEXT_CONTINUE;
        }
    }
    return count;
}

static void pcap_stage_timer(struct dp_stage_ctx *ctx, uint64_t now_tsc)
{
    if (ctx != NULL) {
        dp_pcap_worker_tick(ctx->user_data, now_tsc);
    }
}

const struct dp_stage dp_pcap_stage = {
    .name = "pcap",
    .process = pcap_stage_process,
    .timer = pcap_stage_timer,
};
