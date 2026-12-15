#include "ftp_int.h"

#include <string.h>

#include <rte_malloc.h>

#define SLOT_RETRIES 8U

bool ftp_peers(const struct pkt_flow_key *key, uint8_t dir, struct ftp_route *route)
{
    if (key == NULL || (key->ip_version != 4U && key->ip_version != 6U) || dir > 1U) {
        return false;
    }
    *route = (struct ftp_route){.ip = key->ip_version, .proto = key->l4_proto};
    const size_t len = route->ip == 4U ? 4U : 16U;
    const void *src =
        route->ip == 4U ? (const void *)&key->address.ipv4.src : key->address.ipv6.src;
    const void *dst =
        route->ip == 4U ? (const void *)&key->address.ipv4.dst : key->address.ipv6.dst;
    memcpy(dir == 0U ? route->client : route->server, src, len);
    memcpy(dir == 0U ? route->server : route->client, dst, len);
    return true;
}

bool ftp_peers_equal(const struct ftp_route *a, const struct ftp_route *b)
{
    return a->ip == b->ip && a->proto == b->proto &&
           memcmp(a->client, b->client, sizeof(a->client)) == 0 &&
           memcmp(a->server, b->server, sizeof(a->server)) == 0;
}

static uint32_t bucket(const struct ftp_expect_table *table, const struct ftp_route *route)
{
    uint32_t hash = (UINT32_C(2166136261) ^ route->port) * UINT32_C(16777619);
    hash = (hash ^ route->proto ^ route->ip ^ route->client_port) * UINT32_C(16777619);
    const unsigned n = route->ip == 4U ? 4U : 16U;
    for (unsigned i = 0U; i < n; ++i) {
        hash = (hash ^ route->client[i]) * UINT32_C(16777619);
        hash = (hash ^ route->server[i]) * UINT32_C(16777619);
    }
    return (hash & (table->slots / FTP_EXPECT_WAYS - 1U)) * FTP_EXPECT_WAYS;
}

struct ftp_expect_table *ftp_expect_create(uint32_t slots)
{
    if (slots < FTP_EXPECT_WAYS || slots > 65536U || (slots & (slots - 1U)) != 0U) {
        return NULL;
    }
    struct ftp_expect_table *t =
        rte_zmalloc("ftp-expect", sizeof(*t) + slots * sizeof(t->entries[0]), RTE_CACHE_LINE_SIZE);
    if (t != NULL) {
        t->slots = slots;
        for (uint32_t i = 0U; i < slots; ++i) {
            atomic_init(&t->entries[i].state, SLOT_FREE);
        }
    }
    return t;
}

void ftp_expect_destroy(struct ftp_expect_table *t) { rte_free(t); }

/* 每槽一次 CAS 认领，无跨核指针或等待锁；回调总在释放槽之后执行。 */
static bool take(struct ftp_slot *s, uint64_t state)
{
    return atomic_compare_exchange_strong_explicit(&s->state, &state,
                                                   (state & ~SLOT_MASK) | SLOT_BUSY,
                                                   memory_order_acquire, memory_order_relaxed);
}

static void put(struct ftp_slot *s, uint64_t state, uint64_t phase)
{
    atomic_store_explicit(&s->state, (state & ~SLOT_MASK) | phase, memory_order_release);
}

static uint64_t deadline(uint64_t tsc, uint64_t ttl)
{
    return ttl <= UINT64_MAX - tsc ? tsc + ttl : UINT64_MAX;
}

static void finish(struct ftp_worker *w, struct ftp_slot *s, uint64_t generation,
                   enum ftp_state state, uint64_t tsc)
{
    struct ftp_record r = s->transfer.record;
    r.state = state;
    r.tsc = RTE_MAX(RTE_MAX(r.tsc, s->control_end), RTE_MAX(tsc, s->data_end));
    void (*file_end)(void *, const struct ftp_file *) = s->file_end;
    void *file_arg = s->file_arg;
    const struct ftp_file end = {
        .action = FTP_FILE_END,
        .record = &r,
        .offset = s->file_end_offset,
        .state = state == FTP_COMPLETE && (s->file_capped || (r.has_reply && r.reply >= 400U))
                     ? FTP_INCOMPLETE
                     : state,
    };
    put(s, generation, SLOT_FREE);
    if (file_end != NULL) {
        file_end(file_arg, &end);
    }
    ftp_emit(w, &r);
}

struct ftp_lease ftp_publish(struct ftp_worker *w, const struct ftp_route *route,
                             const struct ftp_transfer *transfer, uint64_t tsc)
{
    if (w->table != NULL) {
        const uint32_t start = bucket(w->table, route);
        for (uint32_t i = start; i < start + FTP_EXPECT_WAYS; ++i) {
            struct ftp_slot *s = &w->table->entries[i];
            const uint64_t old = atomic_load_explicit(&s->state, memory_order_relaxed);
            if ((old & SLOT_MASK) != SLOT_FREE || !take(s, old)) {
                continue;
            }
            const uint64_t next = (old & ~SLOT_MASK) + SLOT_MASK + 1U;
            s->deadline = deadline(tsc, w->cfg.expect_ttl);
            s->route = *route;
            s->transfer = *transfer;
            s->claimed = false;
            s->data_end = 0U;
            s->control_end = 0U;
            s->control_done = route->proto == 17U;
            s->data_done = false;
            s->control_state = FTP_COMPLETE;
            s->file_end = NULL;
            s->file_arg = NULL;
            s->file_end_offset = 0U;
            s->file_capped = false;
            put(s, next, SLOT_READY);
            return (struct ftp_lease){i, next};
        }
    }
    w->stats.expectation_full++;
    return (struct ftp_lease){0};
}

bool ftp_claim(struct ftp_worker *w, const struct pkt_flow_key *key, const uint8_t *data,
               uint32_t length, uint64_t id, uint64_t tsc, struct ftp_data *state,
               uint8_t *direction, struct ftp_session **session)
{
    if (w->table == NULL || key == NULL || (key->l4_proto != 6U && key->l4_proto != 17U)) {
        return false;
    }
    const bool udp = key->l4_proto == 17U;
    for (uint8_t dir = udp ? 1U : 0U; dir < 2U; ++dir) {
        struct ftp_route route;
        if (!ftp_peers(key, dir, &route)) {
            break;
        }
        for (unsigned p = udp ? 1U : 0U; p < 2U; ++p) {
            route.client_port = p != 0U;
            route.port = ((dir == 0U) == route.client_port) ? key->src_port : key->dst_port;
            const uint32_t start = bucket(w->table, &route);
            for (uint32_t i = start; i < start + FTP_EXPECT_WAYS; ++i) {
                struct ftp_slot *s = &w->table->entries[i];
                const uint64_t old = atomic_load_explicit(&s->state, memory_order_relaxed);
                if ((old & SLOT_MASK) != SLOT_READY || !take(s, old)) {
                    continue;
                }
                const bool match =
                    !s->claimed && tsc < s->deadline && ftp_peers_equal(&route, &s->route) &&
                    route.port == s->route.port && route.client_port == s->route.client_port &&
                    (!udp || tftp_first(&s->transfer, data, length));
                if (match) {
                    if (session != NULL) {
                        if (rte_mempool_get(w->pool, (void **)session) != 0) {
                            w->stats.session_full++;
                            put(s, old, SLOT_READY);
                            return false;
                        }
                        state = &(*session)->u.data;
                    }
                    s->transfer.record.data_session_id = id;
                    *state = (struct ftp_data){.next_block = 1U,
                                               .transfer = s->transfer,
                                               .lease = {i, old & ~SLOT_MASK}};
                    s->claimed = true;
                    s->deadline = deadline(tsc, w->cfg.expect_ttl);
                    *direction = dir;
                }
                put(s, old, SLOT_READY);
                if (match) {
                    return true;
                }
            }
        }
    }
    return false;
}

static struct ftp_slot *enter(struct ftp_worker *w, struct ftp_lease lease)
{
    if (lease.generation == 0U) {
        return NULL;
    }
    struct ftp_slot *s = &w->table->entries[lease.slot];
    for (unsigned i = 0U; i < SLOT_RETRIES; ++i) {
        const uint64_t state = atomic_load_explicit(&s->state, memory_order_relaxed);
        if ((state & ~SLOT_MASK) != lease.generation || (state & SLOT_MASK) == SLOT_FREE) {
            return NULL;
        }
        if ((state & SLOT_MASK) == SLOT_READY && take(s, state)) {
            return s;
        }
    }
    w->stats.expectation_busy++;
    return NULL;
}

static bool lease_exists(struct ftp_worker *w, struct ftp_lease lease)
{
    if (lease.generation == 0U) {
        return false;
    }
    const uint64_t state =
        atomic_load_explicit(&w->table->entries[lease.slot].state, memory_order_relaxed);
    return (state & ~SLOT_MASK) == lease.generation && (state & SLOT_MASK) != SLOT_FREE;
}

bool ftp_lease_live(struct ftp_worker *w, struct ftp_lease lease, uint64_t tsc)
{
    if (lease.generation == 0U) {
        return false;
    }
    struct ftp_slot *s = enter(w, lease);
    if (s == NULL) {
        return lease_exists(w, lease);
    }
    const bool live = tsc < s->deadline;
    put(s, lease.generation, SLOT_READY);
    return live;
}

void ftp_data_refresh(struct ftp_session *session, uint64_t tsc)
{
    struct ftp_data *d = &session->u.data;
    if (tsc < d->next_refresh) {
        return;
    }
    struct ftp_worker *w = session->worker;
    struct ftp_slot *s = enter(w, d->lease);
    d->next_refresh = deadline(tsc, RTE_MAX(1U, w->cfg.expect_ttl / 3U));
    if (s != NULL) {
        s->deadline = deadline(tsc, w->cfg.expect_ttl);
        s->transfer.record.file_size = d->transfer.record.file_size;
        s->transfer.record.has_size = true;
        put(s, d->lease.generation, SLOT_READY);
    }
}

static bool control_done(struct ftp_worker *w, const struct ftp_control_result *result)
{
    const struct ftp_lease lease = result->lease;
    const enum ftp_state state = result->state;
    const uint16_t reply = result->reply;
    const uint64_t tsc = result->tsc;
    struct ftp_slot *s = enter(w, lease);
    if (s == NULL) {
        return !lease_exists(w, lease);
    }
    if (result->tftp_request && s->claimed) {
        put(s, lease.generation, SLOT_READY);
        return true;
    }
    struct ftp_record *r = &s->transfer.record;
    s->control_done = true;
    s->control_end = tsc;
    s->control_state = state;
    if (reply != 0U) {
        r->reply = reply;
        r->has_reply = true;
        r->resp_ms = ftp_elapsed(w, r->tsc, tsc);
    }
    if (s->data_done || (!s->claimed && (state != FTP_COMPLETE || reply >= 400U))) {
        const enum ftp_state outcome = s->data_done && state == FTP_COMPLETE ? r->state : state;
        finish(w, s, lease.generation, outcome, tsc);
    } else {
        put(s, lease.generation, SLOT_READY);
    }
    return true;
}

static void enqueue_control_result(struct ftp_worker *w, struct ftp_control_result result)
{
    if (w->retry_count == FTP_CONTROL_RETRIES) {
        ++w->stats.control_retry_full;
    } else {
        w->retry[(w->retry_head + w->retry_count++) % FTP_CONTROL_RETRIES] = result;
    }
}

void ftp_control_done(struct ftp_session *session, struct ftp_lease lease, enum ftp_state state,
                      uint16_t reply, uint64_t tsc)
{
    struct ftp_worker *w = session->worker;
    const struct ftp_control_result result = {lease, tsc, state, reply,
                                              session->kind == TFTP_REQUEST};
    if (!control_done(w, &result)) {
        enqueue_control_result(w, result);
    }
}

void ftp_data_done(struct ftp_session *session, enum ftp_state state, uint32_t reply, uint64_t tsc)
{
    struct ftp_data *d = &session->u.data;
    enum ftp_state file_state = reply != FTP_NO_REPLY ? FTP_INCOMPLETE : state;
    struct ftp_worker *w = session->worker;
    struct ftp_slot *s = enter(w, d->lease);
    if (s == NULL) {
        ftp_file_end(session, file_state == FTP_COMPLETE && session->kind == FTP_DATA
                                  ? FTP_INCOMPLETE
                                  : file_state);
        return;
    }
    struct ftp_record *r = &s->transfer.record;
    if (session->kind == FTP_DATA && file_state == FTP_COMPLETE && d->opened) {
        const uint64_t offset = d->transfer.offset;
        const uint64_t written =
            RTE_MIN(d->transfer.record.file_size, RTE_MIN(w->cfg.file_limit, UINT64_MAX - offset));
        s->file_end = w->cfg.file;
        s->file_arg = w->cfg.arg;
        s->file_end_offset = offset + written;
        s->file_capped = d->capped;
        d->opened = false;
    }
    r->file_size = d->transfer.record.file_size;
    r->has_size = true;
    r->state = state;
    if (reply <= UINT16_MAX) {
        r->reply = (uint16_t)reply;
        r->has_reply = true;
        r->resp_ms = ftp_elapsed(w, r->tsc, tsc);
    }
    s->data_done = true;
    s->data_end = tsc;
    if (s->control_done) {
        const enum ftp_state outcome = s->control_state == FTP_COMPLETE ? state : s->control_state;
        finish(w, s, d->lease.generation, outcome, tsc);
    } else {
        put(s, d->lease.generation, SLOT_READY);
    }
    ftp_file_end(session, file_state);
}

void ftp_expect_tick(struct ftp_worker *w, uint64_t now, uint32_t budget)
{
    if (w == NULL || w->table == NULL) {
        return;
    }
    const unsigned retries = RTE_MIN(budget, w->retry_count);
    for (unsigned i = 0U; i < retries; ++i) {
        const struct ftp_control_result result = w->retry[w->retry_head];
        w->retry_head = (w->retry_head + 1U) % FTP_CONTROL_RETRIES;
        --w->retry_count;
        if (!control_done(w, &result)) {
            enqueue_control_result(w, result);
        }
    }
    const uint32_t count = w->table->slots;
    const uint32_t limit = budget < count ? budget : count;
    for (uint32_t i = 0U; i < limit; ++i) {
        struct ftp_slot *s = &w->table->entries[w->next_expire++ & (count - 1U)];
        const uint64_t old = atomic_load_explicit(&s->state, memory_order_relaxed);
        if ((old & SLOT_MASK) != SLOT_READY || !take(s, old)) {
            continue;
        }
        if (now >= s->deadline) {
            w->stats.expectation_expired++;
            finish(w, s, old, FTP_TIMEOUT, now == UINT64_MAX ? s->deadline : now);
        } else {
            put(s, old, SLOT_READY);
        }
    }
}
