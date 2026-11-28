#include <arpa/inet.h>
#include <inttypes.h>
#include <math.h>
#include <stdlib.h>

#include "traffic_stats_internal.h"

static uint32_t source(struct traffic_sketch *s, const struct traffic_topn_key *src,
                       uint64_t packets)
{
    enum traffic_table_state state;
    uint32_t slot = traffic_table_slot(&s->table, src, &state);
    struct traffic_hll_source *h = &s->sources[slot];

    if (state != TRAFFIC_TABLE_HIT) {
        bool evicted = state == TRAFFIC_TABLE_EVICTED;

        memset(h, 0, sizeof(*h));
        h->partial = evicted;
        h->packets = s->table.score[slot];
        if (evicted) {
            s->evicted = traffic_add(s->evicted, 1U);
        }
    }
    h->packets = traffic_add(h->packets, packets);
    traffic_table_raise(&s->table, slot, packets);
    return slot;
}

void traffic_sketch_packet(struct traffic_sketch *s, const struct traffic_topn_key *src,
                           const struct traffic_topn_key *dst, const struct traffic_topn_key *port,
                           uint32_t bytes, uint8_t tcp_flags)
{
    struct traffic_hll_source *h = &s->sources[source(s, src, 1U)];
    uint32_t rows[TRAFFIC_CMS_DEPTH];
    bool syn = (tcp_flags & 0x12U) == 0x02U;

    s->hll_packets = traffic_add(s->hll_packets, 1U);
    traffic_hll_add(h->dst_ip, dst->hash);
    if (port != NULL) {
        traffic_hll_add(h->dst_port, port->hash);
    }
    traffic_cms_rows(dst->hash, rows);
    s->cms.total[TRAFFIC_CMS_PACKETS] = traffic_add(s->cms.total[TRAFFIC_CMS_PACKETS], 1U);
    s->cms.total[TRAFFIC_CMS_BYTES] = traffic_add(s->cms.total[TRAFFIC_CMS_BYTES], bytes);
    s->cms.total[TRAFFIC_CMS_SYN] = traffic_add(s->cms.total[TRAFFIC_CMS_SYN], syn);
    for (uint32_t i = 0; i < TRAFFIC_CMS_DEPTH; ++i) {
        uint64_t *packets = &s->cms.cells[i][rows[i]][TRAFFIC_CMS_PACKETS];
        uint64_t *octets = &s->cms.cells[i][rows[i]][TRAFFIC_CMS_BYTES];

        *packets = traffic_add(*packets, 1U);
        *octets = traffic_add(*octets, bytes);
        if (syn) {
            uint64_t *syns = &s->cms.cells[i][rows[i]][TRAFFIC_CMS_SYN];
            *syns = traffic_add(*syns, 1U);
        }
    }
}

void traffic_sketch_failure(struct traffic_sketch *s, const struct traffic_topn_key *src)
{
    struct traffic_hll_source *h = &s->sources[source(s, src, 0U)];

    h->failures = traffic_add(h->failures, 1U);
}

uint64_t traffic_hll_estimate(const uint8_t registers[TRAFFIC_HLL_REGISTERS])
{
    const double m = TRAFFIC_HLL_REGISTERS;
    double sum = 0.0;
    uint32_t zeros = 0U;

    if (registers == NULL) {
        return 0U;
    }
    for (uint32_t i = 0; i < TRAFFIC_HLL_REGISTERS; ++i) {
        sum += ldexp(1.0, -(int)RTE_MIN(registers[i], (uint8_t)64U));
        zeros += registers[i] == 0U;
    }
    double estimate = 0.7213 / (1.0 + 1.079 / m) * m * m / sum;
    if (estimate <= 2.5 * m && zeros != 0U) {
        estimate = m * log(m / zeros);
    }
    return (uint64_t)llround(estimate);
}

uint64_t traffic_cms_estimate(const struct traffic_cms *cms, enum traffic_cms_counter counter,
                              uint8_t version, const void *address)
{
    struct traffic_topn_key key;
    uint32_t rows[TRAFFIC_CMS_DEPTH];
    uint64_t best = UINT64_MAX;

    if (cms == NULL || address == NULL || (unsigned)counter > TRAFFIC_CMS_SYN ||
        (version != 4U && version != 6U)) {
        return 0U;
    }
    traffic_key_ip(&key, version, address);
    traffic_cms_rows(key.hash, rows);
    for (uint32_t i = 0; i < TRAFFIC_CMS_DEPTH; ++i) {
        best = RTE_MIN(best, cms->cells[i][rows[i]][counter]);
    }
    return best;
}

struct traffic_sketch_result *traffic_sketch_result_create(uint32_t workers)
{
    struct traffic_sketch_result *r;
    uint32_t mask = 1U;

    if (workers == 0U || workers > TRAFFIC_STATS_WORKERS) {
        return NULL;
    }
    uint32_t capacity = workers * TRAFFIC_HLL_SOURCES;
    while (mask < capacity * 2U) {
        mask <<= 1U;
    }
    r = calloc(1U, sizeof(*r));
    if (r == NULL) {
        return NULL;
    }
    r->capacity = capacity;
    r->index_mask = mask - 1U;
    r->index = calloc(mask, sizeof(*r->index));
    r->keys = calloc(capacity, sizeof(*r->keys));
    r->sources = calloc(capacity, sizeof(*r->sources));
    if (r->index == NULL || r->keys == NULL || r->sources == NULL) {
        traffic_sketch_result_destroy(r);
        return NULL;
    }
    return r;
}

void traffic_sketch_result_destroy(struct traffic_sketch_result *r)
{
    if (r != NULL) {
        free(r->index);
        free(r->keys);
        free(r->sources);
        free(r);
    }
}

static struct traffic_hll_source *result_source(struct traffic_sketch_result *r,
                                                const struct traffic_topn_key *key)
{
    uint32_t at = (uint32_t)key->hash & r->index_mask;

    for (uint32_t n = 0; n <= r->index_mask; ++n, at = (at + 1U) & r->index_mask) {
        uint32_t entry = r->index[at];
        if (entry == 0U) {
            if (r->used >= r->capacity) {
                return NULL;
            }
            r->keys[r->used] = *key;
            r->index[at] = ++r->used;
            return &r->sources[r->used - 1U];
        }
        const struct traffic_topn_key *k = &r->keys[entry - 1U];
        if (k->hash == key->hash && k->len == key->len && memcmp(k->data, key->data, k->len) == 0) {
            return &r->sources[entry - 1U];
        }
    }
    return NULL;
}

static void merge_sketch(struct traffic_sketch_result *r, const struct traffic_sketch *s)
{
    r->evicted = traffic_add(r->evicted, s->evicted);
    r->hll_packets = traffic_add(r->hll_packets, s->hll_packets);
    for (uint32_t i = 0; i < s->table.used && i < TRAFFIC_HLL_SOURCES; ++i) {
        const struct traffic_hll_source *from = &s->sources[i];
        struct traffic_hll_source *to = result_source(r, &s->table.keys[i]);

        if (to == NULL) {
            continue;
        }
        to->failures = traffic_add(to->failures, from->failures);
        to->packets = traffic_add(to->packets, from->packets);
        to->partial = to->partial || from->partial;
        for (uint32_t j = 0; j < TRAFFIC_HLL_REGISTERS; ++j) {
            to->dst_ip[j] = RTE_MAX(to->dst_ip[j], from->dst_ip[j]);
            to->dst_port[j] = RTE_MAX(to->dst_port[j], from->dst_port[j]);
        }
    }
    for (uint32_t c = 0; c < 3U; ++c) {
        r->cms.total[c] = traffic_add(r->cms.total[c], s->cms.total[c]);
        for (uint32_t d = 0; d < TRAFFIC_CMS_DEPTH; ++d) {
            for (uint32_t w = 0; w < TRAFFIC_CMS_WIDTH; ++w) {
                r->cms.cells[d][w][c] = traffic_add(r->cms.cells[d][w][c], s->cms.cells[d][w][c]);
            }
        }
    }
}

bool traffic_stats_sketch_collect(struct traffic_stats_worker *const workers[], size_t count,
                                  uint64_t start, struct traffic_sketch_result *out)
{
    if (workers == NULL || count == 0U || out == NULL ||
        count * TRAFFIC_HLL_SOURCES > out->capacity || workers[0] == NULL ||
        start < workers[0]->origin_unix_s || start % workers[0]->sketch_s != 0U) {
        return false;
    }
    const struct traffic_stats_worker *first = workers[0];
    uint64_t index = (start - first->origin_unix_s) / first->sketch_s;
    for (size_t i = 0; i < count; ++i) {
        const struct traffic_stats_worker *w = workers[i];

        if (w == NULL || w->origin_unix_s != first->origin_unix_s ||
            w->sketch_s != first->sketch_s ||
            w->sketch_ring.origin_tsc != first->sketch_ring.origin_tsc ||
            w->sketch_ring.cycles != first->sketch_ring.cycles ||
            atomic_load_explicit(&w->sketch_ring.watermark, memory_order_acquire) <= index) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (w == workers[j]) {
                return false;
            }
        }
    }
    memset(out->index, 0, ((size_t)out->index_mask + 1U) * sizeof(*out->index));
    memset(out->sources, 0, (size_t)out->used * sizeof(*out->sources));
    memset(&out->cms, 0, sizeof(out->cms));
    out->used = 0U;
    out->evicted = 0U;
    out->hll_packets = 0U;
    out->start_unix_s = start;
    out->duration_s = first->sketch_s;
    for (size_t i = 0; i < count; ++i) {
        struct traffic_slot *slot = &workers[i]->sketch_ring.slots[index % TRAFFIC_STATS_SLOTS];
        struct traffic_sketch *s = &workers[i]->sketches[index % TRAFFIC_STATS_SLOTS];

        if (atomic_load_explicit(&slot->tag, memory_order_acquire) == index + 1U) {
            merge_sketch(out, s);
        }
    }
    for (size_t i = 0; i < count; ++i) {
        struct traffic_slot *slot = &workers[i]->sketch_ring.slots[index % TRAFFIC_STATS_SLOTS];
        struct traffic_sketch *s = &workers[i]->sketches[index % TRAFFIC_STATS_SLOTS];

        if (atomic_load_explicit(&slot->tag, memory_order_acquire) != index + 1U) {
            continue;
        }
        /* 发生过淘汰的 Worker 未保留的源，可能在该 Worker 上丢失了观测 */
        for (uint32_t j = 0; s->evicted != 0U && j < out->used; ++j) {
            if (!traffic_table_contains(&s->table, &out->keys[j])) {
                out->sources[j].partial = true;
            }
        }
        memset(s, 0, sizeof(*s));
        atomic_store_explicit(&slot->tag, 0U, memory_order_release);
    }
    return true;
}

static void write_ip(FILE *f, const struct traffic_topn_key *k)
{
    char text[INET6_ADDRSTRLEN] = "";

    (void)inet_ntop(k->data[0] == 4U ? AF_INET : AF_INET6, k->data + 1, text, sizeof(text));
    (void)fprintf(f, "\"%s\"", text);
}

static void write_registers(FILE *f, const uint8_t *r)
{
    static const char digits[] = "0123456789abcdef";

    (void)fputc('"', f);
    for (uint32_t i = 0; i < TRAFFIC_HLL_REGISTERS; ++i) {
        (void)fputc(digits[r[i] >> 4U], f);
        (void)fputc(digits[r[i] & 15U], f);
    }
    (void)fputc('"', f);
}

static void write_cms(FILE *f, const struct traffic_cms *cms, enum traffic_cms_counter c)
{
    (void)fprintf(f, "{\"total\":%" PRIu64 ",\"rows\":[", cms->total[c]);
    for (uint32_t d = 0; d < TRAFFIC_CMS_DEPTH; ++d) {
        const char *sep = "";

        (void)fprintf(f, "%s{", d == 0U ? "" : ",");
        for (uint32_t w = 0; w < TRAFFIC_CMS_WIDTH; ++w) {
            if (cms->cells[d][w][c] != 0U) {
                (void)fprintf(f, "%s\"%" PRIu32 "\":%" PRIu64, sep, w, cms->cells[d][w][c]);
                sep = ",";
            }
        }
        (void)fputc('}', f);
    }
    (void)fputs("]}", f);
}

struct source_ref {
    const struct traffic_topn_key *key;
    uint32_t index;
};

static int source_order(const void *a, const void *b)
{
    return traffic_key_cmp(((const struct source_ref *)a)->key,
                           ((const struct source_ref *)b)->key);
}

bool traffic_stats_sketch_write(FILE *f, const struct traffic_sketch_result *r, uint64_t min_spread)
{
    static const char *const names[3] = {"packets", "bytes", "syn"};
    struct source_ref *order;
    uint32_t n = 0U;

    if (f == NULL || r == NULL || r->used > r->capacity) {
        return false;
    }
    order = calloc(r->used == 0U ? 1U : r->used, sizeof(*order));
    if (order == NULL) {
        return false;
    }
    for (uint32_t i = 0; i < r->used; ++i) {
        const struct traffic_hll_source *h = &r->sources[i];
        if (h->failures >= min_spread || traffic_hll_estimate(h->dst_ip) >= min_spread ||
            traffic_hll_estimate(h->dst_port) >= min_spread) {
            order[n++] = (struct source_ref){.key = &r->keys[i], .index = i};
        }
    }
    if (n != 0U) {
        qsort(order, n, sizeof(*order), source_order);
    }
    (void)fprintf(
        f,
        "{\"version\":1,\"kind\":\"traffic_sketch\",\"start_unix_s\":%" PRIu64
        ",\"duration_s\":%" PRIu32 ",\"hash\":{\"name\":\"fmix64-chain\",\"seed\":%" PRIu64
        "},\"hll\":{\"precision\":%u,\"sources\":%" PRIu32 ",\"emitted\":%" PRIu32
        ",\"evicted\":%" PRIu64 ",\"packets\":%" PRIu64 ",\"min_spread\":%" PRIu64 ",\"items\":[",
        r->start_unix_s, r->duration_s, TRAFFIC_HASH_SEED, TRAFFIC_HLL_PRECISION, r->used, n,
        r->evicted, r->hll_packets, min_spread);
    for (uint32_t i = 0; i < n; ++i) {
        const struct traffic_hll_source *h = &r->sources[order[i].index];

        (void)fprintf(f, "%s{\"src_ip\":", i == 0U ? "" : ",");
        write_ip(f, &r->keys[order[i].index]);
        (void)fprintf(f,
                      ",\"packets\":%" PRIu64 ",\"failures\":%" PRIu64 ",\"partial\":%s"
                      ",\"dst_ips\":%" PRIu64 ",\"dst_ports\":%" PRIu64 ",\"dst_ip_hll\":",
                      h->packets, h->failures, h->partial ? "true" : "false",
                      traffic_hll_estimate(h->dst_ip), traffic_hll_estimate(h->dst_port));
        write_registers(f, h->dst_ip);
        (void)fputs(",\"dst_port_hll\":", f);
        write_registers(f, h->dst_port);
        (void)fputc('}', f);
    }
    (void)fprintf(f, "]},\"cms\":{\"key\":\"dst_ip\",\"depth\":%u,\"width\":%u", TRAFFIC_CMS_DEPTH,
                  TRAFFIC_CMS_WIDTH);
    for (uint32_t c = 0; c < 3U; ++c) {
        (void)fprintf(f, ",\"%s\":", names[c]);
        write_cms(f, &r->cms, (enum traffic_cms_counter)c);
    }
    (void)fputs("}}\n", f);
    free(order);
    return ferror(f) == 0;
}
