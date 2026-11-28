#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "traffic_stats_internal.h"

static void merge_distribution(struct traffic_distribution *dst,
                               const struct traffic_distribution *src)
{
    for (size_t i = 0; i < TRAFFIC_STATS_KEYS; ++i) {
        if (src->keys[i].used) {
            traffic_key_add(dst, src->keys[i].key, src->keys[i].volume);
        }
    }
    traffic_add_volume(&dst->other, src->other);
}

static void merge_latency(struct traffic_latency *dst, struct traffic_latency src)
{
    dst->count = traffic_add(dst->count, src.count);
    dst->sum_us = traffic_add(dst->sum_us, src.sum_us);
    dst->max_us = RTE_MAX(dst->max_us, src.max_us);
}

static void merge(struct traffic_minute *dst, const struct traffic_minute *src)
{
    traffic_add_volume(&dst->total, src->total);
    traffic_add_volume(&dst->other_port, src->other_port);
    for (size_t i = 0; i < RTE_DIM(dst->ports); ++i) {
        traffic_add_volume(&dst->ports[i], src->ports[i]);
    }
    merge_distribution(&dst->l2, &src->l2);
    for (size_t i = 0; i < RTE_DIM(dst->l3); ++i) {
        traffic_add_volume(&dst->l3[i], src->l3[i]);
    }
    for (size_t i = 0; i < RTE_DIM(dst->l4); ++i) {
        traffic_add_volume(&dst->l4[i], src->l4[i]);
    }
    merge_distribution(&dst->app, &src->app);
    for (size_t i = 0; i < RTE_DIM(dst->lengths); ++i) {
        dst->lengths[i] = traffic_add(dst->lengths[i], src->lengths[i]);
    }
    for (size_t i = 0; i < RTE_DIM(dst->tcp_flags); ++i) {
        dst->tcp_flags[i] = traffic_add(dst->tcp_flags[i], src->tcp_flags[i]);
    }
    dst->missing_tcp_flags = traffic_add(dst->missing_tcp_flags, src->missing_tcp_flags);
    dst->tcp_attempts = traffic_add(dst->tcp_attempts, src->tcp_attempts);
    dst->tcp_success = traffic_add(dst->tcp_success, src->tcp_success);
    dst->tcp_packets = traffic_add(dst->tcp_packets, src->tcp_packets);
    dst->tcp_retransmits = traffic_add(dst->tcp_retransmits, src->tcp_retransmits);
    dst->tcp_zero_windows = traffic_add(dst->tcp_zero_windows, src->tcp_zero_windows);
    dst->tcp_delta_records = traffic_add(dst->tcp_delta_records, src->tcp_delta_records);
    for (size_t i = 0; i < RTE_DIM(dst->tcp_rtt); ++i) {
        merge_latency(&dst->tcp_rtt[i], src->tcp_rtt[i]);
    }
    merge_latency(&dst->http, src->http);
    for (size_t i = 0; i < RTE_DIM(dst->http_status); ++i) {
        dst->http_status[i] = traffic_add(dst->http_status[i], src->http_status[i]);
    }
    merge_latency(&dst->dns, src->dns);
    dst->dns_failures = traffic_add(dst->dns_failures, src->dns_failures);
}

bool traffic_stats_collect(struct traffic_stats_worker *const workers[], size_t count,
                           uint64_t start, struct traffic_minute *out)
{
    if (workers == NULL || count == 0U || count > TRAFFIC_STATS_WORKERS || out == NULL ||
        workers[0] == NULL || start < workers[0]->origin_unix_s || start % 60U != 0U) {
        return false;
    }
    const struct traffic_stats_worker *first = workers[0];
    uint64_t index = (start - first->origin_unix_s) / 60U;
    for (size_t i = 0; i < count; ++i) {
        const struct traffic_stats_worker *w = workers[i];

        if (w == NULL || w->origin_unix_s != first->origin_unix_s ||
            w->minute_ring.origin_tsc != first->minute_ring.origin_tsc ||
            w->minute_ring.cycles != first->minute_ring.cycles ||
            atomic_load_explicit(&w->minute_ring.watermark, memory_order_acquire) <= index) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (w == workers[j]) {
                return false;
            }
        }
    }
    const struct traffic_topn **topn = calloc(count, sizeof(*topn));
    struct traffic_minute **ready = calloc(count, sizeof(*ready));
    struct traffic_slot **slots = calloc(count, sizeof(*slots));
    size_t n = 0U;
    bool ok = topn != NULL && ready != NULL && slots != NULL;

    memset(out, 0, sizeof(*out));
    out->start_unix_s = start;
    for (size_t i = 0; ok && i < count; ++i) {
        size_t at = index % TRAFFIC_STATS_SLOTS;
        struct traffic_slot *slot = &workers[i]->minute_ring.slots[at];

        if (atomic_load_explicit(&slot->tag, memory_order_acquire) == index + 1U) {
            slots[n] = slot;
            ready[n++] = &workers[i]->minutes[at];
        }
    }
    for (size_t kind = 0; ok && kind < TRAFFIC_TOPN_KINDS; ++kind) {
        for (size_t i = 0; i < n; ++i) {
            topn[i] = &ready[i]->topn[kind];
        }
        ok = traffic_topn_merge(&out->topn[kind], topn, n);
    }
    if (ok) {
        for (size_t i = 0; i < n; ++i) {
            merge(out, ready[i]);
            memset(ready[i], 0, sizeof(*ready[i]));
            atomic_store_explicit(&slots[i]->tag, 0U, memory_order_release);
        }
    }
    free(topn);
    free(ready);
    free(slots);
    return ok;
}

static void write_volume(FILE *f, struct traffic_volume v)
{
    (void)fprintf(f, "{\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"sessions\":%" PRIu64 "}",
                  v.packets, v.bytes, v.sessions);
}

static bool nonempty(struct traffic_volume v)
{
    return v.packets != 0U || v.bytes != 0U || v.sessions != 0U;
}

static void write_volumes(FILE *f, const struct traffic_volume *bins, size_t size)
{
    const char *sep = "";
    (void)fputc('{', f);
    for (size_t i = 0; i < size; ++i) {
        if (nonempty(bins[i])) {
            (void)fprintf(f, "%s\"%zu\":", sep, i);
            write_volume(f, bins[i]);
            sep = ",";
        }
    }
    (void)fputc('}', f);
}

static void write_distribution(FILE *f, const struct traffic_distribution *dist)
{
    const char *sep = "";
    (void)fputs("{\"other\":", f);
    write_volume(f, dist->other);
    (void)fputs(",\"keys\":{", f);
    for (size_t i = 0; i < TRAFFIC_STATS_KEYS; ++i) {
        const struct traffic_key_count *entry = &dist->keys[i];
        if (entry->used) {
            (void)fprintf(f, "%s\"%" PRIu32 "\":", sep, entry->key);
            write_volume(f, entry->volume);
            sep = ",";
        }
    }
    (void)fputs("}}", f);
}

static void write_counts(FILE *f, const uint64_t *bins, size_t size, size_t base)
{
    const char *sep = "";
    (void)fputc('{', f);
    for (size_t i = 0; i < size; ++i) {
        if (bins[i] != 0U) {
            (void)fprintf(f, "%s\"%zu\":%" PRIu64, sep, i + base, bins[i]);
            sep = ",";
        }
    }
    (void)fputc('}', f);
}

static void write_latency(FILE *f, struct traffic_latency metric)
{
    (void)fprintf(f, "{\"count\":%" PRIu64 ",\"sum_us\":%" PRIu64 ",\"max_us\":%" PRIu64 "}",
                  metric.count, metric.sum_us, metric.max_us);
}

bool traffic_stats_write(FILE *f, const struct traffic_minute *m, uint32_t topn)
{
    if (f == NULL || m == NULL || topn == 0U || topn > TRAFFIC_TOPN_CAPACITY) {
        return false;
    }
    (void)fprintf(f, "{\"version\":2,\"start_unix_s\":%" PRIu64 ",\"duration_s\":60,\"total\":",
                  m->start_unix_s);
    write_volume(f, m->total);
    (void)fputs(",\"ports\":", f);
    write_volumes(f, m->ports, RTE_DIM(m->ports));
    (void)fputs(",\"other_port\":", f);
    write_volume(f, m->other_port);
    (void)fputs(",\"l2\":", f);
    write_distribution(f, &m->l2);
    (void)fputs(",\"l3\":", f);
    write_volumes(f, m->l3, RTE_DIM(m->l3));
    (void)fputs(",\"l4\":", f);
    write_volumes(f, m->l4, RTE_DIM(m->l4));
    (void)fputs(",\"app\":", f);
    write_distribution(f, &m->app);
    (void)fputs(",\"lengths\":", f);
    write_counts(f, m->lengths, RTE_DIM(m->lengths), 0U);
    (void)fputs(",\"tcp_flags\":", f);
    write_counts(f, m->tcp_flags, RTE_DIM(m->tcp_flags), 0U);
    (void)fprintf(f,
                  ",\"missing_tcp_flags\":%" PRIu64 ",\"tcp\":{\"attempts\":%" PRIu64
                  ",\"success\":%" PRIu64 ",\"packets\":%" PRIu64 ",\"retransmits\":%" PRIu64
                  ",\"zero_windows\":%" PRIu64 ",\"delta_records\":%" PRIu64 ",\"client_rtt\":",
                  m->missing_tcp_flags, m->tcp_attempts, m->tcp_success, m->tcp_packets,
                  m->tcp_retransmits, m->tcp_zero_windows, m->tcp_delta_records);
    write_latency(f, m->tcp_rtt[0]);
    (void)fputs(",\"server_rtt\":", f);
    write_latency(f, m->tcp_rtt[1]);
    (void)fputs("},\"http\":{\"latency\":", f);
    write_latency(f, m->http);
    (void)fputs(",\"status\":", f);
    write_counts(f, m->http_status, RTE_DIM(m->http_status), 100U);
    (void)fputs("},\"dns\":{\"latency\":", f);
    write_latency(f, m->dns);
    (void)fprintf(f, ",\"failures\":%" PRIu64 "}", m->dns_failures);
    traffic_write_topn(f, m, topn);
    (void)fputs("}\n", f);
    return ferror(f) == 0;
}
