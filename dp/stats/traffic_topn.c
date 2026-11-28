#include <arpa/inet.h>
#include <inttypes.h>
#include <stdlib.h>

#include "traffic_stats_internal.h"

#define TABLE_MASK (TRAFFIC_TOPN_INDEX - 1U)

int traffic_key_cmp(const struct traffic_topn_key *a, const struct traffic_topn_key *b)
{
    int rc = memcmp(a->data, b->data, RTE_MIN(a->len, b->len));

    if (rc != 0) {
        return rc;
    }
    if (a->len != b->len) {
        return a->len < b->len ? -1 : 1;
    }
    if (a->truncated != b->truncated) {
        return (int)a->truncated - (int)b->truncated;
    }
    return a->hash < b->hash ? -1 : (a->hash > b->hash ? 1 : 0);
}

static bool key_equal(const struct traffic_topn_key *a, const struct traffic_topn_key *b)
{
    return a->hash == b->hash && a->len == b->len && a->truncated == b->truncated &&
           memcmp(a->data, b->data, a->len) == 0;
}

static void heap_swap(struct traffic_table *t, uint32_t a, uint32_t b)
{
    uint16_t x = t->heap[a];

    t->heap[a] = t->heap[b];
    t->heap[b] = x;
    t->pos[t->heap[a]] = (uint16_t)a;
    t->pos[t->heap[b]] = (uint16_t)b;
}

static void sift_up(struct traffic_table *t, uint32_t i)
{
    while (i > 0U) {
        uint32_t parent = (i - 1U) / 2U;
        if (t->score[t->heap[parent]] <= t->score[t->heap[i]]) {
            break;
        }
        heap_swap(t, i, parent);
        i = parent;
    }
}

static void sift_down(struct traffic_table *t, uint32_t i)
{
    while (i < t->used) {
        uint32_t least = i, left = 2U * i + 1U, right = left + 1U;

        if (left < t->used && t->score[t->heap[left]] < t->score[t->heap[least]]) {
            least = left;
        }
        if (right < t->used && t->score[t->heap[right]] < t->score[t->heap[least]]) {
            least = right;
        }
        if (least == i) {
            break;
        }
        heap_swap(t, i, least);
        i = least;
    }
}

/* 线性探测的回移删除，保持探测链连续。 / Backward-shift deletion keeps probe chains intact. */
static void index_remove(struct traffic_table *t, uint32_t hole)
{
    uint32_t next = hole;

    for (uint32_t n = 0; n < TRAFFIC_TOPN_INDEX; ++n) {
        next = (next + 1U) & TABLE_MASK;
        if (t->index[next] == 0U) {
            break;
        }
        uint32_t home = (uint32_t)t->keys[t->index[next] - 1U].hash & TABLE_MASK;
        if (((next - home) & TABLE_MASK) >= ((next - hole) & TABLE_MASK)) {
            t->index[hole] = t->index[next];
            hole = next;
        }
    }
    t->index[hole] = 0U;
}

/* 返回键所在或应插入的索引位置。 / Index position holding or receiving the key. */
static uint32_t index_find(const struct traffic_table *t, const struct traffic_topn_key *key,
                           bool *found)
{
    uint32_t at = (uint32_t)key->hash & TABLE_MASK;

    *found = false;
    for (uint32_t n = 0; n < TRAFFIC_TOPN_INDEX; ++n, at = (at + 1U) & TABLE_MASK) {
        uint16_t entry = t->index[at];
        if (entry == 0U) {
            return at;
        }
        if (key_equal(&t->keys[entry - 1U], key)) {
            *found = true;
            return at;
        }
    }
    return UINT32_MAX;
}

uint32_t traffic_table_slot(struct traffic_table *t, const struct traffic_topn_key *key,
                            enum traffic_table_state *state)
{
    bool found;
    uint32_t at = index_find(t, key, &found);
    uint32_t slot;

    if (found) {
        *state = TRAFFIC_TABLE_HIT;
        return t->index[at] - 1U;
    }
    if (t->used < TRAFFIC_TOPN_CAPACITY) {
        *state = TRAFFIC_TABLE_NEW;
        slot = t->used++;
        t->score[slot] = 0U;
        t->heap[slot] = (uint16_t)slot;
        t->pos[slot] = (uint16_t)slot;
        sift_up(t, slot);
    } else {
        *state = TRAFFIC_TABLE_EVICTED;
        slot = t->heap[0];
        uint32_t old = index_find(t, &t->keys[slot], &found);
        if (found) {
            index_remove(t, old);
        }
        at = index_find(t, key, &found);
    }
    t->keys[slot] = *key;
    t->index[at] = (uint16_t)(slot + 1U);
    return slot;
}

void traffic_table_raise(struct traffic_table *t, uint32_t slot, uint64_t delta)
{
    t->score[slot] = traffic_add(t->score[slot], delta);
    sift_down(t, t->pos[slot]);
}

bool traffic_table_contains(const struct traffic_table *t, const struct traffic_topn_key *key)
{
    bool found = false;

    (void)index_find(t, key, &found);
    return found;
}

uint64_t traffic_table_min(const struct traffic_table *t)
{
    return t->used < TRAFFIC_TOPN_CAPACITY ? 0U : t->score[t->heap[0]];
}

void traffic_topn_add(struct traffic_topn *t, const struct traffic_topn_key *key, uint64_t weight,
                      uint64_t packets)
{
    enum traffic_table_state state;
    uint32_t slot = traffic_table_slot(&t->table, key, &state);

    t->total = traffic_add(t->total, weight);
    if (state != TRAFFIC_TABLE_HIT) {
        t->error[slot] = t->table.score[slot];
        t->packets[slot] = 0U;
    }
    if (state == TRAFFIC_TABLE_EVICTED) {
        t->replaced = traffic_add(t->replaced, 1U);
    }
    t->packets[slot] = traffic_add(t->packets[slot], packets);
    traffic_table_raise(&t->table, slot, weight);
}

struct merge_entry {
    struct traffic_topn_key key;
    uint64_t count;
    uint64_t error;
    uint64_t mins;
    uint64_t packets;
};

static int merge_order(const void *a, const void *b)
{
    const struct merge_entry *x = a, *y = b;

    if (x->count != y->count) {
        return x->count > y->count ? -1 : 1;
    }
    return traffic_key_cmp(&x->key, &y->key);
}

static uint32_t pow2_at_least(uint64_t n)
{
    uint32_t v = 1U;
    while (v < n && v < (UINT32_C(1) << 30U)) {
        v <<= 1U;
    }
    return v;
}

/* 全并集一次合并：缺席摘要按其最小计数计入，误差上界为 N/CAPACITY。
 * One-shot union merge: absent summaries contribute their minimum, bounding error by N/CAPACITY.
 */
bool traffic_topn_merge(struct traffic_topn *out, const struct traffic_topn *const in[],
                        size_t count)
{
    size_t cap = count * TRAFFIC_TOPN_CAPACITY;
    uint32_t mask = pow2_at_least((uint64_t)cap * 2U) - 1U;
    struct merge_entry *entries = calloc(cap + 1U, sizeof(*entries));
    uint32_t *index = calloc((size_t)mask + 1U, sizeof(*index));
    uint64_t mins = 0U;
    size_t used = 0U;

    memset(out, 0, sizeof(*out));
    if (entries == NULL || index == NULL) {
        free(entries);
        free(index);
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        const struct traffic_topn *t = in[i];
        uint64_t min = traffic_table_min(&t->table);

        mins = traffic_add(mins, min);
        out->total = traffic_add(out->total, t->total);
        out->replaced = traffic_add(out->replaced, t->replaced);
        for (uint32_t s = 0; s < t->table.used && s < TRAFFIC_TOPN_CAPACITY; ++s) {
            const struct traffic_topn_key *key = &t->table.keys[s];
            uint32_t at = (uint32_t)key->hash & mask;
            struct merge_entry *e = NULL;

            for (uint32_t n = 0; n <= mask; ++n, at = (at + 1U) & mask) {
                if (index[at] == 0U) {
                    if (used >= cap) {
                        break;
                    }
                    e = &entries[used++];
                    e->key = *key;
                    index[at] = (uint32_t)used;
                    break;
                }
                if (key_equal(&entries[index[at] - 1U].key, key)) {
                    e = &entries[index[at] - 1U];
                    break;
                }
            }
            if (e != NULL) {
                e->count = traffic_add(e->count, t->table.score[s]);
                e->error = traffic_add(e->error, t->error[s]);
                e->mins = traffic_add(e->mins, min);
                e->packets = traffic_add(e->packets, t->packets[s]);
            }
        }
    }
    for (size_t i = 0; i < used; ++i) {
        uint64_t absent = mins - RTE_MIN(entries[i].mins, mins);
        entries[i].count = traffic_add(entries[i].count, absent);
        entries[i].error = traffic_add(entries[i].error, absent);
    }
    if (used != 0U) {
        qsort(entries, used, sizeof(*entries), merge_order);
    }
    size_t kept = RTE_MIN(used, (size_t)TRAFFIC_TOPN_CAPACITY);
    out->min_bound = RTE_MAX(mins, used > kept ? entries[kept].count : 0U);
    out->table.used = (uint32_t)kept;
    for (size_t i = 0; i < kept; ++i) {
        out->table.keys[i] = entries[i].key;
        out->table.score[i] = entries[i].count;
        out->table.heap[i] = (uint16_t)i;
        out->table.pos[i] = (uint16_t)i;
        out->error[i] = entries[i].error;
        out->packets[i] = entries[i].packets;
    }
    free(entries);
    free(index);
    return true;
}

static void write_ip(FILE *f, const uint8_t *data)
{
    char text[INET6_ADDRSTRLEN] = "";

    (void)inet_ntop(data[0] == 4U ? AF_INET : AF_INET6, data + 1, text, sizeof(text));
    (void)fprintf(f, "\"%s\"", text);
}

static void write_name(FILE *f, const struct traffic_topn_key *k)
{
    (void)fputc('"', f);
    for (uint32_t i = 0; i < k->len && i < TRAFFIC_TOPN_KEY_MAX; ++i) {
        uint8_t c = k->data[i];
        if (c >= 0x20U && c < 0x7fU && c != '"' && c != '\\') {
            (void)fputc(c, f);
        } else {
            (void)fprintf(f, "\\u%04x", c);
        }
    }
    (void)fputc('"', f);
}

static void write_key(FILE *f, enum traffic_topn_kind kind, const struct traffic_topn_key *k)
{
    const uint8_t *d = k->data;

    switch (kind) {
    case TRAFFIC_TOPN_SRC_IP:
    case TRAFFIC_TOPN_DST_IP:
        (void)fputs("\"ip\":", f);
        write_ip(f, d);
        break;
    case TRAFFIC_TOPN_SRC_PORT:
    case TRAFFIC_TOPN_DST_PORT:
        (void)fprintf(f, "\"proto\":%u,\"port\":%u", d[0], ((unsigned)d[1] << 8U) | d[2]);
        break;
    case TRAFFIC_TOPN_SESSION: {
        uint8_t n = d[0] == 4U ? 4U : 16U;
        uint8_t ip[17];

        (void)fprintf(f, "\"proto\":%u,\"src_port\":%u,\"dst_port\":%u,\"src_ip\":", d[1],
                      ((unsigned)d[2] << 8U) | d[3], ((unsigned)d[4] << 8U) | d[5]);
        ip[0] = d[0];
        memcpy(ip + 1, d + 6, n);
        write_ip(f, ip);
        (void)fputs(",\"dst_ip\":", f);
        memcpy(ip + 1, d + 6 + n, n);
        write_ip(f, ip);
        break;
    }
    default:
        (void)fputs("\"name\":", f);
        write_name(f, k);
        (void)fprintf(f, ",\"truncated\":%s", k->truncated != 0U ? "true" : "false");
        break;
    }
}

static const char *const kind_names[TRAFFIC_TOPN_KINDS] = {"src_ip",   "dst_ip",  "src_port",
                                                           "dst_port", "session", "domain"};

static int app_order(const void *a, const void *b)
{
    const struct traffic_key_count *x = *(const struct traffic_key_count *const *)a;
    const struct traffic_key_count *y = *(const struct traffic_key_count *const *)b;

    if (x->volume.bytes != y->volume.bytes) {
        return x->volume.bytes > y->volume.bytes ? -1 : 1;
    }
    return x->key < y->key ? -1 : (x->key > y->key ? 1 : 0);
}

static void write_apps(FILE *f, const struct traffic_distribution *app, uint32_t limit)
{
    const struct traffic_key_count *order[TRAFFIC_STATS_KEYS];
    size_t n = 0U;

    for (size_t i = 0; i < TRAFFIC_STATS_KEYS; ++i) {
        if (app->keys[i].used) {
            order[n++] = &app->keys[i];
        }
    }
    if (n != 0U) {
        qsort((void *)order, n, sizeof(order[0]), app_order);
    }
    (void)fputs("\"app\":{\"unit\":\"bytes\",\"items\":[", f);
    for (size_t i = 0; i < n && i < limit; ++i) {
        (void)fprintf(f,
                      "%s{\"app\":%" PRIu32 ",\"bytes\":%" PRIu64 ",\"packets\":%" PRIu64
                      ",\"sessions\":%" PRIu64 "}",
                      i == 0U ? "" : ",", order[i]->key, order[i]->volume.bytes,
                      order[i]->volume.packets, order[i]->volume.sessions);
    }
    (void)fputs("]}", f);
}

void traffic_write_topn(FILE *f, const struct traffic_minute *m, uint32_t limit)
{
    (void)fprintf(f, ",\"topn\":{\"limit\":%" PRIu32 ",\"capacity\":%u", limit,
                  TRAFFIC_TOPN_CAPACITY);
    for (size_t kind = 0; kind < TRAFFIC_TOPN_KINDS; ++kind) {
        const struct traffic_topn *t = &m->topn[kind];
        uint64_t bound = t->min_bound;

        /* 被 limit 截掉的项也是未输出键，上界须覆盖它们 */
        if (t->table.used > limit && limit < TRAFFIC_TOPN_CAPACITY) {
            bound = RTE_MAX(bound, t->table.score[limit]);
        }
        (void)fprintf(f,
                      ",\"%s\":{\"unit\":\"%s\",\"total\":%" PRIu64 ",\"replaced\":%" PRIu64
                      ",\"min_bound\":%" PRIu64 ",\"items\":[",
                      kind_names[kind], kind == TRAFFIC_TOPN_DOMAIN ? "names" : "bytes", t->total,
                      t->replaced, bound);
        for (uint32_t i = 0; i < t->table.used && i < limit && i < TRAFFIC_TOPN_CAPACITY; ++i) {
            (void)fprintf(f, "%s{", i == 0U ? "" : ",");
            write_key(f, (enum traffic_topn_kind)kind, &t->table.keys[i]);
            (void)fprintf(f,
                          ",\"weight\":%" PRIu64 ",\"error\":%" PRIu64 ",\"packets\":%" PRIu64 "}",
                          t->table.score[i], t->error[i], t->packets[i]);
        }
        (void)fputs("]}", f);
    }
    (void)fputc(',', f);
    write_apps(f, &m->app, limit);
    (void)fputc('}', f);
}
