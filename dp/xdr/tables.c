#include "xdr_internal.h"

#include <stdlib.h>
#include <string.h>

#include <yyjson.h>

#define ROW_MAX 4000000U
#define TEXT_MAX (512U * 1024U * 1024U)
#define KEY_MAX 128U

struct xdr_entry {
    uint64_t expires_ns;
    struct dp_xdr_network net;
    enum dp_xdr_table_kind kind;
    const char *app;
    const char *value;
};

struct xdr_snapshot {
    struct xdr_entry *entries;
    char *text;
    size_t count;
    uint8_t prefix_count[DP_XDR_TABLE_COUNT][2];
    uint8_t prefixes[DP_XDR_TABLE_COUNT][2][129];
};

bool xdr_net_valid(const struct dp_xdr_network *network)
{
    return (network->version == 4U && network->prefix <= 32U) ||
           (network->version == 6U && network->prefix <= 128U);
}

static struct dp_xdr_network normalize(struct dp_xdr_network net)
{
    unsigned whole = net.prefix / 8U;
    unsigned part = net.prefix % 8U;
    if (part != 0U) {
        net.address[whole] &= (uint8_t)(UINT8_MAX << (8U - part));
        whole++;
    }
    memset(net.address + whole, 0, sizeof(net.address) - whole);
    return net;
}

bool xdr_net_match(const struct dp_xdr_network *network, const struct dp_xdr_network *address)
{
    if (network->version != address->version) {
        return false;
    }
    unsigned whole = network->prefix / 8U;
    unsigned left = network->prefix % 8U;
    return memcmp(network->address, address->address, whole) == 0 &&
           (left == 0U ||
            ((network->address[whole] ^ address->address[whole]) >> (8U - left)) == 0);
}

static int compare_entry(const void *lhs, const void *rhs)
{
    const struct xdr_entry *a = lhs;
    const struct xdr_entry *b = rhs;
    if (a->kind != b->kind) {
        return a->kind < b->kind ? -1 : 1;
    }
    if (a->kind == DP_XDR_APPLICATION) {
        return strcmp(a->app, b->app);
    }
    if (a->net.version != b->net.version) {
        return a->net.version < b->net.version ? -1 : 1;
    }
    if (a->net.prefix != b->net.prefix) {
        return a->net.prefix > b->net.prefix ? -1 : 1;
    }
    return memcmp(a->net.address, b->net.address, sizeof(a->net.address));
}

static void free_snapshot(struct xdr_snapshot *snapshot)
{
    if (snapshot != NULL) {
        free(snapshot->entries);
        free(snapshot->text);
        free(snapshot);
    }
}

struct dp_xdr_tables *dp_xdr_tables_create(uint16_t readers)
{
    struct dp_xdr_tables *tables = aligned_alloc(_Alignof(struct dp_xdr_tables), sizeof(*tables));
    if (tables == NULL) {
        return NULL;
    }
    if (!dp_rcu_init(&tables->rcu, readers)) {
        free(tables);
        return NULL;
    }
    atomic_init(&tables->active, NULL);
    atomic_init(&tables->limit, 0U);
    tables->retired = NULL;
    tables->retire_epoch = 0U;
    return tables;
}

static bool object_valid(const char *text, size_t length)
{
    yyjson_doc *doc = yyjson_read(text, length, 0U);
    bool ok = yyjson_is_obj(yyjson_doc_get_root(doc));
    yyjson_doc_free(doc);
    return ok;
}

static enum dp_xdr_load_result validate_rows(const struct dp_xdr_row *rows, size_t count,
                                             size_t *bytes)
{
    static const unsigned caps[] = {65536U, 1000000U, 1000000U, 2000000U, 65536U};
    static const size_t lengths[] = {0U, 2048U, 2048U, 256U, 128U};
    unsigned sizes[DP_XDR_TABLE_COUNT] = {0};
    for (size_t i = 0; i < count; i++) {
        const struct dp_xdr_row *row = &rows[i];
        unsigned kind = (unsigned)row->kind;
        if (kind >= DP_XDR_TABLE_COUNT) {
            return DP_XDR_LOAD_INVALID;
        }
        if (++sizes[kind] > caps[kind]) {
            return DP_XDR_LOAD_LIMIT;
        }
        if (kind == DP_XDR_APPLICATION) {
            size_t len = row->app == NULL ? 0U : strnlen(row->app, KEY_MAX + 1U);
            if (len == 0U || len > KEY_MAX) {
                return DP_XDR_LOAD_INVALID;
            }
            *bytes += len + 1U;
        } else if (!xdr_net_valid(&row->network) ||
                   ((kind == DP_XDR_ACCOUNT || kind == DP_XDR_ASSET) &&
                    row->network.prefix != (row->network.version == 4U ? 32U : 128U))) {
            return DP_XDR_LOAD_INVALID;
        }
        if (kind != DP_XDR_INTERNAL_NET) {
            size_t len = row->value == NULL ? 0U : strnlen(row->value, lengths[kind] + 1U);
            if (len == 0U || len > lengths[kind] ||
                ((kind == DP_XDR_GEOGRAPHY || kind == DP_XDR_ASSET) &&
                 !object_valid(row->value, len)) ||
                (kind == DP_XDR_ACCOUNT && row->expires_ns == 0U)) {
                return DP_XDR_LOAD_INVALID;
            }
            *bytes += len + 1U;
        }
        if (*bytes > TEXT_MAX) {
            return DP_XDR_LOAD_LIMIT;
        }
    }
    return DP_XDR_LOAD_OK;
}

static const char *pack(char **dst, const char *src)
{
    size_t len = strlen(src) + 1U;
    char *start = *dst;
    memcpy(start, src, len);
    *dst += len;
    return start;
}

static enum dp_xdr_load_result build_snapshot(const struct dp_xdr_row *rows, size_t count,
                                              size_t bytes, struct xdr_snapshot **out)
{
    struct xdr_snapshot *snapshot = calloc(1U, sizeof(*snapshot));
    if (snapshot == NULL) {
        return DP_XDR_LOAD_NOMEM;
    }
    snapshot->count = count;
    snapshot->entries = calloc(count == 0U ? 1U : count, sizeof(*snapshot->entries));
    snapshot->text = malloc(bytes == 0U ? 1U : bytes);
    if (snapshot->entries == NULL || snapshot->text == NULL) {
        free_snapshot(snapshot);
        return DP_XDR_LOAD_NOMEM;
    }
    char *text = snapshot->text;
    for (size_t i = 0; i < count; i++) {
        const struct dp_xdr_row *row = &rows[i];
        struct xdr_entry *entry = &snapshot->entries[i];
        entry->kind = row->kind;
        if (row->kind == DP_XDR_APPLICATION) {
            entry->app = pack(&text, row->app);
        } else {
            entry->net = normalize(row->network);
        }
        entry->expires_ns = row->expires_ns;
        entry->value = row->kind == DP_XDR_INTERNAL_NET ? "" : pack(&text, row->value);
    }
    qsort(snapshot->entries, count, sizeof(*snapshot->entries), compare_entry);
    for (size_t i = 0; i < count; i++) {
        const struct xdr_entry *entry = &snapshot->entries[i];
        if (i != 0U && compare_entry(entry - 1, entry) == 0) {
            free_snapshot(snapshot);
            return DP_XDR_LOAD_INVALID;
        }
        if (entry->kind != DP_XDR_APPLICATION) {
            unsigned family = entry->net.version == 4U ? 0U : 1U;
            uint8_t *n = &snapshot->prefix_count[entry->kind][family];
            uint8_t *prefixes = snapshot->prefixes[entry->kind][family];
            if (*n == 0U || prefixes[*n - 1U] != entry->net.prefix) {
                prefixes[(*n)++] = entry->net.prefix;
            }
        }
    }
    *out = snapshot;
    return DP_XDR_LOAD_OK;
}

enum dp_xdr_load_result dp_xdr_tables_load(struct dp_xdr_tables *tables,
                                           const struct dp_xdr_row *rows, size_t count)
{
    if (tables == NULL || (rows == NULL && count != 0U)) {
        return DP_XDR_LOAD_INVALID;
    }
    if (tables->retired != NULL && !dp_rcu_can_reclaim(&tables->rcu, tables->retire_epoch)) {
        return DP_XDR_LOAD_BUSY;
    }
    size_t bytes = 0U;
    enum dp_xdr_load_result result =
        count > ROW_MAX ? DP_XDR_LOAD_LIMIT : validate_rows(rows, count, &bytes);
    if (result != DP_XDR_LOAD_OK) {
        if (result == DP_XDR_LOAD_LIMIT) {
            atomic_fetch_add_explicit(&tables->limit, 1U, memory_order_relaxed);
        }
        return result;
    }
    free_snapshot(tables->retired);
    tables->retired = NULL;
    struct xdr_snapshot *next = NULL;
    result = build_snapshot(rows, count, bytes, &next);
    if (result != DP_XDR_LOAD_OK) {
        return result;
    }
    tables->retired = atomic_exchange_explicit(&tables->active, next, memory_order_seq_cst);
    tables->retire_epoch = dp_rcu_advance_epoch(&tables->rcu);
    return DP_XDR_LOAD_OK;
}

uint64_t dp_xdr_tables_limit_count(const struct dp_xdr_tables *tables)
{
    return tables == NULL ? 0U : atomic_load_explicit(&tables->limit, memory_order_relaxed);
}

void dp_xdr_tables_destroy(struct dp_xdr_tables *tables)
{
    if (tables != NULL) {
        free_snapshot(atomic_load_explicit(&tables->active, memory_order_relaxed));
        free_snapshot(tables->retired);
        free(tables);
    }
}

const struct xdr_snapshot *xdr_tables_acquire(struct dp_xdr_tables *tables,
                                              struct dp_rcu_reader *reader, uint16_t slot)
{
    if (tables == NULL || !dp_rcu_read_lock(&tables->rcu, reader, slot)) {
        return NULL;
    }
    return atomic_load_explicit(&tables->active, memory_order_seq_cst);
}

const char *xdr_lookup_ip(const struct xdr_snapshot *snapshot, enum dp_xdr_table_kind kind,
                          const struct dp_xdr_network *address, uint64_t now)
{
    if (snapshot == NULL || !xdr_net_valid(address)) {
        return NULL;
    }
    unsigned family = address->version == 4U ? 0U : 1U;
    for (uint8_t i = 0; i < snapshot->prefix_count[kind][family]; i++) {
        struct xdr_entry key = {.kind = kind, .net = *address};
        key.net.prefix = snapshot->prefixes[kind][family][i];
        key.net = normalize(key.net);
        const struct xdr_entry *entry =
            bsearch(&key, snapshot->entries, snapshot->count, sizeof(key), compare_entry);
        if (entry != NULL && (kind != DP_XDR_ACCOUNT || now < entry->expires_ns)) {
            return entry->value;
        }
    }
    return NULL;
}

const char *xdr_lookup_app(const struct xdr_snapshot *snapshot, const char *app)
{
    if (snapshot == NULL || app == NULL) {
        return NULL;
    }
    struct xdr_entry key = {.kind = DP_XDR_APPLICATION, .app = app};
    const struct xdr_entry *entry =
        bsearch(&key, snapshot->entries, snapshot->count, sizeof(key), compare_entry);
    return entry == NULL ? NULL : entry->value;
}
