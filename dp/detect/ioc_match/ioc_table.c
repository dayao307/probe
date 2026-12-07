/* author : devin_ai */
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_lpm.h>
#include <rte_lpm6.h>
#include <rte_malloc.h>

#include "ioc_key.h"

#define IOC_PROBE_MAX 64U
#define IOC_IPV6_INDEX_MAX UINT32_C(0x001fffff)
#define IOC_TBL8_MAX (1U << 21)
#define IOC_KEY_HEADER 3U

struct ioc_slot {
    uint64_t hash;
    uint32_t offset;
    uint32_t id;
};

struct ioc_table {
    struct rte_lpm *ipv4;
    struct rte_lpm6 *ipv6;
    uint32_t *ipv6_ids;
    struct ioc_slot *slots;
    uint8_t *arena;
    uint32_t slot_mask;
    uint32_t default4;
    uint32_t default6;
    bool sealed;
    struct ioc_limits limits;
    uint32_t used_bytes;
    uint32_t used_text;
    uint32_t used4;
    uint32_t used6;
    uint64_t rejected;
    uint64_t memory_bytes;
} __rte_cache_aligned;

static uint64_t next_table_name;

static bool limits_valid(const struct ioc_limits *limits)
{
    return limits != NULL && limits->ipv4_rules <= IOC_ID_MAX &&
           limits->ipv6_rules <= IOC_IPV6_INDEX_MAX && limits->ipv4_tbl8 <= IOC_TBL8_MAX &&
           limits->ipv6_tbl8 <= IOC_TBL8_MAX && limits->text_rules <= IOC_ID_MAX &&
           (limits->ipv4_rules == 0U) == (limits->ipv4_tbl8 == 0U) &&
           (limits->ipv6_rules == 0U) == (limits->ipv6_tbl8 == 0U) &&
           (limits->text_rules == 0U) == (limits->text_bytes == 0U);
}

struct ioc_table *ioc_create(const struct ioc_limits *limits, int socket_id)
{
    if (!limits_valid(limits)) {
        return NULL;
    }
    struct ioc_table *table =
        rte_zmalloc_socket("ioc", sizeof(*table), RTE_CACHE_LINE_SIZE, socket_id);
    if (table == NULL) {
        return NULL;
    }
    table->limits = *limits;
    table->memory_bytes = sizeof(*table);
    const uint64_t serial = __atomic_fetch_add(&next_table_name, 1U, __ATOMIC_RELAXED);
    char name[24];
    if (limits->ipv4_rules != 0U) {
        struct rte_lpm_config cfg = {
            .max_rules = limits->ipv4_rules,
            .number_tbl8s = limits->ipv4_tbl8,
        };
        snprintf(name, sizeof(name), "ioc4_%016" PRIx64, serial);
        table->ipv4 = rte_lpm_create(name, socket_id, &cfg);
        if (table->ipv4 == NULL) {
            goto fail;
        }
        table->memory_bytes += (uint64_t)(1U << 24) * 4ULL +
                               (uint64_t)limits->ipv4_tbl8 * 256ULL * 4ULL +
                               (uint64_t)limits->ipv4_rules * 8ULL;
    }
    if (limits->ipv6_rules != 0U) {
        struct rte_lpm6_config cfg = {
            .max_rules = limits->ipv6_rules,
            .number_tbl8s = limits->ipv6_tbl8,
        };
        snprintf(name, sizeof(name), "ioc6_%016" PRIx64, serial);
        table->ipv6 = rte_lpm6_create(name, socket_id, &cfg);
        table->ipv6_ids =
            rte_malloc_socket("ioc_ipv6_ids", sizeof(*table->ipv6_ids) * (limits->ipv6_rules + 1U),
                              RTE_CACHE_LINE_SIZE, socket_id);
        if (table->ipv6 == NULL || table->ipv6_ids == NULL) {
            goto fail;
        }
        table->memory_bytes += (uint64_t)(1U << 24) * 4ULL +
                               (uint64_t)limits->ipv6_tbl8 * 256ULL * 4ULL +
                               (uint64_t)(limits->ipv6_rules + 1U) * sizeof(*table->ipv6_ids);
    }
    if (limits->text_rules != 0U) {
        const uint32_t count = rte_align32pow2(2U * limits->text_rules);
        table->slot_mask = count - 1U;
        table->slots = rte_zmalloc_socket("ioc_slots", sizeof(*table->slots) * (size_t)count,
                                          RTE_CACHE_LINE_SIZE, socket_id);
        table->arena =
            rte_malloc_socket("ioc_keys", limits->text_bytes, RTE_CACHE_LINE_SIZE, socket_id);
        if (table->slots == NULL || table->arena == NULL) {
            goto fail;
        }
        table->memory_bytes +=
            (uint64_t)count * sizeof(*table->slots) + (uint64_t)limits->text_bytes;
    }
    return table;

fail:
    ioc_destroy(table);
    return NULL;
}

void ioc_destroy(struct ioc_table *table)
{
    if (table != NULL) {
        rte_lpm_free(table->ipv4);
        rte_lpm6_free(table->ipv6);
        rte_free(table->ipv6_ids);
        rte_free(table->slots);
        rte_free(table->arena);
        rte_free(table);
    }
}

void ioc_seal(struct ioc_table *table)
{
    if (table != NULL) {
        table->sealed = true;
    }
}

bool ioc_is_sealed(const struct ioc_table *table) { return table != NULL && table->sealed; }

uint64_t ioc_rejected_capacity(const struct ioc_table *table)
{
    return table == NULL ? 0U : table->rejected;
}

void ioc_table_get_stats(const struct ioc_table *table, struct ioc_table_stats *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (table == NULL) {
        return;
    }
    out->ipv4_rules = table->used4;
    out->ipv6_rules = table->used6;
    out->text_rules = table->used_text;
    out->text_bytes = table->used_bytes;
    out->rejected = table->rejected;
    out->memory_bytes = table->memory_bytes;
}

static bool valid_ip(const struct ioc_key *key, uint8_t depth)
{
    return key->data != NULL && (key->kind == IOC_IPV4 ? key->length == 4U && depth <= 32U
                                                       : key->length == 16U && depth <= 128U);
}

static uint32_t ip4_host(const uint8_t *data)
{
    rte_be32_t wire;
    memcpy(&wire, data, sizeof(wire));
    return rte_be_to_cpu_32(wire);
}

static int add_ip(struct ioc_table *table, const struct ioc_key *key, uint8_t depth, uint32_t id)
{
    if (!valid_ip(key, depth)) {
        return -EINVAL;
    }
    const bool v4 = key->kind == IOC_IPV4;
    uint32_t *used = v4 ? &table->used4 : &table->used6;
    const uint32_t limit = v4 ? table->limits.ipv4_rules : table->limits.ipv6_rules;
    if (limit == 0U) {
        return -ENOSPC;
    }
    if (depth == 0U) {
        uint32_t *fallback = v4 ? &table->default4 : &table->default6;
        if (*fallback == 0U) {
            if (*used == limit) {
                return -ENOSPC;
            }
            ++*used;
        }
        *fallback = id;
        return 0;
    }
    uint32_t existing;
    int present;
    int rc;
    if (v4) {
        const uint32_t ip = ip4_host(key->data);
        present = rte_lpm_is_rule_present(table->ipv4, ip, depth, &existing);
        if (present < 0 || (present == 0 && *used == limit)) {
            return present < 0 ? present : -ENOSPC;
        }
        rc = rte_lpm_add(table->ipv4, ip, depth, id);
    } else {
        struct rte_ipv6_addr ip;
        memcpy(ip.a, key->data, sizeof(ip.a));
        present = rte_lpm6_is_rule_present(table->ipv6, &ip, depth, &existing);
        if (present < 0 || (present == 0 && *used == limit)) {
            return present < 0 ? present : -ENOSPC;
        }
        if (present == 1) {
            table->ipv6_ids[existing] = id;
            return 0;
        }
        const uint32_t index = *used + 1U;
        rc = rte_lpm6_add(table->ipv6, &ip, depth, index);
        if (rc == 0) {
            table->ipv6_ids[index] = id;
        }
    }
    if (rc == 0 && present == 0) {
        ++*used;
    }
    return rc;
}

static uint32_t match_ip(const struct ioc_table *table, const struct ioc_key *key)
{
    uint32_t id;
    if (key->kind == IOC_IPV4) {
        if (table->ipv4 != NULL && rte_lpm_lookup(table->ipv4, ip4_host(key->data), &id) == 0) {
            return id;
        }
        return table->default4;
    }
    if (table->ipv6 != NULL) {
        struct rte_ipv6_addr ip;
        memcpy(ip.a, key->data, sizeof(ip.a));
        if (rte_lpm6_lookup(table->ipv6, &ip, &id) == 0) {
            return table->ipv6_ids[id];
        }
    }
    return table->default6;
}

static uint32_t find_slot(const struct ioc_table *table, enum ioc_kind kind, const uint8_t *data,
                          uint16_t len, uint64_t hash)
{
    const uint32_t start = (uint32_t)hash & table->slot_mask;
    const uint32_t limit = RTE_MIN(IOC_PROBE_MAX, table->slot_mask + 1U);
    for (uint32_t i = 0U; i < limit; i++) {
        const uint32_t pos = (start + i) & table->slot_mask;
        const struct ioc_slot *slot = &table->slots[pos];
        if (slot->id == 0U) {
            return pos;
        }
        if (slot->hash == hash) {
            const uint8_t *key = table->arena + slot->offset;
            const uint16_t key_len = (uint16_t)((uint16_t)key[1] << 8U | key[2]);
            if (key[0] == (uint8_t)kind && key_len == len &&
                memcmp(key + IOC_KEY_HEADER, data, len) == 0) {
                return pos;
            }
        }
    }
    return UINT32_MAX;
}

static uint64_t kind_hash(enum ioc_kind kind, const uint8_t *data, uint16_t len)
{
    return ioc_xxh64(data, len) ^ ((uint64_t)kind * UINT64_C(0x9e3779b97f4a7c15));
}

static int add_text(struct ioc_table *table, const struct ioc_key *key, uint32_t id)
{
    struct ioc_normalized norm;
    if (!ioc_normalize(key, &norm)) {
        return -EINVAL;
    }
    if (table->slots == NULL) {
        return -ENOSPC;
    }
    const uint64_t hash = kind_hash(key->kind, norm.data, norm.length);
    const uint32_t pos = find_slot(table, key->kind, norm.data, norm.length, hash);
    if (pos == UINT32_MAX) {
        return -ENOSPC;
    }
    struct ioc_slot *slot = &table->slots[pos];
    if (slot->id == 0U) {
        const uint32_t size = IOC_KEY_HEADER + norm.length;
        if (table->used_text == table->limits.text_rules ||
            size > table->limits.text_bytes - table->used_bytes) {
            return -ENOSPC;
        }
        uint8_t *target = table->arena + table->used_bytes;
        target[0] = (uint8_t)key->kind;
        target[1] = (uint8_t)(norm.length >> 8U);
        target[2] = (uint8_t)norm.length;
        memcpy(target + IOC_KEY_HEADER, norm.data, norm.length);
        slot->offset = table->used_bytes;
        slot->hash = hash;
        table->used_bytes += size;
        table->used_text++;
    }
    slot->id = id;
    return 0;
}

int ioc_add(struct ioc_table *table, const struct ioc_key *key, uint8_t depth, uint32_t id)
{
    if (table == NULL || key == NULL || id == 0U || id > IOC_ID_MAX) {
        return -EINVAL;
    }
    if (table->sealed) {
        return -EPERM;
    }
    const bool ip = key->kind == IOC_IPV4 || key->kind == IOC_IPV6;
    const int rc =
        ip ? add_ip(table, key, depth, id) : (depth == 0U ? add_text(table, key, id) : -EINVAL);
    if (rc == -ENOSPC || rc == -ENOBUFS) {
        table->rejected++;
    }
    return rc;
}

static uint32_t match_text(const struct ioc_table *table, enum ioc_kind kind, const uint8_t *data,
                           uint16_t len)
{
    const uint64_t hash = kind_hash(kind, data, len);
    const uint32_t pos = find_slot(table, kind, data, len, hash);
    return pos == UINT32_MAX ? 0U : table->slots[pos].id;
}

uint32_t ioc_match(const struct ioc_table *table, const struct ioc_key *key, bool *invalid)
{
    bool bad = key == NULL;
    uint32_t id = 0U;
    if (ioc_is_sealed(table) && !bad) {
        if (key->kind == IOC_IPV4 || key->kind == IOC_IPV6) {
            bad = !valid_ip(key, 0U);
            id = bad ? 0U : match_ip(table, key);
        } else {
            struct ioc_normalized norm;
            bad = !ioc_normalize(key, &norm);
            if (!bad && table->slots != NULL) {
                id = match_text(table, key->kind, norm.data, norm.length);
                if (key->kind == IOC_DOMAIN) {
                    for (uint8_t n = norm.labels; n > 0U && id == 0U; n--) {
                        id =
                            match_text(table, IOC_DOMAIN_SUFFIX, norm.data, norm.label_end[n - 1U]);
                    }
                }
            }
        }
    }
    if (invalid != NULL) {
        *invalid = bad;
    }
    return id;
}
