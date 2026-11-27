#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <inttypes.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_errno.h>
#include <rte_malloc.h>

#define ACL_V4_NUM_FIELDS 8U
#define ACL_V6_NUM_FIELDS 14U

RTE_ACL_RULE_DEF(dp_acl_rule_v4, ACL_V4_NUM_FIELDS);
RTE_ACL_RULE_DEF(dp_acl_rule_v6, ACL_V6_NUM_FIELDS);

static _Atomic uint32_t g_acl_ctx_seq = 0U;

static void set_err(char *err, size_t cap, const char *fmt, ...)
{
    if (err == NULL || cap == 0U) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(err, cap, fmt, args);
    va_end(args);
}

static uint32_t be32_load(const uint8_t bytes[4])
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) |
           (uint32_t)bytes[3];
}

static uint32_t ipv6_seg_prefix(uint8_t total_prefix, uint32_t seg_idx)
{
    uint32_t start = seg_idx * 32U;
    if (total_prefix <= start) {
        return 0U;
    }
    uint32_t rem = (uint32_t)total_prefix - start;
    return rem >= 32U ? 32U : rem;
}

static const struct rte_acl_field_def k_acl_v4_defs[ACL_V4_NUM_FIELDS] = {
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint8_t),
     .field_index = 0U,
     .input_index = 0U,
     .offset = offsetof(struct dp_filter_acl_key_v4, proto)},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 1U,
     .input_index = 1U,
     .offset = offsetof(struct dp_filter_acl_key_v4, src_ip_be)},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 2U,
     .input_index = 2U,
     .offset = offsetof(struct dp_filter_acl_key_v4, dst_ip_be)},
    {.type = RTE_ACL_FIELD_TYPE_RANGE,
     .size = sizeof(uint16_t),
     .field_index = 3U,
     .input_index = 3U,
     .offset = offsetof(struct dp_filter_acl_key_v4, src_port_be)},
    {.type = RTE_ACL_FIELD_TYPE_RANGE,
     .size = sizeof(uint16_t),
     .field_index = 4U,
     .input_index = 3U,
     .offset = offsetof(struct dp_filter_acl_key_v4, dst_port_be)},
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint16_t),
     .field_index = 5U,
     .input_index = 4U,
     .offset = offsetof(struct dp_filter_acl_key_v4, vlan_id_be)},
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint8_t),
     .field_index = 6U,
     .input_index = 4U,
     .offset = offsetof(struct dp_filter_acl_key_v4, tcp_flags)},
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint8_t),
     .field_index = 7U,
     .input_index = 4U,
     .offset = offsetof(struct dp_filter_acl_key_v4, port_id_low)},
};

static const struct rte_acl_field_def k_acl_v6_defs[ACL_V6_NUM_FIELDS] = {
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint8_t),
     .field_index = 0U,
     .input_index = 0U,
     .offset = offsetof(struct dp_filter_acl_key_v6, proto)},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 1U,
     .input_index = 1U,
     .offset = offsetof(struct dp_filter_acl_key_v6, src_ip) + 0U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 2U,
     .input_index = 2U,
     .offset = offsetof(struct dp_filter_acl_key_v6, src_ip) + 4U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 3U,
     .input_index = 3U,
     .offset = offsetof(struct dp_filter_acl_key_v6, src_ip) + 8U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 4U,
     .input_index = 4U,
     .offset = offsetof(struct dp_filter_acl_key_v6, src_ip) + 12U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 5U,
     .input_index = 5U,
     .offset = offsetof(struct dp_filter_acl_key_v6, dst_ip) + 0U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 6U,
     .input_index = 6U,
     .offset = offsetof(struct dp_filter_acl_key_v6, dst_ip) + 4U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 7U,
     .input_index = 7U,
     .offset = offsetof(struct dp_filter_acl_key_v6, dst_ip) + 8U},
    {.type = RTE_ACL_FIELD_TYPE_MASK,
     .size = sizeof(uint32_t),
     .field_index = 8U,
     .input_index = 8U,
     .offset = offsetof(struct dp_filter_acl_key_v6, dst_ip) + 12U},
    {.type = RTE_ACL_FIELD_TYPE_RANGE,
     .size = sizeof(uint16_t),
     .field_index = 9U,
     .input_index = 9U,
     .offset = offsetof(struct dp_filter_acl_key_v6, src_port_be)},
    {.type = RTE_ACL_FIELD_TYPE_RANGE,
     .size = sizeof(uint16_t),
     .field_index = 10U,
     .input_index = 9U,
     .offset = offsetof(struct dp_filter_acl_key_v6, dst_port_be)},
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint16_t),
     .field_index = 11U,
     .input_index = 10U,
     .offset = offsetof(struct dp_filter_acl_key_v6, vlan_id_be)},
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint8_t),
     .field_index = 12U,
     .input_index = 10U,
     .offset = offsetof(struct dp_filter_acl_key_v6, tcp_flags)},
    {.type = RTE_ACL_FIELD_TYPE_BITMASK,
     .size = sizeof(uint8_t),
     .field_index = 13U,
     .input_index = 10U,
     .offset = offsetof(struct dp_filter_acl_key_v6, port_id_low)},
};

void dp_filter_rule_init(struct dp_filter_rule *rule)
{
    if (rule == NULL) {
        return;
    }
    memset(rule, 0, sizeof(*rule));
    rule->priority = RTE_ACL_MIN_PRIORITY;
    rule->action = DP_FILTER_ACT_DETECT;
    rule->ip_version = 4U;
    rule->src_port_min = 0U;
    rule->src_port_max = UINT16_MAX;
    rule->dst_port_min = 0U;
    rule->dst_port_max = UINT16_MAX;
}

bool dp_filter_rule_valid(const struct dp_filter_rule *rule)
{
    if (rule == NULL) {
        return false;
    }
    if (rule->priority < RTE_ACL_MIN_PRIORITY || rule->priority > RTE_ACL_MAX_PRIORITY) {
        return false;
    }
    if ((unsigned int)rule->action >= (unsigned int)DP_FILTER_ACT_COUNT) {
        return false;
    }
    if (rule->src_port_min > rule->src_port_max || rule->dst_port_min > rule->dst_port_max) {
        return false;
    }
    if (rule->vlan_id > 4095U || rule->vlan_mask > 4095U) {
        return false;
    }
    if (rule->tcp_flags_mask != 0U && rule->proto_mask != 0U &&
        (rule->proto & rule->proto_mask) != (IPPROTO_TCP & rule->proto_mask)) {
        return false;
    }
    if (rule->ip_version == 4U) {
        if (rule->addr.ipv4.src_prefix > 32U || rule->addr.ipv4.dst_prefix > 32U) {
            return false;
        }
    } else if (rule->ip_version == 6U) {
        if (rule->addr.ipv6.src_prefix > 128U || rule->addr.ipv6.dst_prefix > 128U) {
            return false;
        }
    } else {
        return false;
    }
    return true;
}

static bool rule_has_mac(const struct dp_filter_rule *rule)
{
    return rule->has_src_mac || rule->has_dst_mac;
}

static int cmp_mac_rule(const void *a, const void *b)
{
    const struct dp_filter_mac_rule *ra = (const struct dp_filter_mac_rule *)a;
    const struct dp_filter_mac_rule *rb = (const struct dp_filter_mac_rule *)b;
    if (ra->rule.priority != rb->rule.priority) {
        return ra->rule.priority > rb->rule.priority ? -1 : 1;
    }
    if (ra->order_idx != rb->order_idx) {
        return ra->order_idx < rb->order_idx ? -1 : 1;
    }
    return 0;
}

static struct dp_filter_mac_rule *build_mac_rules(const struct dp_filter_rule *rules,
                                                  uint32_t total_count, uint8_t ip_ver,
                                                  uint32_t mac_count, char *err, size_t err_cap)
{
    struct dp_filter_mac_rule *out = calloc(mac_count, sizeof(*out));
    if (out == NULL) {
        set_err(err, err_cap, "out of memory allocating MAC rule table");
        return NULL;
    }
    uint32_t idx = 0U;
    for (uint32_t i = 0U; i < total_count; ++i) {
        const struct dp_filter_rule *r = &rules[i];
        if (r->ip_version != ip_ver || !rule_has_mac(r)) {
            continue;
        }
        out[idx].rule = *r;
        if (out[idx].rule.tcp_flags_mask != 0U && out[idx].rule.proto_mask == 0U) {
            out[idx].rule.proto = IPPROTO_TCP;
            out[idx].rule.proto_mask = 0xFFU;
        }
        out[idx].order_idx = i;
        idx++;
    }
    qsort(out, mac_count, sizeof(*out), cmp_mac_rule);
    return out;
}

static void fill_acl_entry(struct dp_filter_acl_entry *dst, const struct dp_filter_rule *src,
                           uint32_t order_idx)
{
    memset(dst, 0, sizeof(*dst));
    dst->rule_id = src->rule_id;
    dst->priority = src->priority;
    dst->order_idx = order_idx;
    dst->action = (uint8_t)src->action;
}

struct acl_rule_ref {
    const struct dp_filter_rule *rule;
    uint32_t order_idx;
};

static int cmp_acl_rule_ref(const void *a, const void *b)
{
    const struct acl_rule_ref *ra = (const struct acl_rule_ref *)a;
    const struct acl_rule_ref *rb = (const struct acl_rule_ref *)b;
    if (ra->rule->priority != rb->rule->priority) {
        return ra->rule->priority > rb->rule->priority ? -1 : 1;
    }
    if (ra->order_idx != rb->order_idx) {
        return ra->order_idx < rb->order_idx ? -1 : 1;
    }
    return 0;
}

static struct rte_acl_ctx *build_acl_v4(const struct dp_filter_rule *rules, uint32_t total_count,
                                        uint32_t v4_count, uint64_t version, int socket_id,
                                        struct dp_filter_acl_entry **entries_out, char *err,
                                        size_t err_cap)
{
    struct dp_filter_acl_entry *entries = calloc(v4_count, sizeof(*entries));
    struct dp_acl_rule_v4 *acl_rules = calloc(v4_count, sizeof(*acl_rules));
    struct acl_rule_ref *refs = calloc(v4_count, sizeof(*refs));
    if (entries == NULL || acl_rules == NULL || refs == NULL) {
        free(entries);
        free(acl_rules);
        free(refs);
        set_err(err, err_cap, "out of memory allocating IPv4 ACL buffers");
        return NULL;
    }

    uint32_t seq = atomic_fetch_add_explicit(&g_acl_ctx_seq, 1U, memory_order_relaxed);
    char name[RTE_ACL_NAMESIZE];
    (void)snprintf(name, sizeof(name), "fv4_%" PRIx64 "_%x", version & UINT64_C(0xfffff), seq);

    struct rte_acl_param param = {
        .name = name,
        .socket_id = socket_id,
        .rule_size = RTE_ACL_RULE_SZ(ACL_V4_NUM_FIELDS),
        .max_rule_num = v4_count,
    };
    struct rte_acl_ctx *ctx = rte_acl_create(&param);
    if (ctx == NULL) {
        free(entries);
        free(acl_rules);
        free(refs);
        set_err(err, err_cap, "rte_acl_create(v4) failed: %s", rte_strerror(rte_errno));
        return NULL;
    }

    uint32_t ref_n = 0U;
    for (uint32_t i = 0U; i < total_count; ++i) {
        const struct dp_filter_rule *r = &rules[i];
        if (r->ip_version != 4U || rule_has_mac(r)) {
            continue;
        }
        refs[ref_n].rule = r;
        refs[ref_n].order_idx = i;
        ref_n++;
    }
    qsort(refs, ref_n, sizeof(*refs), cmp_acl_rule_ref);

    for (uint32_t idx = 0U; idx < ref_n; ++idx) {
        const struct dp_filter_rule *r = refs[idx].rule;
        fill_acl_entry(&entries[idx], r, refs[idx].order_idx);
        struct dp_acl_rule_v4 *ar = &acl_rules[idx];
        ar->data.category_mask = 1U;
        /* 按 (priority 降序, order_idx 升序) 赋予严格唯一内部优先级，保证同优先级按输入序确定命中。
         * / Assign strictly unique internal priority in (priority DESC, order_idx ASC) order so
         * equal-priority ties deterministically resolve to the earliest rule. */
        ar->data.priority = (int32_t)(ref_n - idx);
        ar->data.userdata = idx + 1U;

        uint8_t proto_val = (uint8_t)(r->proto & r->proto_mask);
        uint8_t proto_mask = r->proto_mask;
        if (r->tcp_flags_mask != 0U && proto_mask == 0U) {
            proto_val = IPPROTO_TCP;
            proto_mask = 0xFFU;
        }
        ar->field[0].value.u8 = proto_val;
        ar->field[0].mask_range.u8 = proto_mask;

        ar->field[1].value.u32 = r->addr.ipv4.src_ip;
        ar->field[1].mask_range.u32 = r->addr.ipv4.src_prefix;

        ar->field[2].value.u32 = r->addr.ipv4.dst_ip;
        ar->field[2].mask_range.u32 = r->addr.ipv4.dst_prefix;

        ar->field[3].value.u16 = r->src_port_min;
        ar->field[3].mask_range.u16 = r->src_port_max;

        ar->field[4].value.u16 = r->dst_port_min;
        ar->field[4].mask_range.u16 = r->dst_port_max;

        if (r->vlan_mask != 0U) {
            ar->field[5].value.u16 =
                (uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | (r->vlan_id & r->vlan_mask));
            ar->field[5].mask_range.u16 = (uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | r->vlan_mask);
        } else {
            ar->field[5].value.u16 = 0U;
            ar->field[5].mask_range.u16 = 0U;
        }

        ar->field[6].value.u8 = (uint8_t)(r->tcp_flags & r->tcp_flags_mask);
        ar->field[6].mask_range.u8 = r->tcp_flags_mask;

        ar->field[7].value.u8 = (uint8_t)(r->port_id & r->port_mask);
        ar->field[7].mask_range.u8 = r->port_mask;
    }
    free(refs);

    int rc = rte_acl_add_rules(ctx, (const struct rte_acl_rule *)acl_rules, v4_count);
    free(acl_rules);
    if (rc != 0) {
        rte_acl_free(ctx);
        free(entries);
        set_err(err, err_cap, "rte_acl_add_rules(v4) failed: %d", rc);
        return NULL;
    }

    struct rte_acl_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.num_categories = 1U;
    cfg.num_fields = ACL_V4_NUM_FIELDS;
    memcpy(cfg.defs, k_acl_v4_defs, sizeof(k_acl_v4_defs));
    rc = rte_acl_build(ctx, &cfg);
    if (rc != 0) {
        rte_acl_free(ctx);
        free(entries);
        set_err(err, err_cap, "rte_acl_build(v4) failed: %d", rc);
        return NULL;
    }

    *entries_out = entries;
    return ctx;
}

static struct rte_acl_ctx *build_acl_v6(const struct dp_filter_rule *rules, uint32_t total_count,
                                        uint32_t v6_count, uint64_t version, int socket_id,
                                        struct dp_filter_acl_entry **entries_out, char *err,
                                        size_t err_cap)
{
    struct dp_filter_acl_entry *entries = calloc(v6_count, sizeof(*entries));
    struct dp_acl_rule_v6 *acl_rules = calloc(v6_count, sizeof(*acl_rules));
    struct acl_rule_ref *refs = calloc(v6_count, sizeof(*refs));
    if (entries == NULL || acl_rules == NULL || refs == NULL) {
        free(entries);
        free(acl_rules);
        free(refs);
        set_err(err, err_cap, "out of memory allocating IPv6 ACL buffers");
        return NULL;
    }

    uint32_t seq = atomic_fetch_add_explicit(&g_acl_ctx_seq, 1U, memory_order_relaxed);
    char name[RTE_ACL_NAMESIZE];
    (void)snprintf(name, sizeof(name), "fv6_%" PRIx64 "_%x", version & UINT64_C(0xfffff), seq);

    struct rte_acl_param param = {
        .name = name,
        .socket_id = socket_id,
        .rule_size = RTE_ACL_RULE_SZ(ACL_V6_NUM_FIELDS),
        .max_rule_num = v6_count,
    };
    struct rte_acl_ctx *ctx = rte_acl_create(&param);
    if (ctx == NULL) {
        free(entries);
        free(acl_rules);
        free(refs);
        set_err(err, err_cap, "rte_acl_create(v6) failed: %s", rte_strerror(rte_errno));
        return NULL;
    }

    uint32_t ref_n = 0U;
    for (uint32_t i = 0U; i < total_count; ++i) {
        const struct dp_filter_rule *r = &rules[i];
        if (r->ip_version != 6U || rule_has_mac(r)) {
            continue;
        }
        refs[ref_n].rule = r;
        refs[ref_n].order_idx = i;
        ref_n++;
    }
    qsort(refs, ref_n, sizeof(*refs), cmp_acl_rule_ref);

    for (uint32_t idx = 0U; idx < ref_n; ++idx) {
        const struct dp_filter_rule *r = refs[idx].rule;
        fill_acl_entry(&entries[idx], r, refs[idx].order_idx);
        struct dp_acl_rule_v6 *ar = &acl_rules[idx];
        ar->data.category_mask = 1U;
        ar->data.priority = (int32_t)(ref_n - idx);
        ar->data.userdata = idx + 1U;

        uint8_t proto_val = (uint8_t)(r->proto & r->proto_mask);
        uint8_t proto_mask = r->proto_mask;
        if (r->tcp_flags_mask != 0U && proto_mask == 0U) {
            proto_val = IPPROTO_TCP;
            proto_mask = 0xFFU;
        }
        ar->field[0].value.u8 = proto_val;
        ar->field[0].mask_range.u8 = proto_mask;

        for (uint32_t s = 0U; s < 4U; ++s) {
            ar->field[1U + s].value.u32 = be32_load(&r->addr.ipv6.src_ip[s * 4U]);
            ar->field[1U + s].mask_range.u32 = ipv6_seg_prefix(r->addr.ipv6.src_prefix, s);
            ar->field[5U + s].value.u32 = be32_load(&r->addr.ipv6.dst_ip[s * 4U]);
            ar->field[5U + s].mask_range.u32 = ipv6_seg_prefix(r->addr.ipv6.dst_prefix, s);
        }

        ar->field[9].value.u16 = r->src_port_min;
        ar->field[9].mask_range.u16 = r->src_port_max;

        ar->field[10].value.u16 = r->dst_port_min;
        ar->field[10].mask_range.u16 = r->dst_port_max;

        if (r->vlan_mask != 0U) {
            ar->field[11].value.u16 =
                (uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | (r->vlan_id & r->vlan_mask));
            ar->field[11].mask_range.u16 = (uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | r->vlan_mask);
        } else {
            ar->field[11].value.u16 = 0U;
            ar->field[11].mask_range.u16 = 0U;
        }

        ar->field[12].value.u8 = (uint8_t)(r->tcp_flags & r->tcp_flags_mask);
        ar->field[12].mask_range.u8 = r->tcp_flags_mask;

        ar->field[13].value.u8 = (uint8_t)(r->port_id & r->port_mask);
        ar->field[13].mask_range.u8 = r->port_mask;
    }
    free(refs);

    int rc = rte_acl_add_rules(ctx, (const struct rte_acl_rule *)acl_rules, v6_count);
    free(acl_rules);
    if (rc != 0) {
        rte_acl_free(ctx);
        free(entries);
        set_err(err, err_cap, "rte_acl_add_rules(v6) failed: %d", rc);
        return NULL;
    }

    struct rte_acl_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.num_categories = 1U;
    cfg.num_fields = ACL_V6_NUM_FIELDS;
    memcpy(cfg.defs, k_acl_v6_defs, sizeof(k_acl_v6_defs));
    rc = rte_acl_build(ctx, &cfg);
    if (rc != 0) {
        rte_acl_free(ctx);
        free(entries);
        set_err(err, err_cap, "rte_acl_build(v6) failed: %d", rc);
        return NULL;
    }

    *entries_out = entries;
    return ctx;
}

struct dp_filter_ruleset *dp_filter_ruleset_build(const struct dp_filter_ruleset_spec *spec,
                                                  uint64_t version, char *err, size_t err_cap)
{
    if (spec == NULL) {
        set_err(err, err_cap, "ruleset spec is NULL");
        return NULL;
    }
    if ((unsigned int)spec->default_action >= (unsigned int)DP_FILTER_ACT_COUNT) {
        set_err(err, err_cap, "invalid default action: %u", (unsigned int)spec->default_action);
        return NULL;
    }
    if (spec->acl_rule_count > DP_FILTER_MAX_ACL_RULES ||
        spec->bpf_rule_count > DP_FILTER_MAX_BPF_RULES) {
        set_err(err, err_cap, "rule count exceeds limit (acl=%u bpf=%u)", spec->acl_rule_count,
                spec->bpf_rule_count);
        return NULL;
    }
    if (spec->acl_rule_count > 0U && spec->acl_rules == NULL) {
        set_err(err, err_cap, "acl_rules is NULL with non-zero count");
        return NULL;
    }
    if (spec->bpf_rule_count > 0U && spec->bpf_rules == NULL) {
        set_err(err, err_cap, "bpf_rules is NULL with non-zero count");
        return NULL;
    }

    uint32_t v4_count = 0U;
    uint32_t v6_count = 0U;
    uint32_t v4_mac_count = 0U;
    uint32_t v6_mac_count = 0U;
    for (uint32_t i = 0U; i < spec->acl_rule_count; ++i) {
        if (!dp_filter_rule_valid(&spec->acl_rules[i])) {
            set_err(err, err_cap, "invalid ACL rule at index %u (id=%u)", i,
                    spec->acl_rules[i].rule_id);
            return NULL;
        }
        if (spec->acl_rules[i].ip_version == 4U) {
            if (rule_has_mac(&spec->acl_rules[i])) {
                v4_mac_count++;
            } else {
                v4_count++;
            }
        } else {
            if (rule_has_mac(&spec->acl_rules[i])) {
                v6_mac_count++;
            } else {
                v6_count++;
            }
        }
    }

    struct dp_filter_ruleset *rs = calloc(1U, sizeof(*rs));
    if (rs == NULL) {
        set_err(err, err_cap, "out of memory allocating ruleset");
        return NULL;
    }
    rs->version = version;
    rs->default_action = spec->default_action;
    rs->elephant_bytes_threshold = spec->elephant_bytes_threshold;

    int socket_id = spec->socket_id < 0 ? SOCKET_ID_ANY : spec->socket_id;
    if (v4_count > 0U) {
        rs->acl_v4 = build_acl_v4(spec->acl_rules, spec->acl_rule_count, v4_count, version,
                                  socket_id, &rs->v4_entries, err, err_cap);
        if (rs->acl_v4 == NULL) {
            dp_filter_ruleset_destroy(rs);
            return NULL;
        }
        rs->v4_count = v4_count;
    }
    if (v6_count > 0U) {
        rs->acl_v6 = build_acl_v6(spec->acl_rules, spec->acl_rule_count, v6_count, version,
                                  socket_id, &rs->v6_entries, err, err_cap);
        if (rs->acl_v6 == NULL) {
            dp_filter_ruleset_destroy(rs);
            return NULL;
        }
        rs->v6_count = v6_count;
    }
    if (v4_mac_count > 0U) {
        rs->v4_mac_rules =
            build_mac_rules(spec->acl_rules, spec->acl_rule_count, 4U, v4_mac_count, err, err_cap);
        if (rs->v4_mac_rules == NULL) {
            dp_filter_ruleset_destroy(rs);
            return NULL;
        }
        rs->v4_mac_count = v4_mac_count;
    }
    if (v6_mac_count > 0U) {
        rs->v6_mac_rules =
            build_mac_rules(spec->acl_rules, spec->acl_rule_count, 6U, v6_mac_count, err, err_cap);
        if (rs->v6_mac_rules == NULL) {
            dp_filter_ruleset_destroy(rs);
            return NULL;
        }
        rs->v6_mac_count = v6_mac_count;
    }

    for (uint32_t i = 0U; i < spec->bpf_rule_count; ++i) {
        struct dp_filter_bpf_bytecode bc;
        memset(&bc, 0, sizeof(bc));
        if (!dp_filter_bpf_compile(&spec->bpf_rules[i], &bc, err, err_cap)) {
            dp_filter_ruleset_destroy(rs);
            return NULL;
        }
        bool loaded = dp_filter_bpf_load(&bc, &rs->bpf_progs[rs->bpf_count], err, err_cap);
        dp_filter_bpf_bytecode_free(&bc);
        if (!loaded) {
            dp_filter_ruleset_destroy(rs);
            return NULL;
        }
        rs->bpf_count++;
    }

    return rs;
}

void dp_filter_ruleset_destroy(struct dp_filter_ruleset *ruleset)
{
    if (ruleset == NULL) {
        return;
    }
    if (ruleset->acl_v4 != NULL) {
        rte_acl_free(ruleset->acl_v4);
    }
    if (ruleset->acl_v6 != NULL) {
        rte_acl_free(ruleset->acl_v6);
    }
    free(ruleset->v4_entries);
    free(ruleset->v6_entries);
    free(ruleset->v4_mac_rules);
    free(ruleset->v6_mac_rules);
    for (uint32_t i = 0U; i < ruleset->bpf_count; ++i) {
        dp_filter_bpf_unload(&ruleset->bpf_progs[i]);
    }
    free(ruleset);
}
