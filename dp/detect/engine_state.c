/* author : devin_ai */

#include "engine_internal.h"
#include "../proto/http/http.h"
#include "flow.h"
#include "pkt_meta.h"

#include <netinet/in.h>
#include <rte_byteorder.h>
#include <stdlib.h>
#include <string.h>

#define ENGINE_IP_PROTOCOL 256U
#define ENGINE_HTTP_PROTOCOL 257U

static bool compile_header(struct engine_program *p, const struct rule *r)
{
    static const struct {
        const char *name;
        uint16_t id;
    } protocols[] = {
        {"ip", ENGINE_IP_PROTOCOL},     {"tcp", IPPROTO_TCP},       {"udp", IPPROTO_UDP},
        {"icmp", IPPROTO_ICMP},         {"icmpv6", IPPROTO_ICMPV6}, {"sctp", IPPROTO_SCTP},
        {"http", ENGINE_HTTP_PROTOCOL},
    };
    const struct rule_expression *const expressions[] = {
        &r->src_addr,
        &r->dst_addr,
        &r->src_port,
        &r->dst_port,
    };
    for (size_t i = 0; i < RTE_DIM(expressions); i++) {
        for (uint8_t j = 0; j < expressions[i]->count; j++) {
            if (expressions[i]->terms[j].kind == RULE_VARIABLE)
                return false;
        }
    }
    for (size_t i = 0; i < RTE_DIM(protocols); i++) {
        size_t j = 0;
        while (j < r->protocol.length && protocols[i].name[j] != '\0' &&
               engine_fold(r->bytes[r->protocol.offset + j]) == (uint8_t)protocols[i].name[j])
            j++;
        if (j == r->protocol.length && protocols[i].name[j] == '\0') {
            p->protocol = protocols[i].id;
            return true;
        }
    }
    return false;
}

static bool blank(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static bool compile_bit_op(struct engine_db *db, struct engine_bit_op *op, const struct rule *r,
                           const struct rule_option *opt)
{
    const struct rule_span span = opt->data.flowbits.names;
    const uint8_t *name = r->bytes + span.offset, *end = name + span.length;
    op->op = opt->data.flowbits.operation;
    while (name < end) {
        const uint8_t *next = name;
        while (next < end && *next != '&' && *next != '|')
            next++;
        op->any |= next < end && *next == '|';
        const uint8_t *last = next;
        while (name < last && blank(*name))
            name++;
        while (last > name && blank(last[-1]))
            last--;
        const size_t length = (size_t)(last - name);
        uint32_t id = 0;
        while (id < db->name_count &&
               (db->names[id].length != length || memcmp(db->names[id].bytes, name, length) != 0))
            id++;
        if (id == ENGINE_MAX_BITS)
            return false;
        if (id == db->name_count) {
            db->names[id] = (struct engine_bit_name){name, (uint8_t)length};
            db->name_count++;
        }
        op->mask[id / 64U] |= UINT64_C(1) << (id % 64U);
        name = next < end ? next + 1 : end;
    }
    return true;
}

bool engine_compile_conditions(struct engine_db *db, struct engine_program *p, const struct rule *r,
                               struct engine_error *error)
{
    if (!compile_header(p, r)) {
        error->reason = "unsupported rule header protocol or unresolved variable";
        return false;
    }
    for (uint8_t i = 0; i < r->option_count; i++) {
        const struct rule_option *opt = &r->options[i];
        error->option = i;
        switch (opt->kind) {
        case RULE_KW_FLOW:
            if (p->flow_flags != 0) {
                error->reason = "duplicate flow option";
                return false;
            }
            p->flow_flags = opt->data.number;
            break;
        case RULE_KW_FLOWBITS:
            if (opt->data.flowbits.operation == RULE_FLOWBIT_NOALERT)
                p->noalert = true;
            else
                p->bit_count++;
            break;
        case RULE_KW_THRESHOLD:
            if (p->threshold != NULL) {
                error->reason = "duplicate threshold option";
                return false;
            }
            p->threshold = opt;
            db->has_threshold = true;
            break;
        case RULE_KW_FLAGS:
            if (p->protocol != IPPROTO_TCP || p->has_tcp_flags || opt->data.number > UINT8_MAX) {
                error->reason = "invalid or duplicate TCP flags option";
                return false;
            }
            p->tcp_flags = (uint8_t)opt->data.number;
            p->has_tcp_flags = db->has_tcp_flags = true;
            break;
        case RULE_KW_MSG:
            p->msg = opt->data.text;
            break;
        case RULE_KW_CLASSTYPE:
            p->classtype = opt->data.text;
            break;
        default:
            break;
        }
    }
    if (p->bit_count == 0)
        return true;
    if (p->bit_count > ENGINE_MAX_BIT_TESTS - db->bit_ops) {
        error->reason = "flowbit operation limit exceeded";
        return false;
    }
    p->bit_ops = calloc(p->bit_count, sizeof(*p->bit_ops));
    if (p->bit_ops == NULL) {
        error->reason = "out of memory";
        return false;
    }
    db->bit_ops += p->bit_count;
    for (uint8_t i = 0, index = 0; i < r->option_count; i++) {
        const struct rule_option *opt = &r->options[i];
        if (opt->kind != RULE_KW_FLOWBITS || opt->data.flowbits.operation == RULE_FLOWBIT_NOALERT)
            continue;
        if (!compile_bit_op(db, &p->bit_ops[index++], r, opt)) {
            error->option = i;
            error->reason = "flowbit name limit exceeded";
            return false;
        }
    }
    return true;
}

static const uint8_t *address(const struct pkt_flow_key *key, bool src)
{
    if (key->ip_version == 4)
        return (const uint8_t *)(src ? &key->address.ipv4.src : &key->address.ipv4.dst);
    return src ? key->address.ipv6.src : key->address.ipv6.dst;
}

static bool prefix_match(const uint8_t *a, const uint8_t *b, uint8_t bits)
{
    const uint8_t bytes = bits / 8U, remaining = bits % 8U;
    return memcmp(a, b, bytes) == 0 &&
           (remaining == 0 || ((a[bytes] ^ b[bytes]) >> (8U - remaining)) == 0);
}

static bool header_term(const struct rule_term *term, const struct pkt_flow_key *key, bool src)
{
    switch (term->kind) {
    case RULE_ANY:
        return true;
    case RULE_IPV4:
    case RULE_IPV6:
        return key->ip_version == (term->kind == RULE_IPV4 ? 4 : 6) &&
               prefix_match(address(key, src), term->data.address.bytes, term->data.address.prefix);
    case RULE_PORT: {
        if (key->l4_proto != IPPROTO_TCP && key->l4_proto != IPPROTO_UDP &&
            key->l4_proto != IPPROTO_SCTP)
            return false;
        uint16_t port = rte_be_to_cpu_16(src ? key->src_port : key->dst_port);
        return port >= term->data.port.first && port <= term->data.port.last;
    }
    default:
        return false;
    }
}

static bool expression_list_match(const struct rule_expression *expr,
                                  const struct pkt_flow_key *key, bool src, bool fragment)
{
    struct {
        uint8_t end;
        bool negated, positive, allowed, denied;
    } stack[RULE_MAX_LIST_DEPTH + 1U] = {{.end = expr->count}};
    uint8_t depth = 0;
    for (uint8_t i = 0;;) {
        bool matched, negated;
        if (i == stack[depth].end) {
            matched = !stack[depth].denied && (!stack[depth].positive || stack[depth].allowed);
            if (depth == 0)
                return matched;
            negated = stack[depth--].negated;
        } else {
            const struct rule_term *term = &expr->terms[i++];
            if (term->kind == RULE_LIST) {
                depth++;
                stack[depth].end = term->next;
                stack[depth].negated = term->negated;
                stack[depth].positive = stack[depth].allowed = stack[depth].denied = false;
                continue;
            }
            if (fragment && term->kind == RULE_PORT)
                return false;
            matched = header_term(term, key, src);
            negated = term->negated;
        }
        if (negated)
            stack[depth].denied |= matched;
        else {
            stack[depth].positive = true;
            stack[depth].allowed |= matched;
        }
    }
}

static bool expression_match(const struct rule_expression *expr, const struct pkt_flow_key *key,
                             bool src, bool fragment)
{
    const struct rule_term *term = &expr->terms[0];
    if (expr->count != 1 || term->kind == RULE_LIST)
        return expression_list_match(expr, key, src, fragment);
    if (fragment && term->kind == RULE_PORT)
        return false;
    return header_term(term, key, src) != term->negated;
}

static bool endpoints_match(const struct rule *r, const struct pkt_meta *meta, bool forward)
{
    const struct pkt_flow_key *key = &meta->key;
    const bool fragment = (meta->flags & PKT_META_F_FRAGMENT) != 0;
    return expression_match(&r->src_addr, key, forward, false) &&
           expression_match(&r->dst_addr, key, !forward, false) &&
           expression_match(&r->src_port, key, forward, fragment) &&
           expression_match(&r->dst_port, key, !forward, fragment);
}

bool engine_header_flow(const struct engine_program *p, const struct pkt_meta *meta,
                        const struct engine_context *context)
{
    const uint32_t flow = p->flow_flags, flags = context == NULL ? 0 : context->flags;
    const bool protocol_matches =
        p->protocol == ENGINE_HTTP_PROTOCOL
            ? meta->app_proto_id == HTTP_APP_PROTO_ID
            : (p->protocol == ENGINE_IP_PROTOCOL || p->protocol == meta->key.l4_proto);
    if ((meta->key.ip_version != 4 && meta->key.ip_version != 6) || !protocol_matches ||
        (p->has_tcp_flags &&
         ((flags & (ENGINE_TCP_FLAGS_KNOWN | ENGINE_STREAM)) != ENGINE_TCP_FLAGS_KNOWN ||
          context->tcp_flags != p->tcp_flags)) ||
        ((flow & RULE_FLOW_TO_SERVER) != 0 &&
         (meta->flow == NULL || meta->direction != PKT_DIR_C2S)) ||
        ((flow & RULE_FLOW_TO_CLIENT) != 0 &&
         (meta->flow == NULL || meta->direction != PKT_DIR_S2C)) ||
        ((flow & RULE_FLOW_ESTABLISHED) != 0 &&
         (flags & (ENGINE_STATE_KNOWN | ENGINE_ESTABLISHED)) !=
             (ENGINE_STATE_KNOWN | ENGINE_ESTABLISHED)) ||
        ((flow & RULE_FLOW_NOT_ESTABLISHED) != 0 &&
         (flags & (ENGINE_STATE_KNOWN | ENGINE_ESTABLISHED)) != ENGINE_STATE_KNOWN) ||
        ((flow & RULE_FLOW_ONLY_STREAM) != 0 && (flags & ENGINE_STREAM) == 0) ||
        ((flow & RULE_FLOW_NO_STREAM) != 0 && (flags & ENGINE_STREAM) != 0) ||
        ((flow & RULE_FLOW_ONLY_FRAG) != 0 && (meta->flags & PKT_META_F_FRAGMENT) == 0) ||
        ((flow & RULE_FLOW_NO_FRAG) != 0 && (meta->flags & PKT_META_F_FRAGMENT) != 0))
        return false;
    return endpoints_match(p->rule, meta, true) ||
           (p->rule->direction == RULE_BIDIRECTIONAL && endpoints_match(p->rule, meta, false));
}

bool engine_bits_test(const struct engine_program *p, const struct dp_flow *flow)
{
    if (p->bit_count == 0)
        return true;
    if (flow == NULL)
        return false;
    const struct engine_flow_bits *bits = flow->cl3.flowbits_handle;
    for (uint8_t i = 0; i < p->bit_count; i++) {
        const struct engine_bit_op *op = &p->bit_ops[i];
        if (op->op != RULE_FLOWBIT_ISSET && op->op != RULE_FLOWBIT_ISNOTSET)
            continue;
        bool any = false, all = true;
        for (size_t word = 0; word < ENGINE_BIT_WORDS; word++) {
            uint64_t value = bits == NULL ? 0 : bits->value[word];
            if (op->op == RULE_FLOWBIT_ISNOTSET)
                value = ~value;
            any |= (value & op->mask[word]) != 0;
            all &= (value & op->mask[word]) == op->mask[word];
        }
        if (!(op->any ? any : all))
            return false;
    }
    return true;
}

bool engine_bits_apply(struct engine_state *state, const struct engine_program *p,
                       struct dp_flow *flow)
{
    if (p->bit_count == 0)
        return true;
    struct engine_flow_bits *bits = flow->cl3.flowbits_handle;
    for (uint8_t i = 0; i < p->bit_count; i++) {
        const struct engine_bit_op *op = &p->bit_ops[i];
        if (op->op == RULE_FLOWBIT_ISSET || op->op == RULE_FLOWBIT_ISNOTSET)
            continue;
        if (bits == NULL) {
            if (op->op == RULE_FLOWBIT_UNSET)
                continue;
            bits = state->free_bits;
            if (bits == NULL)
                return false;
            state->free_bits = bits->next;
            memset(bits->value, 0, sizeof(bits->value));
            flow->cl3.flowbits_handle = bits;
        }
        for (size_t word = 0; word < ENGINE_BIT_WORDS; word++) {
            if (op->op == RULE_FLOWBIT_SET)
                bits->value[word] |= op->mask[word];
            else if (op->op == RULE_FLOWBIT_UNSET)
                bits->value[word] &= ~op->mask[word];
            else
                bits->value[word] ^= op->mask[word];
        }
    }
    return true;
}

void engine_bits_release(struct engine_state *state, struct dp_flow *flow)
{
    if (flow == NULL || flow->cl3.flowbits_handle == NULL)
        return;
    struct engine_flow_bits *bits = flow->cl3.flowbits_handle;
    flow->cl3.flowbits_handle = NULL;
    bits->next = state->free_bits;
    state->free_bits = bits;
}

static bool threshold_key(struct engine_threshold_key *key, enum rule_threshold_track track,
                          const struct pkt_flow_key *packet)
{
    if (track == RULE_TRACK_RULE)
        return true;
    if (packet->ip_version != 4 && packet->ip_version != 6)
        return false;
    key->ip_version = packet->ip_version;
    const size_t length = packet->ip_version == 4 ? 4U : 16U;
    const uint8_t *src = address(packet, true), *dst = address(packet, false);
    if (track == RULE_TRACK_BOTH && memcmp(src, dst, length) > 0) {
        const uint8_t *tmp = src;
        src = dst;
        dst = tmp;
    }
    if (track != RULE_TRACK_DST)
        memcpy(key->src, src, length);
    if (track != RULE_TRACK_SRC)
        memcpy(key->dst, dst, length);
    return true;
}

bool engine_threshold_commit(struct engine_threshold_table *table, const struct engine_db *db,
                             uint32_t rule_index, const struct pkt_meta *meta,
                             const struct engine_context *context, struct engine_stats *stats)
{
    if (db == NULL || rule_index >= db->count || meta == NULL || stats == NULL) {
        return false;
    }
    return engine_threshold_allow(table, &db->programs[rule_index], rule_index, meta, context,
                                  stats);
}

bool engine_threshold_allow(struct engine_threshold_table *table, const struct engine_program *p,
                            uint32_t rule_id, const struct pkt_meta *meta,
                            const struct engine_context *context, struct engine_stats *stats)
{
    if (p->threshold == NULL)
        return true;
    struct engine_threshold_key key = {0};
    const struct rule_option *opt = p->threshold;
    if (table == NULL || context == NULL || (context->flags & ENGINE_TIME_KNOWN) == 0 ||
        !threshold_key(&key, opt->data.threshold.track, &meta->key)) {
        stats->threshold_limits++;
        return false;
    }
    const uint64_t now = context->time_ns;
    uint32_t hash = (UINT32_C(2166136261) ^ rule_id) * UINT32_C(16777619);
    const uint8_t *bytes = (const uint8_t *)&key;
    for (size_t i = 0; i < sizeof(key); i++)
        hash = (hash ^ bytes[i]) * UINT32_C(16777619);
    hash ^= hash >> 16;
    struct engine_threshold_entry *bucket = table->buckets[hash % ENGINE_THRESHOLD_BUCKETS];
    struct engine_threshold_entry *same = NULL, *available = NULL;
    for (size_t i = 0; i < ENGINE_THRESHOLD_WAYS; i++) {
        struct engine_threshold_entry *entry = &bucket[i];
        if (entry->rule_id == rule_id + 1U && memcmp(&entry->key, &key, sizeof(key)) == 0) {
            same = entry;
            break;
        }
        if (available == NULL &&
            (entry->rule_id == 0 ||
             (now >= entry->start_ns && now - entry->start_ns >= entry->duration_ns)))
            available = entry;
    }
    if (same == NULL) {
        if (available == NULL) {
            stats->threshold_limits++;
            return false;
        }
        same = available;
        same->key = key;
        same->start_ns = now;
        same->duration_ns = (uint64_t)opt->data.threshold.seconds * UINT64_C(1000000000);
        same->rule_id = rule_id + 1U;
        atomic_store_explicit(&same->count, 0U, memory_order_release);
    } else if (now >= same->start_ns && now - same->start_ns >= same->duration_ns) {
        same->start_ns = now;
        atomic_store_explicit(&same->count, 0U, memory_order_release);
    }
    const uint32_t target = opt->data.threshold.count;
    const uint32_t count = atomic_load_explicit(&same->count, memory_order_acquire);
    if (count >= target)
        return false;
    const uint32_t updated =
        opt->data.threshold.mode == RULE_THRESHOLD_THRESHOLD && count + 1U == target ? 0U
                                                                                     : count + 1U;
    atomic_store_explicit(&same->count, updated, memory_order_release);
    if (opt->data.threshold.mode == RULE_THRESHOLD_LIMIT)
        return true;
    return count + 1U == target;
}
