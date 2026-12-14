#ifndef PROBE_DETECT_ENGINE_INTERNAL_H
#define PROBE_DETECT_ENGINE_INTERNAL_H

/* author : devin_ai */

#include <stdatomic.h>

#include "engine.h"
#include "engine_pcre.h"
#include "mpm_engine.h"

#define ENGINE_NO_TERM UINT8_MAX
#define ENGINE_MAX_TERMS 262144U
#define ENGINE_MAX_REGEX 4096U
#define ENGINE_MAX_BITS 256U
#define ENGINE_BIT_WORDS (ENGINE_MAX_BITS / 64U)
#define ENGINE_MAX_BIT_TESTS 16384U
#define ENGINE_FLOW_SLOTS 4096U
#define ENGINE_THRESHOLD_BUCKETS 4096U
#define ENGINE_THRESHOLD_WAYS 4U

struct engine_bit_op {
    uint64_t mask[ENGINE_BIT_WORDS];
    enum rule_flowbit_op op;
    bool any;
};

struct engine_bit_name {
    const uint8_t *bytes;
    uint8_t length;
};

struct engine_flow_bits {
    uint64_t value[ENGINE_BIT_WORDS];
    struct engine_flow_bits *next;
};

struct engine_threshold_key {
    uint8_t src[16], dst[16], ip_version;
};

struct engine_threshold_entry {
    struct engine_threshold_key key;
    uint64_t start_ns, duration_ns;
    uint32_t rule_id;
    _Atomic uint32_t count;
};

struct engine_threshold_table {
    bool hugepages;
    struct engine_threshold_entry buckets[ENGINE_THRESHOLD_BUCKETS][ENGINE_THRESHOLD_WAYS];
};

struct engine_state {
    struct engine_flow_bits *free_bits;
    struct engine_flow_bits *flow_bits;
    struct engine_threshold_table *threshold;
};

enum engine_pos {
    ENGINE_OFFSET = 1U << 0,
    ENGINE_DEPTH = 1U << 1,
    ENGINE_DISTANCE = 1U << 2,
    ENGINE_WITHIN = 1U << 3,
};

struct engine_term {
    const uint8_t *bytes;
    uint16_t *prefix;
    struct engine_pcre *regex;
    int32_t offset, depth, distance, within;
    uint16_t length;
    uint8_t positions, buffer, option, previous;
    bool nocase, negated, relative, retry;
};

struct engine_program {
    const struct rule *rule;
    struct engine_term *terms;
    const struct rule_option *threshold;
    struct engine_bit_op *bit_ops;
    struct rule_span msg, classtype;
    uint64_t buffers;
    uint32_t flow_flags;
    uint16_t protocol;
    uint8_t count, bit_count, tcp_flags;
    bool noalert, has_tcp_flags;
};

struct engine_db {
    struct mpm_group_db *mpm;
    struct engine_program *programs;
    uint32_t *fallback;
    uint32_t count, fallback_count, regex_count, term_count;
    struct engine_bit_name names[ENGINE_MAX_BITS];
    uint32_t name_count, bit_ops;
    bool has_threshold, has_tcp_flags;
};

bool engine_compile_conditions(struct engine_db *db, struct engine_program *p, const struct rule *r,
                               struct engine_error *error);
bool engine_header_flow(const struct engine_program *p, const struct pkt_meta *meta,
                        const struct engine_context *context);
bool engine_bits_test(const struct engine_program *p, const struct dp_flow *flow);
bool engine_bits_apply(struct engine_state *state, const struct engine_program *p,
                       struct dp_flow *flow);
void engine_bits_release(struct engine_state *state, struct dp_flow *flow);
bool engine_threshold_allow(struct engine_threshold_table *table, const struct engine_program *p,
                            uint32_t rule_id, const struct pkt_meta *meta,
                            const struct engine_context *context, struct engine_stats *stats);

static inline uint8_t engine_fold(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

#endif
