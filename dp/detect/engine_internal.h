#ifndef PROBE_DETECT_ENGINE_INTERNAL_H
#define PROBE_DETECT_ENGINE_INTERNAL_H

/* author : devin_ai */

#include "engine.h"
#include "engine_pcre.h"
#include "mpm_engine.h"

#define ENGINE_NO_TERM UINT8_MAX
#define ENGINE_MAX_TERMS 262144U
#define ENGINE_MAX_REGEX 4096U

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
    uint32_t buffers;
    uint8_t count;
};

struct engine_db {
    struct mpm_group_db *mpm;
    struct engine_program *programs;
    uint32_t *fallback;
    uint32_t count, fallback_count, regex_count, term_count;
};

static inline uint8_t engine_fold(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

#endif
