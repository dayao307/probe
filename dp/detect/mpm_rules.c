/* author : devin_ai */

#define _POSIX_C_SOURCE 200809L

#include "mpm_internal.h"
#include "rule_file.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 规则文本收集上下文：fast_pattern 字节复制到独立arena / Collected fast patterns */
struct mpm_rules_collect {
    struct mpm_pattern_spec *specs;
    size_t count;
    size_t capacity;
    uint8_t *arena;
    size_t arena_len;
    size_t arena_cap;
    struct mpm_rules_stats *stats;
    bool nomem;
    bool limit;
};

static uint64_t mono_ns(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool collect_reserve(struct mpm_rules_collect *c, uint32_t bytes)
{
    if (c->count == c->capacity) {
        size_t cap = c->capacity == 0U ? 1024U : c->capacity * 2U;
        struct mpm_pattern_spec *n;
        if (cap > MPM_GROUP_MAX_PATTERNS) {
            cap = MPM_GROUP_MAX_PATTERNS;
        }
        if (cap <= c->count) {
            c->limit = true;
            return false;
        }
        n = realloc(c->specs, cap * sizeof(*n));
        if (n == NULL) {
            c->nomem = true;
            return false;
        }
        c->specs = n;
        c->capacity = cap;
    }
    if (c->arena_len + bytes > c->arena_cap) {
        size_t cap = c->arena_cap == 0U ? 65536U : c->arena_cap;
        uint8_t *n;
        while (cap < c->arena_len + bytes) {
            cap *= 2U;
        }
        n = realloc(c->arena, cap);
        if (n == NULL) {
            c->nomem = true;
            return false;
        }
        c->arena = n;
        c->arena_cap = cap;
    }
    return true;
}

static void collect_record(const struct rule_record *rec, void *context)
{
    struct mpm_rules_collect *c = (struct mpm_rules_collect *)context;
    struct mpm_pattern_spec spec;

    c->stats->records++;
    if (rec->status != RULE_OK || rec->rule == NULL) {
        c->stats->rejected++;
        return;
    }
    c->stats->parsed++;
    if (rec->rule->has_unsupported) {
        c->stats->unsupported++;
        return;
    }
    if (!mpm_rule_fast_pattern(rec->rule, &spec)) {
        c->stats->no_fast_pattern++;
        return;
    }
    if (c->nomem || c->limit || !collect_reserve(c, spec.length)) {
        return;
    }
    /* 规则对象仅在回调内有效，模式字节以 arena 偏移暂存，编译前再换成指针 */
    memcpy(c->arena + c->arena_len, spec.bytes, spec.length);
    spec.bytes = (const uint8_t *)(uintptr_t)c->arena_len;
    c->arena_len += spec.length;
    c->specs[c->count++] = spec;
}

enum mpm_status mpm_rules_compile_text(const uint8_t *text, size_t len, const uint8_t *buffer_modes,
                                       size_t buffer_modes_len, enum mpm_mode default_mode,
                                       struct mpm_group_db **out_db, struct mpm_rules_stats *stats,
                                       struct mpm_compile_error *err)
{
    struct mpm_rules_stats local_stats;
    struct mpm_rules_collect c;
    struct rule_file *file;
    enum mpm_status st;
    uint64_t t0;
    size_t i;

    if (out_db != NULL) {
        *out_db = NULL;
    }
    if (stats == NULL) {
        stats = &local_stats;
    }
    memset(stats, 0, sizeof(*stats));
    if (out_db == NULL || (text == NULL && len != 0U)) {
        mpm_set_error(err, 0U, -1, "invalid arguments to mpm_rules_compile_text");
        return MPM_ERR_ARGUMENT;
    }
    file = calloc(1U, sizeof(*file));
    if (file == NULL) {
        mpm_set_error(err, 0U, -1, "out of memory allocating rule file reader");
        return MPM_ERR_COMPILE;
    }
    memset(&c, 0, sizeof(c));
    c.stats = stats;
    stats->input_bytes = len;

    t0 = mono_ns();
    if (len != 0U) {
        rule_file_feed(file, text, len, collect_record, &c);
    }
    rule_file_finish(file, collect_record, &c);
    stats->parse_ns = mono_ns() - t0;
    free(file);

    if (c.nomem) {
        free(c.specs);
        free(c.arena);
        mpm_set_error(err, 0U, -1, "out of memory collecting fast patterns");
        return MPM_ERR_COMPILE;
    }
    if (c.limit) {
        free(c.specs);
        free(c.arena);
        mpm_set_error(err, 0U, -1, "fast pattern count exceeds MPM_GROUP_MAX_PATTERNS");
        return MPM_ERR_LIMIT;
    }
    if (c.count == 0U) {
        free(c.specs);
        free(c.arena);
        mpm_set_error(err, 0U, -1, "no compilable fast_pattern found in rules");
        return MPM_ERR_ARGUMENT;
    }
    for (i = 0U; i < c.count; i++) {
        c.specs[i].bytes = c.arena + (size_t)(uintptr_t)c.specs[i].bytes;
    }
    stats->patterns = c.count;

    t0 = mono_ns();
    st = mpm_group_compile_ex(c.specs, c.count, buffer_modes, buffer_modes_len, default_mode,
                              out_db, err);
    stats->compile_ns = mono_ns() - t0;
    free(c.specs);
    free(c.arena);
    return st;
}
