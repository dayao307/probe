/* author : devin_ai */

#include "engine_internal.h"

#include <stdlib.h>

_Static_assert(ENGINE_BUFFER_COUNT <= MPM_GROUP_MAX_BUFFERS && ENGINE_BUFFER_COUNT <= 64U,
               "detection buffers exceed bitset or MPM capacity");

#define ENGINE_MAX_LITERAL_BYTES (32U * 1024U * 1024U)
#define ENGINE_MAX_FALLBACK 1024U

static bool is_position(enum rule_keyword kind)
{
    return kind == RULE_KW_OFFSET || kind == RULE_KW_DEPTH || kind == RULE_KW_DISTANCE ||
           kind == RULE_KW_WITHIN;
}

static bool set_position(struct engine_term *t, const struct rule_option *opt)
{
    const int32_t n = opt->data.position.number;
    if (opt->data.position.variable.length != 0 || (n < 0 && opt->kind != RULE_KW_DISTANCE))
        return false;

    switch (opt->kind) {
    case RULE_KW_OFFSET:
        t->offset = n;
        t->positions |= ENGINE_OFFSET;
        break;
    case RULE_KW_DEPTH:
        t->depth = n;
        t->positions |= ENGINE_DEPTH;
        break;
    case RULE_KW_DISTANCE:
        t->distance = n;
        t->positions |= ENGINE_DISTANCE;
        t->relative = true;
        break;
    case RULE_KW_WITHIN:
        t->within = n;
        t->positions |= ENGINE_WITHIN;
        t->relative = true;
        break;
    default:
        return false;
    }
    return true;
}

static bool compile_literal(struct engine_term *t)
{
    if (t->length == 1)
        return true;
    t->prefix = calloc(t->length, sizeof(*t->prefix));
    if (t->prefix == NULL)
        return false;
    uint16_t matched = 0;
    for (uint16_t i = 1; i < t->length; i++) {
        const uint8_t c = t->nocase ? engine_fold(t->bytes[i]) : t->bytes[i];
        while (matched > 0 && c != (t->nocase ? engine_fold(t->bytes[matched]) : t->bytes[matched]))
            matched = t->prefix[matched - 1U];
        if (c == (t->nocase ? engine_fold(t->bytes[matched]) : t->bytes[matched]))
            matched++;
        t->prefix[i] = matched;
    }
    return true;
}

static bool compile_program(struct engine_db *db, struct engine_program *p, const struct rule *r,
                            size_t *literal_bytes, struct engine_error *error)
{
    if (!engine_compile_conditions(db, p, r, error))
        return false;
    p->rule = r;
    uint8_t by_option[RULE_MAX_OPTIONS];
    uint8_t previous[ENGINE_BUFFER_COUNT];
    uint8_t unmatched_buffer = ENGINE_NO_TERM;
    for (uint32_t i = 0; i < ENGINE_BUFFER_COUNT; i++)
        previous[i] = ENGINE_NO_TERM;
    for (uint8_t i = 0; i < r->option_count; i++) {
        by_option[i] = ENGINE_NO_TERM;
        const struct rule_option *opt = &r->options[i];
        if (opt->kind == RULE_KW_BUFFER) {
            if (unmatched_buffer != ENGINE_NO_TERM)
                break;
            unmatched_buffer = i;
        } else if (opt->kind == RULE_KW_CONTENT || opt->kind == RULE_KW_PCRE) {
            by_option[i] = p->count++;
            const enum rule_buffer buffer =
                opt->kind == RULE_KW_CONTENT ? opt->data.content.buffer : opt->data.pcre.buffer;
            if (unmatched_buffer != ENGINE_NO_TERM &&
                buffer == r->options[unmatched_buffer].data.buffer)
                unmatched_buffer = ENGINE_NO_TERM;
        }
    }
    if (unmatched_buffer != ENGINE_NO_TERM) {
        error->option = unmatched_buffer;
        error->reason = "sticky buffer requires a content or PCRE matcher";
        return false;
    }
    if (p->count == 0)
        return true;
    if (p->count > ENGINE_MAX_TERMS - db->term_count) {
        error->reason = "content and PCRE term limit exceeded";
        return false;
    }
    db->term_count += p->count;

    p->terms = calloc(p->count, sizeof(*p->terms));
    if (p->terms == NULL) {
        error->reason = "out of memory";
        return false;
    }
    for (uint8_t i = 0; i < r->option_count; i++) {
        const struct rule_option *opt = &r->options[i];
        error->option = i;
        if (by_option[i] != ENGINE_NO_TERM) {
            struct engine_term *t = &p->terms[by_option[i]];
            t->option = i;
            uint32_t buffer;
            if (opt->kind == RULE_KW_CONTENT) {
                const struct rule_span span = opt->data.content.bytes;
                if (span.length == 0 || span.length > RULE_MAX_VALUE ||
                    (uint32_t)span.offset + span.length > RULE_MAX_BYTES ||
                    span.length > ENGINE_MAX_LITERAL_BYTES - *literal_bytes) {
                    error->reason = "invalid content span or literal byte limit exceeded";
                    return false;
                }
                *literal_bytes += span.length;
                t->bytes = r->bytes + span.offset;
                t->length = span.length;
                t->negated = opt->data.content.negated;
                buffer = (uint32_t)opt->data.content.buffer;
            } else {
                const struct rule_span pat = opt->data.pcre.pattern, flags = opt->data.pcre.flags;
                if (db->regex_count >= ENGINE_MAX_REGEX || pat.length == 0 ||
                    pat.length > RULE_MAX_VALUE ||
                    (uint32_t)pat.offset + pat.length > RULE_MAX_BYTES ||
                    (uint32_t)flags.offset + flags.length > RULE_MAX_BYTES) {
                    error->reason = "invalid PCRE span or regex limit exceeded";
                    return false;
                }
                t->regex =
                    mpm_pcre_compile(r->bytes + pat.offset, pat.length, r->bytes + flags.offset,
                                     flags.length, &t->relative, &error->reason);
                if (t->regex == NULL)
                    return false;
                db->regex_count++;
                t->negated = opt->data.pcre.negated;
                buffer = (uint32_t)opt->data.pcre.buffer;
            }
            if (buffer >= ENGINE_BUFFER_COUNT) {
                error->reason = "invalid rule buffer";
                return false;
            }
            t->buffer = (uint8_t)buffer;
            p->buffers |= UINT64_C(1) << buffer;
        } else if (is_position(opt->kind) || opt->kind == RULE_KW_NOCASE) {
            if (opt->target >= i || r->options[opt->target].kind != RULE_KW_CONTENT) {
                error->reason = "invalid content modifier target";
                return false;
            }
            struct engine_term *t = &p->terms[by_option[opt->target]];
            if (opt->kind == RULE_KW_NOCASE)
                t->nocase = true;
            else if (!set_position(t, opt)) {
                error->reason = "unsupported content position";
                return false;
            }
        }
    }

    for (uint8_t i = 0; i < p->count; i++) {
        struct engine_term *t = &p->terms[i];
        error->option = t->option;
        t->previous = previous[t->buffer];
        if (t->relative) {
            if (t->previous == ENGINE_NO_TERM ||
                (t->positions & (ENGINE_OFFSET | ENGINE_DEPTH)) != 0) {
                error->reason =
                    "relative term requires a previous positive term in the same buffer";
                return false;
            }
            p->terms[t->previous].retry = true;
        }
        if (!t->negated)
            previous[t->buffer] = i;
        if (t->regex == NULL && !compile_literal(t)) {
            error->reason = "out of memory";
            return false;
        }
    }
    return true;
}

struct engine_db *engine_compile(const struct rule *const *rules, size_t count,
                                 struct engine_error *error)
{
    struct engine_error local;
    if (error == NULL)
        error = &local;
    *error = (struct engine_error){0, UINT8_MAX, NULL};
    if (rules == NULL || count == 0 || count > ENGINE_MAX_RULES) {
        error->reason = "invalid rule count";
        return NULL;
    }
    struct engine_db *db = calloc(1, sizeof(*db));
    struct mpm_pattern_spec *specs = calloc(count, sizeof(*specs));
    if (db == NULL || specs == NULL) {
        error->reason = "out of memory";
        goto fail;
    }
    db->programs = calloc(count, sizeof(*db->programs));
    db->fallback = calloc(ENGINE_MAX_FALLBACK, sizeof(*db->fallback));
    if (db->programs == NULL || db->fallback == NULL) {
        error->reason = "out of memory";
        goto fail;
    }
    db->count = (uint32_t)count;
    size_t pattern_count = 0, literal_bytes = 0;
    for (uint32_t i = 0; i < db->count; i++) {
        const struct rule *r = rules[i];
        error->rule_index = i;
        error->option = UINT8_MAX;
        if (r == NULL || r->option_count > RULE_MAX_OPTIONS) {
            error->reason = "invalid rule object";
            goto fail;
        }
        if (r->has_unsupported || r->tier == RULE_T3)
            continue;
        if (!compile_program(db, &db->programs[i], r, &literal_bytes, error))
            goto fail;
        if (mpm_rule_fast_pattern(r, &specs[pattern_count])) {
            specs[pattern_count].id = i;
            specs[pattern_count].flags &= (uint16_t)~MPM_PAT_F_SOM_LEFTMOST;
            specs[pattern_count++].flags |= MPM_PAT_F_SINGLEMATCH;
        } else {
            if (db->fallback_count == ENGINE_MAX_FALLBACK) {
                error->reason = "rules without a fast pattern exceed the fallback limit";
                goto fail;
            }
            db->fallback[db->fallback_count++] = i;
        }
    }
    if (pattern_count != 0 &&
        mpm_group_compile(specs, pattern_count, MPM_MODE_BLOCK, &db->mpm, NULL) != MPM_OK) {
        *error = (struct engine_error){SIZE_MAX, UINT8_MAX, "MPM database compilation failed"};
        goto fail;
    }
    free(specs);
    *error = (struct engine_error){0, UINT8_MAX, NULL};
    return db;

fail:
    free(specs);
    engine_db_destroy(db);
    return NULL;
}

void engine_db_destroy(struct engine_db *db)
{
    if (db == NULL)
        return;
    for (uint32_t i = 0; i < db->count; i++) {
        struct engine_program *p = &db->programs[i];
        if (p->terms != NULL) {
            for (uint8_t j = 0; j < p->count; j++) {
                free(p->terms[j].prefix);
                mpm_pcre_destroy(p->terms[j].regex);
            }
        }
        free(p->bit_ops);
        free(p->terms);
    }
    free(db->programs);
    free(db->fallback);
    mpm_group_destroy(db->mpm);
    free(db);
}
