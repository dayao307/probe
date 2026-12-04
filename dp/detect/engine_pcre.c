/* author : devin_ai */

#include "engine_pcre.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <stdlib.h>

#define ENGINE_JIT_STACK_BYTES (64U * 1024U)
#define ENGINE_REGEX_MATCH_LIMIT 10000U

struct engine_pcre {
    pcre2_code *code;
    bool anchored;
};

struct engine_regex_scratch {
    pcre2_match_context *context;
    pcre2_match_data *data;
    pcre2_jit_stack *stack;
};

struct engine_pcre *mpm_pcre_compile(const uint8_t *pattern, size_t len, const uint8_t *flags,
                                     size_t flag_count, bool *relative, const char **reason)
{
    uint32_t opts = PCRE2_NEVER_UTF;
    *relative = false;
    for (size_t i = 0; i < flag_count; i++) {
        switch (flags[i]) {
        case 'i':
            opts |= PCRE2_CASELESS;
            break;
        case 's':
            opts |= PCRE2_DOTALL;
            break;
        case 'm':
            opts |= PCRE2_MULTILINE;
            break;
        case 'x':
            opts |= PCRE2_EXTENDED;
            break;
        case 'A':
            opts |= PCRE2_ANCHORED;
            break;
        case 'E':
            opts |= PCRE2_DOLLAR_ENDONLY;
            break;
        case 'G':
            opts |= PCRE2_UNGREEDY;
            break;
        case 'R':
            *relative = true;
            break;
        default:
            *reason = "unsupported PCRE flag";
            return NULL;
        }
    }
    int error;
    PCRE2_SIZE offset, jit_size = 0;
    pcre2_code *code = pcre2_compile(pattern, len, opts, &error, &offset, NULL);
    if (code == NULL) {
        *reason = "invalid PCRE pattern";
        return NULL;
    }

    if (pcre2_jit_compile(code, PCRE2_JIT_COMPLETE) != 0 ||
        pcre2_pattern_info(code, PCRE2_INFO_JITSIZE, &jit_size) != 0 || jit_size == 0) {
        *reason = "PCRE JIT compilation failed";
        pcre2_code_free(code);
        return NULL;
    }
    struct engine_pcre *regex = malloc(sizeof(*regex));
    if (regex == NULL) {
        *reason = "out of memory";
        pcre2_code_free(code);
        return NULL;
    }
    regex->code = code;
    regex->anchored = (opts & PCRE2_ANCHORED) != 0;
    return regex;
}

void mpm_pcre_destroy(struct engine_pcre *regex)
{
    if (regex != NULL) {
        pcre2_code_free(regex->code);
        free(regex);
    }
}

struct engine_regex_scratch *mpm_pcre_scratch_create(void)
{
    struct engine_regex_scratch *scratch = calloc(1, sizeof(*scratch));
    if (scratch == NULL)
        return NULL;

    scratch->context = pcre2_match_context_create(NULL);
    scratch->data = pcre2_match_data_create(1, NULL);
    scratch->stack = pcre2_jit_stack_create(ENGINE_JIT_STACK_BYTES, ENGINE_JIT_STACK_BYTES, NULL);
    if (scratch->context == NULL || scratch->data == NULL || scratch->stack == NULL) {
        mpm_pcre_scratch_destroy(scratch);
        return NULL;
    }
    pcre2_set_match_limit(scratch->context, ENGINE_REGEX_MATCH_LIMIT);
    pcre2_jit_stack_assign(scratch->context, NULL, scratch->stack);
    return scratch;
}

void mpm_pcre_scratch_destroy(struct engine_regex_scratch *scratch)
{
    if (scratch != NULL) {
        pcre2_match_data_free(scratch->data);
        pcre2_match_context_free(scratch->context);
        pcre2_jit_stack_free(scratch->stack);
        free(scratch);
    }
}

enum engine_regex_result mpm_pcre_match(const struct engine_pcre *regex,
                                        struct engine_regex_scratch *scratch, const uint8_t *data,
                                        uint32_t len, uint32_t start, uint32_t *from, uint32_t *to,
                                        uint32_t *next)
{
    const int rc =
        pcre2_jit_match(regex->code, data, len, start, 0, scratch->data, scratch->context);
    if (rc == PCRE2_ERROR_NOMATCH)
        return ENGINE_REGEX_MISS;
    if (rc == PCRE2_ERROR_MATCHLIMIT || rc == PCRE2_ERROR_JIT_STACKLIMIT)
        return ENGINE_REGEX_LIMIT;
    if (rc < 0)
        return ENGINE_REGEX_ERROR;
    const PCRE2_SIZE *range = pcre2_get_ovector_pointer(scratch->data);
    const PCRE2_SIZE match_start = pcre2_get_startchar(scratch->data);
    if (match_start < start || match_start > range[0] || range[0] > range[1] || range[1] > len)
        return ENGINE_REGEX_ERROR;
    *from = (uint32_t)range[0];
    *to = (uint32_t)range[1];
    *next = regex->anchored ? len + 1U : (uint32_t)match_start + 1U;
    return ENGINE_REGEX_HIT;
}
