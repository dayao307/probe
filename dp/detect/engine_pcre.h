#ifndef PROBE_DETECT_ENGINE_PCRE_H
#define PROBE_DETECT_ENGINE_PCRE_H

/* author : devin_ai */

#include "rule.h"

struct engine_pcre;
struct engine_regex_scratch;

enum engine_regex_result {
    ENGINE_REGEX_MISS,
    ENGINE_REGEX_HIT,
    ENGINE_REGEX_LIMIT,
    ENGINE_REGEX_ERROR
};

/* 管理面编译 / Control-plane compilation. */
struct engine_pcre *mpm_pcre_compile(const uint8_t *pattern, size_t len, const uint8_t *flags,
                                     size_t flag_count, bool *relative, const char **reason);
void mpm_pcre_destroy(struct engine_pcre *regex);

/* 独占 JIT 工作区 / Exclusive JIT workspace. */
struct engine_regex_scratch *mpm_pcre_scratch_create(void);
void mpm_pcre_scratch_destroy(struct engine_regex_scratch *scratch);
enum engine_regex_result mpm_pcre_match(const struct engine_pcre *regex,
                                        struct engine_regex_scratch *scratch, const uint8_t *data,
                                        uint32_t len, uint32_t start, uint32_t *from, uint32_t *to,
                                        uint32_t *next);

#endif
