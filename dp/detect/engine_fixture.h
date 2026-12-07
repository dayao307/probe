#ifndef PROBE_DETECT_ENGINE_FIXTURE_H
#define PROBE_DETECT_ENGINE_FIXTURE_H

/* author : devin_ai */

#include "engine.h"

#include <string.h>

#define ENGINE_FIXTURE_RULES 3U

static inline struct engine_db *engine_fixture_build(struct rule **rules)
{
    static const char *const text[ENGINE_FIXTURE_RULES] = {
        ("alert tcp any any -> any any (content:\"get \"; nocase; offset:0; depth:4; "
         "content:\"/sample-\"; distance:0; within:8; pcre:\"/[0-9]+/AR\"; sid:1;)"),
        "alert tcp any any -> any any (pcre:\"/^host: example[.]test\\r$/im\"; sid:2;)",
        "alert tcp any any -> any any (content:\"GET\"; content:\"not-found\"; sid:3;)",
    };
    const struct rule *refs[ENGINE_FIXTURE_RULES];
    for (size_t i = 0; i < ENGINE_FIXTURE_RULES; i++) {
        if (rule_parse((const uint8_t *)text[i], strlen(text[i]), &rules[i], NULL) != RULE_OK)
            return NULL;
        refs[i] = rules[i];
    }
    return engine_compile(refs, ENGINE_FIXTURE_RULES, NULL);
}

static inline void engine_fixture_free(struct rule **rules)
{
    for (size_t i = 0; i < ENGINE_FIXTURE_RULES; i++)
        rule_free(rules[i]);
}

#endif
