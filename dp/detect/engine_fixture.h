#ifndef PROBE_DETECT_ENGINE_FIXTURE_H
#define PROBE_DETECT_ENGINE_FIXTURE_H

/* author : devin_ai */

#include "engine.h"

#include <string.h>

#define ENGINE_FIXTURE_RULES 4U

static inline struct engine_db *engine_fixture_build(struct rule **rules)
{
    static const char *const text[ENGINE_FIXTURE_RULES] = {
        "alert tcp any any -> any any (flow:to_server,established,no_stream; content:\"GET\"; "
        "flowbits:set,request; flowbits:noalert; sid:4;)",
        ("alert tcp any any -> any any (flowbits:isset,request; content:\"get \"; nocase; "
         "offset:0; depth:4; content:\"/sample-\"; distance:0; within:8; pcre:\"/[0-9]+/AR\"; "
         "threshold:type threshold,track by_src,count 1,seconds 60; sid:1; rev:2;)"),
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
