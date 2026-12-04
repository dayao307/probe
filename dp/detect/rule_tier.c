/* author : devin_ai */

#include "rule_internal.h"

#include <string.h>

static bool text_is(const struct rule *rule, struct rule_span span, const char *text)
{
    if (span.length != strlen(text))
        return false;
    for (size_t i = 0; i < span.length; i++) {
        uint8_t c = rule->bytes[span.offset + i];
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
        if (c != (uint8_t)text[i])
            return false;
    }
    return true;
}

static enum rule_tier class_tier(const struct rule *rule, struct rule_span name)
{
    static const char *const classes[][8] = {
        {"trojan-activity", "domain-c2", "command-and-control", "exploit-kit", "targeted-activity",
         "shellcode-detect", "attempted-admin", "successful-admin"},
        {"web-application-attack", "web-application-activity", "network-scan", "attempted-recon",
         "successful-recon-limited", "successful-recon-largescale", "default-login-attempt",
         "suspicious-login"},
        {"policy-violation", "not-suspicious", "misc-activity", "protocol-command-decode",
         "tcp-connection", "icmp-event"},
    };
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        for (size_t j = 0; j < sizeof(classes[i]) / sizeof(classes[i][0]); j++) {
            if (classes[i][j] != NULL && text_is(rule, name, classes[i][j]))
                return (enum rule_tier)(i + RULE_T1);
        }
    }
    return 0;
}

static enum rule_tier metadata_tier(const struct rule *rule, struct rule_span value)
{
    if (text_is(rule, value, "t1"))
        return RULE_T1;
    if (text_is(rule, value, "t2"))
        return RULE_T2;
    if (text_is(rule, value, "t3"))
        return RULE_T3;
    return 0;
}

enum rule_tier rule_recommend_tier(const struct rule *rule)
{
    if (rule->has_unsupported)
        return RULE_T3;

    enum rule_tier explicit_tier = 0;
    bool high_severity = false;
    for (size_t i = 0; i < rule->metadata_count; i++) {
        const struct rule_pair pair = rule->metadata[i];
        if (text_is(rule, pair.key, "tier")) {
            const enum rule_tier tier = metadata_tier(rule, pair.value);
            if (tier != 0)
                explicit_tier = tier;
        } else if (text_is(rule, pair.key, "signature_severity")) {
            high_severity |=
                text_is(rule, pair.value, "critical") || text_is(rule, pair.value, "major");
        }
    }
    if (explicit_tier != 0)
        return explicit_tier;
    if (high_severity)
        return RULE_T1;

    enum rule_tier recommendation = 0;
    for (size_t i = 0; i < rule->option_count; i++) {
        const struct rule_option *opt = &rule->options[i];
        if (opt->kind == RULE_KW_CLASSTYPE) {
            const enum rule_tier tier = class_tier(rule, opt->data.text);
            if (tier != 0 && (recommendation == 0 || tier < recommendation))
                recommendation = tier;
        }
    }
    return recommendation != 0 ? recommendation : RULE_T1;
}
