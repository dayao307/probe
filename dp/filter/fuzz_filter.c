#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "filter.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 65536U) {
        return 0;
    }

    struct dp_filter_rule acl_buf[64];
    struct dp_filter_bpf_rule bpf_buf[DP_FILTER_MAX_BPF_RULES];
    struct dp_filter_parsed_rules parsed;
    dp_filter_parsed_rules_init(&parsed, acl_buf, 64U, bpf_buf, DP_FILTER_MAX_BPF_RULES);

    char err[128];
    if (dp_filter_parse_text((const char *)data, size, &parsed, err, sizeof(err))) {
        for (uint32_t i = 0U; i < parsed.acl_count; ++i) {
            (void)dp_filter_rule_valid(&parsed.acl_rules[i]);
        }
    }

    /* 同时对负载不均衡监测做边界模糊。 / Also fuzz imbalance monitor boundaries. */
    if (size >= sizeof(uint64_t) * 2U) {
        uint16_t cores = (uint16_t)(size / sizeof(uint64_t));
        if (cores > DP_FILTER_MAX_CORES) {
            cores = DP_FILTER_MAX_CORES;
        }
        uint64_t loads[DP_FILTER_MAX_CORES];
        memcpy(loads, data, cores * sizeof(uint64_t));
        struct dp_filter_imbalance_report rep;
        (void)dp_filter_imbalance_check(loads, cores, DP_FILTER_IMBALANCE_DEFAULT_PCT, &rep);
    }

    return 0;
}
