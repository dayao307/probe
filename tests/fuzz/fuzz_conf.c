#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>

#include "dp_conf.h"
#include "dp_eal.h"
#include "dp_lcore.h"

/* 配置文本属于外部输入：解析 → 校验 → EAL 参数与 lcore 规划都不得越界。 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct dp_conf conf;
    static struct dp_eal_args args;
    static struct dp_lcore_plan plan;
    struct dp_conf_error err;

    if (size > (size_t)DP_CONF_MAX_LINE * 8U) {
        return 0;
    }
    dp_conf_defaults(&conf);
    if (dp_conf_parse_buffer(&conf, (const char *)data, size, &err) == 0) {
        (void)dp_eal_build_args(&conf, "probe-dp", &args);
        (void)dp_lcore_plan_build(&conf, &plan, NULL, 0U);
    }
    return 0;
}
