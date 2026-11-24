#ifndef PROBE_DP_LCORE_H
#define PROBE_DP_LCORE_H

/* T20 lcore 角色分配（纯计算，不依赖 EAL，便于单测）。 */

#include <stdint.h>

#include "dp_conf.h"

#define DP_LCORE_NO_QUEUE UINT16_MAX

enum dp_lcore_role {
    DP_LCORE_ROLE_MGMT = 0,
    DP_LCORE_ROLE_RTC_WORKER,
    DP_LCORE_ROLE_RX,
    DP_LCORE_ROLE_WORKER,
    DP_LCORE_ROLE_SESSION,
    DP_LCORE_ROLE_DETECT,
    DP_LCORE_ROLE_COUNT,
};

struct dp_lcore_slot {
    uint16_t lcore_id;
    uint16_t role_index;
    /* 本核轮询的 RX 队列号；同一队列号在实例内所有端口上都由本核轮询。 */
    uint16_t rx_queue;
    uint8_t role;
};

struct dp_lcore_plan {
    enum dp_sched_mode mode;
    uint16_t mgmt_lcore;
    uint16_t slot_count;
    uint16_t rx_queue_count;
    uint16_t role_counts[DP_LCORE_ROLE_COUNT];
    struct dp_lcore_slot slots[DP_CONF_MAX_LCORES];
};

const char *dp_lcore_role_name(enum dp_lcore_role role);
/* 按实现方案 3.2 节规则分配：主 lcore 为管理线程，其余按调度模式依次划分。 */
int dp_lcore_plan_build(const struct dp_conf *conf, struct dp_lcore_plan *plan, char *error,
                        uint32_t capacity);

#endif
