#include "dp_lcore.h"

#include <stdio.h>
#include <string.h>

const char *dp_lcore_role_name(enum dp_lcore_role role)
{
    static const char *const names[DP_LCORE_ROLE_COUNT] = {
        "mgmt", "rtc_worker", "rx", "worker", "session", "detect",
    };

    return (unsigned int)role < DP_LCORE_ROLE_COUNT ? names[role] : "unknown";
}

static int plan_fail(char *error, uint32_t capacity, const char *message)
{
    if (error != NULL && capacity > 0U) {
        (void)snprintf(error, capacity, "%s", message);
    }
    return -1;
}

static void assign(struct dp_lcore_plan *plan, uint16_t first, uint16_t count,
                   enum dp_lcore_role role, bool owns_queue)
{
    uint16_t i;

    for (i = 0U; i < count; i++) {
        struct dp_lcore_slot *slot = &plan->slots[first + i];

        slot->role = (uint8_t)role;
        slot->role_index = i;
        slot->rx_queue = owns_queue ? i : DP_LCORE_NO_QUEUE;
    }
    plan->role_counts[role] = count;
    if (owns_queue) {
        plan->rx_queue_count = count;
    }
}

int dp_lcore_plan_build(const struct dp_conf *conf, struct dp_lcore_plan *plan, char *error,
                        uint32_t capacity)
{
    uint16_t total;
    uint16_t i;

    if (conf == NULL || plan == NULL) {
        return plan_fail(error, capacity, "参数无效");
    }
    total = conf->lcore_count;
    if (total == 0U || total > DP_CONF_MAX_LCORES) {
        return plan_fail(error, capacity, "数据面 lcore 数必须在 1~128");
    }
    memset(plan, 0, sizeof(*plan));
    plan->mode = conf->sched_mode;
    plan->mgmt_lcore = conf->main_lcore;
    plan->role_counts[DP_LCORE_ROLE_MGMT] = 1U;
    plan->slot_count = total;
    for (i = 0U; i < total; i++) {
        plan->slots[i].lcore_id = conf->lcores[i];
    }
    switch (conf->sched_mode) {
    case DP_SCHED_RTC:
        assign(plan, 0U, total, DP_LCORE_ROLE_RTC_WORKER, true);
        return 0;
    case DP_SCHED_PIPELINE2: {
        uint16_t rx = conf->pipeline2_rx_lcores;

        if (rx == 0U || rx >= total) {
            return plan_fail(error, capacity, "pipeline2 需要至少 1 个 RX 核和 1 个 Worker 核");
        }
        assign(plan, 0U, rx, DP_LCORE_ROLE_RX, true);
        assign(plan, rx, (uint16_t)(total - rx), DP_LCORE_ROLE_WORKER, false);
        return 0;
    }
    case DP_SCHED_PIPELINE3: {
        uint16_t rx = conf->pipeline3_rx_lcores;
        uint16_t session = conf->pipeline3_session_lcores;
        uint16_t detect = conf->pipeline3_detect_lcores;

        if (rx == 0U || session == 0U || detect == 0U || (uint32_t)rx + session + detect != total) {
            return plan_fail(error, capacity,
                             "pipeline3 的 RX/会话/检测核数必须均大于 0 且之和等于 eal.lcores 数");
        }
        assign(plan, 0U, rx, DP_LCORE_ROLE_RX, true);
        assign(plan, rx, session, DP_LCORE_ROLE_SESSION, false);
        assign(plan, (uint16_t)(rx + session), detect, DP_LCORE_ROLE_DETECT, false);
        return 0;
    }
    default:
        return plan_fail(error, capacity, "未知调度模式");
    }
}
