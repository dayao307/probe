#ifndef PROBE_DP_SERVICE_H
#define PROBE_DP_SERVICE_H

#include "dp_lcore.h"
#include "dp_pipeline.h"

/* 数据面业务装配及停机汇总 / Business-stage assembly and shutdown totals. */
struct dp_service_totals {
    uint64_t ended, final, out_seq, written, clickhouse;
};

bool dp_service_start(const struct dp_conf *conf, const struct dp_lcore_plan *plan,
                      const char *device_id);
const struct dp_stage *dp_service_stages(uint8_t role, uint16_t *count);
struct dp_stage_ctx *dp_service_contexts(uint16_t index, uint8_t role, struct dp_count_state *count,
                                         struct dp_reclaim_queue *reclaim);
/* 所有调度核退出且 pipeline 在途引用已清零后调用。 / Call after worker exit and drain. */
bool dp_service_stop(struct dp_service_totals *totals);

#endif
