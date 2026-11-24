#ifndef PROBE_DP_STAGE_H
#define PROBE_DP_STAGE_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include <rte_mbuf.h>

#define DP_MAX_BURST 32U
#define DP_STAGE_MAX_COUNT 16U
#define DP_STAGE_MAX_DISPATCHES 512U

#define DP_STAGE_F_FLOW_WRITE (1U << 0)
#define DP_STAGE_F_MULTI_INSTANCE (1U << 1)
#define DP_STAGE_F_MASK (DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE)

#define DP_NEXT_CONTINUE 0U
#define DP_NEXT_DROP 1U
#define DP_NEXT_STAGE(stage_id) ((uint8_t)((stage_id) + 2U))
#define DP_NEXT_IS_STAGE(next) ((next) >= 2U)
#define DP_NEXT_STAGE_ID(next) ((uint8_t)((next)-2U))

struct dp_stage_ctx {
    uint16_t lcore_id;
    uint16_t numa_id;
    void *user_data;
};

struct dp_stage {
    const char *name;
    int (*init)(struct dp_stage_ctx *ctx);
    uint16_t (*process)(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                        uint8_t *next);
    void (*timer)(struct dp_stage_ctx *ctx, uint64_t now_tsc);
    uint32_t flags;
};

struct dp_stage_run_result {
    uint32_t dispatched;
    uint16_t completed;
    uint16_t dropped;
};

enum dp_stage_status {
    DP_STAGE_OK = 0,
    DP_STAGE_ERR_ARGUMENT,
    DP_STAGE_ERR_LIMIT,
    DP_STAGE_ERR_PROCESS,
    DP_STAGE_ERR_NEXT,
};

bool dp_stage_valid(const struct dp_stage *stage);
enum dp_stage_status dp_stage_run_rtc(struct dp_stage_ctx *ctx, const struct dp_stage *stages,
                                      uint16_t stage_count, struct rte_mbuf **packets,
                                      uint16_t packet_count, struct dp_stage_run_result *result);

#endif
