#include "dp_stage.h"

#include <stddef.h>

bool dp_stage_valid(const struct dp_stage *stage)
{
    return stage != NULL && stage->name != NULL && stage->process != NULL &&
           (stage->flags & ~DP_STAGE_F_MASK) == 0U;
}

enum dp_stage_status dp_stage_run_rtc(struct dp_stage_ctx *ctx, const struct dp_stage *stages,
                                      uint16_t stage_count, struct rte_mbuf **packets,
                                      uint16_t packet_count, struct dp_stage_run_result *result)
{
    uint8_t current_stage[DP_MAX_BURST];
    bool finished[DP_MAX_BURST] = {false};
    uint16_t i;
    uint16_t dropped = 0U;
    uint32_t dispatches = 0U;

    if (ctx == NULL || stages == NULL || result == NULL || (packet_count > 0U && packets == NULL) ||
        stage_count == 0U || stage_count > DP_STAGE_MAX_COUNT || packet_count > DP_MAX_BURST) {
        return DP_STAGE_ERR_ARGUMENT;
    }
    for (i = 0U; i < stage_count; i++) {
        if (!dp_stage_valid(&stages[i])) {
            return DP_STAGE_ERR_ARGUMENT;
        }
    }
    for (i = 0U; i < packet_count; i++) {
        if (packets[i] == NULL) {
            return DP_STAGE_ERR_ARGUMENT;
        }
        current_stage[i] = 0U;
    }

    while (dispatches < DP_STAGE_MAX_DISPATCHES) {
        struct rte_mbuf *batch[DP_MAX_BURST];
        uint16_t indices[DP_MAX_BURST];
        uint8_t next[DP_MAX_BURST];
        uint16_t batch_count = 0U;
        uint8_t stage_id = 0U;
        bool found = false;
        uint16_t processed;
        uint16_t j;

        for (i = 0U; i < packet_count; i++) {
            if (!finished[i]) {
                stage_id = current_stage[i];
                found = true;
                break;
            }
        }
        if (!found) {
            result->dispatched = dispatches;
            result->dropped = dropped;
            result->completed = (uint16_t)(packet_count - dropped);
            return DP_STAGE_OK;
        }
        if (stage_id >= stage_count) {
            return DP_STAGE_ERR_NEXT;
        }
        for (i = 0U; i < packet_count; i++) {
            if (!finished[i] && current_stage[i] == stage_id) {
                batch[batch_count] = packets[i];
                indices[batch_count] = i;
                batch_count++;
            }
        }
        if (batch_count == 0U) {
            return DP_STAGE_ERR_PROCESS;
        }
        for (i = 0U; i < batch_count; i++) {
            next[i] = DP_NEXT_CONTINUE;
        }
        processed = stages[stage_id].process(ctx, batch, batch_count, next);
        if (processed != batch_count) {
            return DP_STAGE_ERR_PROCESS;
        }
        dispatches++;
        for (j = 0U; j < batch_count; j++) {
            uint8_t decision = next[j];
            uint16_t packet_index = indices[j];

            if (decision == DP_NEXT_CONTINUE) {
                if ((uint16_t)(stage_id + 1U) >= stage_count) {
                    finished[packet_index] = true;
                } else {
                    current_stage[packet_index] = (uint8_t)(stage_id + 1U);
                }
            } else if (decision == DP_NEXT_DROP) {
                finished[packet_index] = true;
                dropped++;
            } else if (DP_NEXT_IS_STAGE(decision)) {
                uint8_t target = DP_NEXT_STAGE_ID(decision);

                if (target >= stage_count) {
                    return DP_STAGE_ERR_NEXT;
                }
                current_stage[packet_index] = target;
            } else {
                return DP_STAGE_ERR_NEXT;
            }
        }
    }

    result->dispatched = dispatches;
    result->dropped = dropped;
    result->completed = (uint16_t)(packet_count - dropped);
    return DP_STAGE_ERR_LIMIT;
}
