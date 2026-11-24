#include "dp_stage.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(DP_NEXT_CONTINUE == 0U, "快速路径按字检查依赖 DP_NEXT_CONTINUE 为 0");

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
    bool finished[DP_MAX_BURST];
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
    {
        /*
         * 快速路径：报文按阶段数组顺序前进（只有 CONTINUE/DROP）时，原地压缩存活报文，
         * 不维护逐包阶段状态。某一阶段首次出现 DP_NEXT_STAGE 跳转时，按通用循环的规则
         * 重建逐包状态后转入通用循环，阶段调用顺序与批次组成与通用循环完全一致。
         * 阶段数不超过 DP_STAGE_MAX_COUNT，线性前进不会触及分发上限。
         */
        struct rte_mbuf *active[DP_MAX_BURST];
        uint16_t active_index[DP_MAX_BURST];
        uint8_t next[DP_MAX_BURST] __attribute__((aligned(8)));
        struct rte_mbuf **batch = packets;
        uint16_t active_count = packet_count;
        /* 首次压缩前 batch 即调用方数组，下标与原始下标一致，无需拷贝。 */
        bool identity = true;
        uint8_t stage_id;

        for (i = 0U; i < packet_count; i++) {
            if (packets[i] == NULL) {
                return DP_STAGE_ERR_ARGUMENT;
            }
        }
        for (stage_id = 0U; stage_id < stage_count && active_count > 0U; stage_id++) {
            uint16_t kept = 0U;
            bool jumped = false;
            uint16_t j;

            uint64_t any_decision = 0U;
            uint16_t w;

            memset(next, DP_NEXT_CONTINUE, sizeof(next));
            if (stages[stage_id].process(ctx, batch, active_count, next) != active_count) {
                return DP_STAGE_ERR_PROCESS;
            }
            dispatches++;
            /* DP_NEXT_CONTINUE 为 0：按 8 字节字检查是否全部继续，常见情形跳过逐包判定。 */
            for (w = 0U; w < (uint16_t)((active_count + 7U) / 8U); w++) {
                uint64_t word;

                memcpy(&word, &next[w * 8U], sizeof(word));
                any_decision |= word;
            }
            if (any_decision == 0U) {
                continue;
            }
            for (j = 0U; j < active_count; j++) {
                uint8_t decision = next[j];

                if (decision == DP_NEXT_CONTINUE) {
                    kept++;
                } else if (decision == DP_NEXT_DROP) {
                    dropped++;
                } else if (DP_NEXT_IS_STAGE(decision) && DP_NEXT_STAGE_ID(decision) < stage_count) {
                    jumped = true;
                } else {
                    return DP_STAGE_ERR_NEXT;
                }
            }
            if (jumped) {
                /* 重建逐包状态：本阶段之前已丢弃或本阶段丢弃的报文均视为结束。 */
                for (i = 0U; i < packet_count; i++) {
                    finished[i] = true;
                }
                for (j = 0U; j < active_count; j++) {
                    uint8_t decision = next[j];
                    uint16_t packet_index = identity ? j : active_index[j];

                    if (decision == DP_NEXT_CONTINUE) {
                        if ((uint16_t)(stage_id + 1U) < stage_count) {
                            finished[packet_index] = false;
                            current_stage[packet_index] = (uint8_t)(stage_id + 1U);
                        }
                    } else if (DP_NEXT_IS_STAGE(decision)) {
                        finished[packet_index] = false;
                        current_stage[packet_index] = DP_NEXT_STAGE_ID(decision);
                    }
                }
                break;
            }
            if (kept != active_count) {
                kept = 0U;
                for (j = 0U; j < active_count; j++) {
                    if (next[j] == DP_NEXT_CONTINUE) {
                        active[kept] = batch[j];
                        active_index[kept] = identity ? j : active_index[j];
                        kept++;
                    }
                }
                batch = active;
                identity = false;
            }
            active_count = kept;
        }
        if (stage_id >= stage_count || active_count == 0U) {
            result->dispatched = dispatches;
            result->dropped = dropped;
            result->completed = (uint16_t)(packet_count - dropped);
            return DP_STAGE_OK;
        }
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
