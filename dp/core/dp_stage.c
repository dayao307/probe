#include "dp_stage.h"
#include "dp_stage_internal.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

bool dp_stage_valid(const struct dp_stage *stage)
{
    return stage != NULL && stage->name != NULL && stage->process != NULL &&
           (stage->flags & ~DP_STAGE_F_MASK) == 0U;
}

static void stage_set_result(struct dp_stage_run_result *result, uint32_t dispatches,
                             uint16_t packet_count, uint16_t dropped)
{
    result->dispatched = dispatches;
    result->dropped = dropped;
    result->completed = (uint16_t)(packet_count - dropped);
}

/*
 * 通用循环：每轮取第一个未结束报文所在阶段，收集同阶段报文成批调用。
 * 独立成非内联函数，线性快速路径的栈帧与寄存器保存不受其影响。
 */
static __attribute__((noinline)) enum dp_stage_status
stage_run_generic(struct dp_stage_ctx *ctx, uint16_t ctx_stride, const struct dp_stage *stages,
                  uint16_t stage_count, struct rte_mbuf **packets, uint16_t packet_count,
                  uint8_t *current_stage, bool *finished, uint16_t dropped, uint32_t dispatches,
                  struct dp_stage_run_result *result)
{
    uint16_t i;

    while (dispatches < DP_STAGE_MAX_DISPATCHES) {
        struct rte_mbuf *batch[DP_MAX_BURST];
        uint16_t indices[DP_MAX_BURST];
        uint8_t next[DP_MAX_BURST] __attribute__((aligned(8)));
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
            stage_set_result(result, dispatches, packet_count, dropped);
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
        processed = stages[stage_id].process(&ctx[stage_id * ctx_stride], batch, batch_count, next);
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

    stage_set_result(result, dispatches, packet_count, dropped);
    return DP_STAGE_ERR_LIMIT;
}

/*
 * 快速路径在 stage_id 阶段首次遇到 DP_NEXT_STAGE：按通用循环规则重建逐包状态
 * （此前已丢弃和本阶段丢弃的报文视为结束），再转入通用循环。
 * active_index 为 NULL 表示本批与调用方数组下标一致。
 */
static __attribute__((noinline)) enum dp_stage_status
stage_resume_generic(struct dp_stage_ctx *ctx, uint16_t ctx_stride, const struct dp_stage *stages,
                     uint16_t stage_count, struct rte_mbuf **packets, uint16_t packet_count,
                     uint8_t stage_id, const uint8_t *next, uint16_t active_count,
                     const uint16_t *active_index, uint16_t dropped, uint32_t dispatches,
                     struct dp_stage_run_result *result)
{
    uint8_t current_stage[DP_MAX_BURST];
    bool finished[DP_MAX_BURST];
    uint16_t i;

    for (i = 0U; i < packet_count; i++) {
        finished[i] = true;
        current_stage[i] = 0U;
    }
    for (i = 0U; i < active_count; i++) {
        uint8_t decision = next[i];
        uint16_t packet_index = active_index == NULL ? i : active_index[i];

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
    return stage_run_generic(ctx, ctx_stride, stages, stage_count, packets, packet_count,
                             current_stage, finished, dropped, dispatches, result);
}

/*
 * 慢路径：内联快速路径在 stage_id 阶段首次遇到非 CONTINUE 判定时转入。报文按阶段数组顺序
 * 前进（只有 CONTINUE/DROP）时原地压缩存活报文，不维护逐包阶段状态；首次出现
 * DP_NEXT_STAGE 跳转时转入通用循环。阶段调用顺序与批次组成与通用循环完全一致。
 * stage_id 每轮严格递增且不超过 DP_STAGE_MAX_COUNT，循环有界，不会触及分发上限。
 */
enum dp_stage_status dp_stage_rtc_decide_slow(struct dp_stage_ctx *ctx, uint16_t ctx_stride,
                                              const struct dp_stage *stages, uint16_t stage_count,
                                              struct rte_mbuf **packets, uint16_t packet_count,
                                              uint8_t stage_id, const uint8_t *decided,
                                              uint32_t dispatches,
                                              struct dp_stage_run_result *result)
{
    struct rte_mbuf *active[DP_MAX_BURST];
    uint16_t active_index[DP_MAX_BURST];
    uint8_t next[DP_MAX_BURST] __attribute__((aligned(8)));
    struct rte_mbuf **batch = packets;
    uint16_t active_count = packet_count;
    uint16_t dropped = 0U;
    /* 首次压缩前 batch 即调用方数组，下标与原始下标一致，无需拷贝。 */
    bool identity = true;

    memcpy(next, decided, sizeof(next));
    while (stage_id < stage_count) {
        bool jumped = false;
        uint16_t kept = 0U;
        uint16_t j;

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
            return stage_resume_generic(
                ctx, ctx_stride, stages, stage_count, packets, packet_count, stage_id, next,
                active_count, identity ? NULL : active_index, dropped, dispatches, result);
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
        /* 调用后续阶段，直到某阶段给出非 CONTINUE 判定或全部阶段结束。 */
        for (stage_id++; stage_id < stage_count && active_count > 0U; stage_id++) {
            memset(next, DP_NEXT_CONTINUE, sizeof(next));
            if (stages[stage_id].process(&ctx[stage_id * ctx_stride], batch, active_count, next) !=
                active_count) {
                return DP_STAGE_ERR_PROCESS;
            }
            dispatches++;
            if (!dp_stage_next_all_continue(next, active_count)) {
                break;
            }
        }
        if (active_count == 0U) {
            break;
        }
    }
    stage_set_result(result, dispatches, packet_count, dropped);
    return DP_STAGE_OK;
}

enum dp_stage_status dp_stage_run_rtc(struct dp_stage_ctx *ctx, const struct dp_stage *stages,
                                      uint16_t stage_count, struct rte_mbuf **packets,
                                      uint16_t packet_count, struct dp_stage_run_result *result)
{
    bool missing = false;
    uint16_t i;

    if (ctx == NULL || stages == NULL || result == NULL || (packet_count > 0U && packets == NULL) ||
        stage_count == 0U || stage_count > DP_STAGE_MAX_COUNT || packet_count > DP_MAX_BURST) {
        return DP_STAGE_ERR_ARGUMENT;
    }
    for (i = 0U; i < stage_count; i++) {
        if (!dp_stage_valid(&stages[i])) {
            return DP_STAGE_ERR_ARGUMENT;
        }
    }
    /* 4 路展开、无分支累计：缩短逐包循环的依赖链（鲲鹏上逐个判断约占调度开销一半）。 */
    for (i = 0U; (uint16_t)(i + 4U) <= packet_count; i = (uint16_t)(i + 4U)) {
        missing |= (packets[i] == NULL) | (packets[i + 1U] == NULL) | (packets[i + 2U] == NULL) |
                   (packets[i + 3U] == NULL);
    }
    for (; i < packet_count; i++) {
        missing |= packets[i] == NULL;
    }
    if (missing) {
        return DP_STAGE_ERR_ARGUMENT;
    }
    return dp_stage_run_rtc_trusted(ctx, 0U, stages, stage_count, packets, packet_count, result);
}
