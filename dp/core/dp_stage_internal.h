#ifndef DP_STAGE_INTERNAL_H
#define DP_STAGE_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "dp_stage.h"

_Static_assert(DP_NEXT_CONTINUE == 0U, "快速路径按字检查依赖 DP_NEXT_CONTINUE 为 0");

/*
 * next[] 前 count 个判定是否全部为 CONTINUE。next 至少 DP_MAX_BURST 字节、8 字节对齐，
 * count 之后的字节已预置为 CONTINUE，因此按 8 字节字读取不会越界或误判。
 */
static inline bool dp_stage_next_all_continue(const uint8_t *next, uint16_t count)
{
    uint64_t any = 0U;
    uint16_t w;

    for (w = 0U; w < (uint16_t)((count + 7U) / 8U); w++) {
        uint64_t word;

        memcpy(&word, &next[w * 8U], sizeof(word));
        any |= word;
    }
    return any == 0U;
}

/* 慢路径：stage_id 阶段已调用且 decided[]（DP_MAX_BURST 字节）含非 CONTINUE 判定。 */
enum dp_stage_status dp_stage_rtc_decide_slow(struct dp_stage_ctx *ctx, uint16_t ctx_stride,
                                              const struct dp_stage *stages, uint16_t stage_count,
                                              struct rte_mbuf **packets, uint16_t packet_count,
                                              uint8_t stage_id, const uint8_t *decided,
                                              uint32_t dispatches,
                                              struct dp_stage_run_result *result);

/*
 * dp/core 内部入口：与 dp_stage_run_rtc 语义相同，但不做参数校验，且内联进调用方。
 * 调用方必须保证：ctx/stages/packets/result 非空；阶段数组已在初始化时用
 * dp_stage_valid 校验且 1 ≤ stage_count ≤ DP_STAGE_MAX_COUNT；
 * packet_count ≤ DP_MAX_BURST 且 packets[0..packet_count) 均非空（rte_eth_rx_burst 保证）。
 * ctx_stride 为 0 时共享一个上下文，为 1 时每阶段一个上下文。
 * 校验前移到初始化；常见情形（全部 CONTINUE）不压缩、不建逐包状态，与调用方共用栈帧，
 * 避免鲲鹏上额外的寄存器保存与存储压力。出现其他判定时转入非内联慢路径。
 */
static inline enum dp_stage_status
dp_stage_run_rtc_trusted(struct dp_stage_ctx *ctx, uint16_t ctx_stride,
                         const struct dp_stage *stages, uint16_t stage_count,
                         struct rte_mbuf **packets, uint16_t packet_count,
                         struct dp_stage_run_result *result)
{
    uint8_t next[DP_MAX_BURST] __attribute__((aligned(8)));
    uint16_t ctx_index = 0U;
    uint8_t stage_id;

    if (packet_count == 0U) {
        result->dispatched = 0U;
        result->completed = 0U;
        result->dropped = 0U;
        return DP_STAGE_OK;
    }
    for (stage_id = 0U; stage_id < stage_count; stage_id++, ctx_index += ctx_stride) {
        memset(next, DP_NEXT_CONTINUE, sizeof(next));
        if (stages[stage_id].process(&ctx[ctx_index], packets, packet_count, next) !=
            packet_count) {
            return DP_STAGE_ERR_PROCESS;
        }
        if (!dp_stage_next_all_continue(next, packet_count)) {
            return dp_stage_rtc_decide_slow(ctx, ctx_stride, stages, stage_count, packets,
                                            packet_count, stage_id, next, (uint32_t)stage_id + 1U,
                                            result);
        }
    }
    result->dispatched = stage_count;
    result->completed = packet_count;
    result->dropped = 0U;
    return DP_STAGE_OK;
}

static inline void dp_stage_tick(struct dp_stage_ctx *ctx, struct dp_stage_ctx *stage_ctx,
                                 const struct dp_stage *stages, uint16_t count, uint64_t now)
{
    for (uint16_t i = 0U; i < count; i++) {
        if (stages[i].timer != NULL) {
            stages[i].timer(stage_ctx == NULL ? ctx : &stage_ctx[i], now);
        }
    }
}

#endif
