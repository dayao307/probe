#ifndef PROBE_DETECT_MPM_STREAM_FLOW_H
#define PROBE_DETECT_MPM_STREAM_FLOW_H

/* author : devin_ai */

#include "flow.h"
#include "mpm_engine.h"

/*
 * 读取挂在会话 CL3 detect_state 上的流状态句柄（detect 阶段独占）。
 * Read the stream handle stored in flow->cl3.detect_state (owned by the detect stage).
 */
static inline struct mpm_session_stream *mpm_flow_stream(const struct dp_flow *flow)
{
    return flow != NULL ? (struct mpm_session_stream *)flow->cl3.detect_state : NULL;
}

/*
 * 首次检测时为会话取流状态并挂到 detect_state；已挂则直接返回（O(1)、零分配）。
 * Attach a stream handle to the flow on first use; returns the existing one otherwise.
 */
static inline struct mpm_session_stream *mpm_flow_stream_attach(struct dp_flow *flow,
                                                                struct mpm_stream_pool *pool)
{
    struct mpm_session_stream *ss;

    if (flow == NULL || pool == NULL) {
        return NULL;
    }
    ss = (struct mpm_session_stream *)flow->cl3.detect_state;
    if (ss != NULL) {
        return ss;
    }
    ss = mpm_stream_acquire(pool);
    flow->cl3.detect_state = ss;
    return ss;
}

/*
 * 会话结束或老化时上报流尾命中、归还流状态并清空 detect_state。
 * On flow close/aging flush end-of-data matches, return the handle and clear detect_state.
 */
static inline enum mpm_status mpm_flow_stream_detach(struct dp_flow *flow,
                                                     struct mpm_worker_scratch *ws, mpm_match_cb cb,
                                                     void *user_ctx, uint32_t *match_count)
{
    struct mpm_session_stream *ss;

    if (match_count != NULL) {
        *match_count = 0U;
    }
    if (flow == NULL) {
        return MPM_ERR_ARGUMENT;
    }
    ss = (struct mpm_session_stream *)flow->cl3.detect_state;
    if (ss == NULL) {
        return MPM_OK;
    }
    flow->cl3.detect_state = NULL;
    return mpm_stream_release(ss, ws, cb, user_ctx, match_count);
}

#endif
