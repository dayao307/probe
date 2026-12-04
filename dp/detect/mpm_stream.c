/* author : devin_ai */

#include "mpm_internal.h"

#include <stdlib.h>
#include <string.h>

#define MPM_STREAM_NO_INDEX UINT32_MAX
#define MPM_STREAM_NO_LANE 0xFFU

/* 单个流缓冲区的预开流状态通道 / Pre-opened stream states of one stream buffer */
struct mpm_stream_lane {
#if defined(MPM_HAVE_LIBHS)
    hs_stream_t **streams;
#else
    void **streams;
#endif
    uint32_t *free_stack;
    uint32_t free_top;
    uint32_t opened;
    uint16_t buffer_id;
    size_t state_bytes;
};

/*
 * 会话流状态：按缓存行对齐，只由持有该会话的 detect Worker 访问。
 * Session stream state, cache-line aligned, touched only by the owning detect worker.
 */
struct mpm_session_stream {
    alignas(MPM_CACHE_LINE_BYTES) struct mpm_stream_pool *pool;
    uint64_t bytes[MPM_STREAM_MAX_BUFFERS];
    uint32_t stream_idx[MPM_STREAM_MAX_BUFFERS];
    uint8_t terminated_mask;
    bool in_use;
};

struct mpm_stream_pool {
    const struct mpm_group_db *db;
    struct mpm_session_stream *sessions;
    uint32_t *session_free;
    uint32_t session_free_top;
    uint32_t session_capacity;
    uint32_t streams_per_buffer;
    uint64_t max_stream_bytes;
    uint16_t lane_count;
    uint8_t lane_of_buffer[MPM_GROUP_MAX_BUFFERS];
    struct mpm_stream_lane lanes[MPM_STREAM_MAX_BUFFERS];
    uint64_t acquire_ok;
    uint64_t acquire_fail;
    uint64_t stream_exhausted;
    uint64_t depth_truncated;
    uint64_t scans;
    uint64_t matches;
    uint64_t flush_matches;
    uint64_t scan_errors;
    size_t total_bytes;
};

#if defined(MPM_HAVE_LIBHS)
struct mpm_stream_trampoline {
    mpm_match_cb cb;
    void *user_ctx;
    uint32_t count;
};

static int mpm_stream_on_match(unsigned int id, unsigned long long from, unsigned long long to,
                               unsigned int flags, void *context)
{
    struct mpm_stream_trampoline *tr = (struct mpm_stream_trampoline *)context;
    struct mpm_match m;

    (void)flags;
    if (tr->count < UINT32_MAX) {
        tr->count++;
    }
    if (tr->cb != NULL) {
        m.id = id;
        m.from = (uint64_t)from;
        m.to = (uint64_t)to;
        return tr->cb(&m, tr->user_ctx);
    }
    return 0;
}
#endif

void mpm_stream_pool_destroy(struct mpm_stream_pool *pool)
{
    uint16_t l;

    if (pool == NULL) {
        return;
    }
    for (l = 0U; l < pool->lane_count; l++) {
        struct mpm_stream_lane *lane = &pool->lanes[l];
#if defined(MPM_HAVE_LIBHS)
        uint32_t i;
        for (i = 0U; lane->streams != NULL && i < lane->opened; i++) {
            /* 无 scratch、无回调关闭：不上报流尾命中 */
            (void)hs_close_stream(lane->streams[i], NULL, NULL, NULL);
        }
#endif
        free(lane->streams);
        free(lane->free_stack);
    }
    free(pool->session_free);
    free(pool->sessions);
    free(pool);
}

enum mpm_status mpm_stream_pool_create(const struct mpm_group_db *db,
                                       const struct mpm_stream_pool_config *cfg,
                                       struct mpm_stream_pool **out_pool)
{
    uint16_t b;
    uint16_t lanes = 0U;

    if (out_pool != NULL) {
        *out_pool = NULL;
    }
    if (db == NULL || cfg == NULL || out_pool == NULL || cfg->session_capacity == 0U) {
        return MPM_ERR_ARGUMENT;
    }
    if (cfg->session_capacity > MPM_STREAM_MAX_SESSIONS ||
        cfg->streams_per_buffer > MPM_STREAM_MAX_SESSIONS) {
        return MPM_ERR_LIMIT;
    }
    for (b = 0U; b < MPM_GROUP_MAX_BUFFERS; b++) {
        if (db->slots[b].present && db->slots[b].mode == (uint8_t)MPM_MODE_STREAM) {
            lanes++;
        }
    }
    if (lanes == 0U) {
        return MPM_ERR_ARGUMENT;
    }
    if (lanes > MPM_STREAM_MAX_BUFFERS) {
        return MPM_ERR_LIMIT;
    }

#if !defined(MPM_HAVE_LIBHS)
    return MPM_ERR_UNAVAILABLE;
#else
    {
        struct mpm_stream_pool *pool = calloc(1U, sizeof(*pool));
        size_t sess_bytes;
        uint32_t per_lane;
        uint32_t i;

        if (pool == NULL) {
            return MPM_ERR_COMPILE;
        }
        pool->db = db;
        pool->session_capacity = cfg->session_capacity;
        per_lane = cfg->streams_per_buffer != 0U ? cfg->streams_per_buffer : cfg->session_capacity;
        pool->streams_per_buffer = per_lane;
        pool->max_stream_bytes = cfg->max_stream_bytes;
        memset(pool->lane_of_buffer, MPM_STREAM_NO_LANE, sizeof(pool->lane_of_buffer));

        sess_bytes = (size_t)pool->session_capacity * sizeof(struct mpm_session_stream);
        pool->sessions = aligned_alloc(MPM_CACHE_LINE_BYTES, sess_bytes);
        pool->session_free = calloc(pool->session_capacity, sizeof(uint32_t));
        if (pool->sessions == NULL || pool->session_free == NULL) {
            mpm_stream_pool_destroy(pool);
            return MPM_ERR_COMPILE;
        }
        memset(pool->sessions, 0, sess_bytes);
        pool->total_bytes = sizeof(*pool) + sess_bytes + pool->session_capacity * sizeof(uint32_t);
        /* 空闲栈逆序压入，使首次取出的是 0 号槽 */
        for (i = 0U; i < pool->session_capacity; i++) {
            uint16_t l;
            pool->sessions[i].pool = pool;
            for (l = 0U; l < MPM_STREAM_MAX_BUFFERS; l++) {
                pool->sessions[i].stream_idx[l] = MPM_STREAM_NO_INDEX;
            }
            pool->session_free[i] = pool->session_capacity - 1U - i;
        }
        pool->session_free_top = pool->session_capacity;

        for (b = 0U; b < MPM_GROUP_MAX_BUFFERS; b++) {
            struct mpm_stream_lane *lane;
            size_t state_bytes = 0U;

            if (!db->slots[b].present || db->slots[b].mode != (uint8_t)MPM_MODE_STREAM) {
                continue;
            }
            lane = &pool->lanes[pool->lane_count];
            pool->lane_of_buffer[b] = (uint8_t)pool->lane_count;
            pool->lane_count++;
            lane->buffer_id = b;
            if (hs_stream_size(db->slots[b].db, &state_bytes) != HS_SUCCESS) {
                mpm_stream_pool_destroy(pool);
                return MPM_ERR_COMPILE;
            }
            lane->state_bytes = state_bytes;
            lane->streams = calloc(per_lane, sizeof(*lane->streams));
            lane->free_stack = calloc(per_lane, sizeof(uint32_t));
            if (lane->streams == NULL || lane->free_stack == NULL) {
                mpm_stream_pool_destroy(pool);
                return MPM_ERR_COMPILE;
            }
            /* 管理面一次性预开全部流状态，热路径只做 hs_reset_stream 复用 */
            for (i = 0U; i < per_lane; i++) {
                if (hs_open_stream(db->slots[b].db, 0U, &lane->streams[i]) != HS_SUCCESS) {
                    mpm_stream_pool_destroy(pool);
                    return MPM_ERR_COMPILE;
                }
                lane->opened = i + 1U;
                lane->free_stack[i] = per_lane - 1U - i;
            }
            lane->free_top = per_lane;
            pool->total_bytes +=
                (size_t)per_lane * (state_bytes + sizeof(void *) + sizeof(uint32_t));
        }
        *out_pool = pool;
        return MPM_OK;
    }
#endif
}

const struct mpm_group_db *mpm_stream_pool_db(const struct mpm_stream_pool *pool)
{
    return pool != NULL ? pool->db : NULL;
}

void mpm_stream_pool_get_stats(const struct mpm_stream_pool *pool, struct mpm_stream_stats *stats)
{
    uint16_t l;

    if (stats == NULL) {
        return;
    }
    memset(stats, 0, sizeof(*stats));
    if (pool == NULL) {
        return;
    }
    stats->session_capacity = pool->session_capacity;
    stats->sessions_in_use = pool->session_capacity - pool->session_free_top;
    stats->stream_buffers = pool->lane_count;
    stats->streams_per_buffer = pool->streams_per_buffer;
    stats->acquire_ok = pool->acquire_ok;
    stats->acquire_fail = pool->acquire_fail;
    stats->stream_exhausted = pool->stream_exhausted;
    stats->depth_truncated = pool->depth_truncated;
    stats->scans = pool->scans;
    stats->matches = pool->matches;
    stats->flush_matches = pool->flush_matches;
    stats->scan_errors = pool->scan_errors;
    for (l = 0U; l < pool->lane_count; l++) {
        stats->stream_state_bytes += pool->lanes[l].state_bytes;
    }
    stats->total_bytes = pool->total_bytes;
}

struct mpm_session_stream *mpm_stream_acquire(struct mpm_stream_pool *pool)
{
    struct mpm_session_stream *ss;

    if (pool == NULL) {
        return NULL;
    }
    if (pool->session_free_top == 0U) {
        pool->acquire_fail++;
        return NULL;
    }
    pool->session_free_top--;
    ss = &pool->sessions[pool->session_free[pool->session_free_top]];
    ss->in_use = true;
    ss->terminated_mask = 0U;
    pool->acquire_ok++;
    return ss;
}

struct mpm_stream_pool *mpm_session_stream_pool(const struct mpm_session_stream *ss)
{
    return ss != NULL ? ss->pool : NULL;
}

uint64_t mpm_session_stream_bytes(const struct mpm_session_stream *ss, uint16_t buffer_id)
{
    uint8_t lane;

    if (ss == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS) {
        return 0U;
    }
    lane = ss->pool->lane_of_buffer[buffer_id];
    return lane != MPM_STREAM_NO_LANE ? ss->bytes[lane] : 0U;
}

enum mpm_status mpm_stream_scan(struct mpm_session_stream *ss, struct mpm_worker_scratch *ws,
                                uint16_t buffer_id, const uint8_t *data, size_t len,
                                mpm_match_cb cb, void *user_ctx, uint32_t *match_count)
{
    struct mpm_stream_pool *pool;
    uint8_t lane_id;
    size_t scan_len = len;
    bool truncated = false;

    if (match_count != NULL) {
        *match_count = 0U;
    }
    if (ss == NULL || !ss->in_use || ws == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS ||
        (data == NULL && len != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    pool = ss->pool;
    if (len > MPM_GROUP_MAX_SCAN_BYTES) {
        ws->limit_drops++;
        return MPM_ERR_LIMIT;
    }
    /* 缓冲区无规则：O(1) 跳过 */
    if (!pool->db->slots[buffer_id].present) {
        return MPM_OK;
    }
    lane_id = pool->lane_of_buffer[buffer_id];
    if (lane_id == MPM_STREAM_NO_LANE) {
        return MPM_ERR_ARGUMENT;
    }
    if (len == 0U || (ss->terminated_mask & (1U << lane_id)) != 0U) {
        return MPM_OK;
    }
    /*
     * 深度限制：只扫描剩余深度内的字节；一旦截断即标记终止，release 不再上报流尾命中，
     * 避免把截断点误当作真实流结束（如 `$` 锚定）。
     * Depth limit: once truncated the lane is terminated so release skips EOD matches.
     */
    if (pool->max_stream_bytes != 0U) {
        uint64_t used = ss->bytes[lane_id];
        if (used >= pool->max_stream_bytes) {
            pool->depth_truncated++;
            ss->terminated_mask = (uint8_t)(ss->terminated_mask | (1U << lane_id));
            return MPM_OK;
        }
        if ((uint64_t)scan_len > pool->max_stream_bytes - used) {
            scan_len = (size_t)(pool->max_stream_bytes - used);
            pool->depth_truncated++;
            truncated = true;
        }
    }

#if !defined(MPM_HAVE_LIBHS)
    (void)cb;
    (void)user_ctx;
    (void)scan_len;
    (void)truncated;
    return MPM_ERR_UNAVAILABLE;
#else
    {
        struct mpm_stream_lane *lane = &pool->lanes[lane_id];
        struct mpm_stream_trampoline tr;
        hs_error_t rc;

        if (ss->stream_idx[lane_id] == MPM_STREAM_NO_INDEX) {
            if (lane->free_top == 0U) {
                pool->stream_exhausted++;
                return MPM_ERR_LIMIT;
            }
            lane->free_top--;
            ss->stream_idx[lane_id] = lane->free_stack[lane->free_top];
        }
        tr.cb = cb;
        tr.user_ctx = user_ctx;
        tr.count = 0U;
        rc = hs_scan_stream(lane->streams[ss->stream_idx[lane_id]], (const char *)data,
                            (unsigned int)scan_len, 0U, ws->scratch, mpm_stream_on_match, &tr);
        ss->bytes[lane_id] += scan_len;
        if (truncated) {
            /* 已取得流状态并扫描截断前缀后才标记终止 / terminate only after the prefix is scanned
             */
            ss->terminated_mask = (uint8_t)(ss->terminated_mask | (1U << lane_id));
        }
        pool->scans++;
        pool->matches += tr.count;
        ws->scans++;
        ws->matches += tr.count;
        if (match_count != NULL) {
            *match_count = tr.count;
        }
        if (rc == HS_SUCCESS) {
            return MPM_OK;
        }
        if (rc == HS_SCAN_TERMINATED) {
            /* 回调中止后该流不再产生命中，直到会话释放时重置 */
            ss->terminated_mask = (uint8_t)(ss->terminated_mask | (1U << lane_id));
            return MPM_OK;
        }
        pool->scan_errors++;
        return MPM_ERR_SCAN;
    }
#endif
}

enum mpm_status mpm_stream_scan_buf(struct mpm_session_stream *ss, struct mpm_worker_scratch *ws,
                                    const struct detect_buf *buf, mpm_match_cb cb, void *user_ctx,
                                    uint32_t *match_count)
{
    if (match_count != NULL) {
        *match_count = 0U;
    }
    if (buf == NULL || (buf->data == NULL && buf->length != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    return mpm_stream_scan(ss, ws, buf->buffer_id, buf->data, buf->length, cb, user_ctx,
                           match_count);
}

enum mpm_status mpm_stream_release(struct mpm_session_stream *ss, struct mpm_worker_scratch *ws,
                                   mpm_match_cb cb, void *user_ctx, uint32_t *match_count)
{
    struct mpm_stream_pool *pool;
    enum mpm_status st = MPM_OK;
    uint16_t l;
    uint32_t total = 0U;

    if (match_count != NULL) {
        *match_count = 0U;
    }
    if (ss == NULL || !ss->in_use || (cb != NULL && ws == NULL)) {
        return MPM_ERR_ARGUMENT;
    }
    pool = ss->pool;
    for (l = 0U; l < pool->lane_count; l++) {
        struct mpm_stream_lane *lane = &pool->lanes[l];

        if (ss->stream_idx[l] == MPM_STREAM_NO_INDEX) {
            continue;
        }
#if defined(MPM_HAVE_LIBHS)
        {
            struct mpm_stream_trampoline tr;
            bool flush = (ss->terminated_mask & (1U << l)) == 0U && ws != NULL;
            hs_error_t rc;

            tr.cb = cb;
            tr.user_ctx = user_ctx;
            tr.count = 0U;
            /* 重置即复用：上报流尾命中后恢复初始状态，无内存分配 */
            rc = hs_reset_stream(lane->streams[ss->stream_idx[l]], 0U, flush ? ws->scratch : NULL,
                                 flush ? mpm_stream_on_match : NULL, &tr);
            if (rc != HS_SUCCESS && rc != HS_SCAN_TERMINATED) {
                pool->scan_errors++;
                st = MPM_ERR_SCAN;
            }
            total += tr.count;
        }
#endif
#if !defined(MPM_HAVE_LIBHS)
        (void)cb;
        (void)user_ctx;
#endif
        lane->free_stack[lane->free_top++] = ss->stream_idx[l];
        ss->stream_idx[l] = MPM_STREAM_NO_INDEX;
        ss->bytes[l] = 0U;
    }
    pool->flush_matches += total;
    if (ws != NULL) {
        ws->matches += total;
    }
    if (match_count != NULL) {
        *match_count = total;
    }
    ss->terminated_mask = 0U;
    ss->in_use = false;
    pool->session_free[pool->session_free_top++] = (uint32_t)(ss - pool->sessions);
    return st;
}
