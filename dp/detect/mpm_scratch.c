/* author : devin_ai */

#include "mpm_internal.h"

#include <stdlib.h>
#include <string.h>

#if defined(MPM_HAVE_LIBHS)
struct mpm_scan_trampoline {
    mpm_match_cb cb;
    void *user_ctx;
    uint32_t count;
};

static int mpm_on_match(unsigned int id, unsigned long long from, unsigned long long to,
                        unsigned int flags, void *context)
{
    struct mpm_scan_trampoline *tr = (struct mpm_scan_trampoline *)context;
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

static enum mpm_status alloc_master_scratch(const struct mpm_group_db *db, hs_scratch_t **scratch)
{
    uint16_t i;

    for (i = 0U; i < MPM_GROUP_MAX_BUFFERS; i++) {
        if (!db->slots[i].present) {
            continue;
        }
        if (hs_alloc_scratch(db->slots[i].db, scratch) != HS_SUCCESS) {
            return MPM_ERR_COMPILE;
        }
    }
    return MPM_OK;
}
#endif

enum mpm_status mpm_scratch_pool_create(const struct mpm_group_db *db, uint32_t worker_count,
                                        struct mpm_scratch_pool **out_pool)
{
    if (out_pool != NULL) {
        *out_pool = NULL;
    }
    if (db == NULL || out_pool == NULL || worker_count == 0U || db->buffer_count == 0U) {
        return MPM_ERR_ARGUMENT;
    }
    if (worker_count > MPM_MAX_WORKERS) {
        return MPM_ERR_LIMIT;
    }

#if !defined(MPM_HAVE_LIBHS)
    return MPM_ERR_UNAVAILABLE;
#else
    {
        struct mpm_scratch_pool *pool = calloc(1U, sizeof(*pool));
        size_t array_bytes;
        hs_scratch_t *master = NULL;
        size_t scratch_bytes = 0U;
        uint32_t w;

        if (pool == NULL) {
            return MPM_ERR_COMPILE;
        }
        array_bytes = (size_t)worker_count * sizeof(struct mpm_worker_scratch);
        pool->workers = aligned_alloc(MPM_CACHE_LINE_BYTES, array_bytes);
        if (pool->workers == NULL) {
            free(pool);
            return MPM_ERR_COMPILE;
        }
        memset(pool->workers, 0, array_bytes);
        pool->worker_count = worker_count;

        /* 先构造覆盖所有缓冲区的基准 scratch，再克隆给每个 Worker */
        if (alloc_master_scratch(db, &master) != MPM_OK || master == NULL) {
            if (master != NULL) {
                hs_free_scratch(master);
            }
            mpm_scratch_pool_destroy(pool);
            return MPM_ERR_COMPILE;
        }
        if (hs_scratch_size(master, &scratch_bytes) != HS_SUCCESS) {
            hs_free_scratch(master);
            mpm_scratch_pool_destroy(pool);
            return MPM_ERR_COMPILE;
        }

        pool->workers[0].scratch = master;
        pool->workers[0].scratch_bytes = scratch_bytes;
        pool->workers[0].worker_id = 0U;

        for (w = 1U; w < worker_count; w++) {
            hs_scratch_t *clone = NULL;
            if (hs_clone_scratch(master, &clone) != HS_SUCCESS) {
                mpm_scratch_pool_destroy(pool);
                return MPM_ERR_COMPILE;
            }
            pool->workers[w].scratch = clone;
            pool->workers[w].scratch_bytes = scratch_bytes;
            pool->workers[w].worker_id = w;
        }

        *out_pool = pool;
        return MPM_OK;
    }
#endif
}

enum mpm_status mpm_scratch_pool_grow(struct mpm_scratch_pool *pool, const struct mpm_group_db *db)
{
    if (pool == NULL || db == NULL || pool->worker_count == 0U || db->buffer_count == 0U) {
        return MPM_ERR_ARGUMENT;
    }

#if !defined(MPM_HAVE_LIBHS)
    return MPM_ERR_UNAVAILABLE;
#else
    {
        hs_scratch_t **next;
        uint32_t w;
        uint32_t built = 0U;

        next = calloc(pool->worker_count, sizeof(*next));
        if (next == NULL) {
            return MPM_ERR_COMPILE;
        }
        /* 先在副本上克隆并扩展，全部成功后再原子替换，避免失败时破坏旧 scratch */
        for (w = 0U; w < pool->worker_count; w++) {
            if (pool->workers[w].scratch != NULL) {
                if (hs_clone_scratch(pool->workers[w].scratch, &next[w]) != HS_SUCCESS) {
                    goto fail;
                }
            }
            built = w + 1U;
            if (alloc_master_scratch(db, &next[w]) != MPM_OK) {
                goto fail;
            }
        }

        for (w = 0U; w < pool->worker_count; w++) {
            size_t new_bytes = 0U;
            if (pool->workers[w].scratch != NULL) {
                hs_free_scratch(pool->workers[w].scratch);
            }
            pool->workers[w].scratch = next[w];
            if (hs_scratch_size(pool->workers[w].scratch, &new_bytes) == HS_SUCCESS) {
                pool->workers[w].scratch_bytes = new_bytes;
            }
        }
        free(next);
        return MPM_OK;

    fail:
        for (w = 0U; w < built; w++) {
            if (next[w] != NULL) {
                hs_free_scratch(next[w]);
            }
        }
        free(next);
        return MPM_ERR_COMPILE;
    }
#endif
}

void mpm_scratch_pool_destroy(struct mpm_scratch_pool *pool)
{
    uint32_t w;

    if (pool == NULL) {
        return;
    }
    if (pool->workers != NULL) {
#if defined(MPM_HAVE_LIBHS)
        for (w = 0U; w < pool->worker_count; w++) {
            if (pool->workers[w].scratch != NULL) {
                hs_free_scratch(pool->workers[w].scratch);
                pool->workers[w].scratch = NULL;
            }
        }
#else
        (void)w;
#endif
        free(pool->workers);
        pool->workers = NULL;
    }
    free(pool);
}

struct mpm_worker_scratch *mpm_scratch_pool_get(struct mpm_scratch_pool *pool, uint32_t worker_id)
{
    if (pool == NULL || pool->workers == NULL || worker_id >= pool->worker_count) {
        return NULL;
    }
    return &pool->workers[worker_id];
}

uint32_t mpm_scratch_pool_workers(const struct mpm_scratch_pool *pool)
{
    return pool != NULL ? pool->worker_count : 0U;
}

size_t mpm_worker_scratch_bytes(const struct mpm_worker_scratch *ws)
{
    return ws != NULL ? ws->scratch_bytes : 0U;
}

uint64_t mpm_worker_scratch_scans(const struct mpm_worker_scratch *ws)
{
    return ws != NULL ? ws->scans : 0U;
}

uint64_t mpm_worker_scratch_matches(const struct mpm_worker_scratch *ws)
{
    return ws != NULL ? ws->matches : 0U;
}

uint64_t mpm_worker_scratch_limit_drops(const struct mpm_worker_scratch *ws)
{
    return ws != NULL ? ws->limit_drops : 0U;
}

enum mpm_status mpm_group_scan_block(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                                     uint16_t buffer_id, const uint8_t *data, size_t len,
                                     mpm_match_cb cb, void *user_ctx, uint32_t *match_count)
{
    if (match_count != NULL) {
        *match_count = 0U;
    }
    if (db == NULL || ws == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS ||
        (data == NULL && len != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    if (len > MPM_GROUP_MAX_SCAN_BYTES) {
        ws->limit_drops++;
        return MPM_ERR_LIMIT;
    }
    /* 该缓冲区无已编译规则：热路径 O(1) 快速跳过 */
    if (!db->slots[buffer_id].present) {
        return MPM_OK;
    }
    if (db->slots[buffer_id].mode != (uint8_t)MPM_MODE_BLOCK) {
        return MPM_ERR_ARGUMENT;
    }

#if !defined(MPM_HAVE_LIBHS)
    (void)cb;
    (void)user_ctx;
    return MPM_ERR_UNAVAILABLE;
#else
    {
        struct mpm_scan_trampoline tr;
        const uint8_t *scan_ptr = (len == 0U) ? (const uint8_t *)"" : data;
        hs_error_t rc;

        if (ws->scratch == NULL || db->slots[buffer_id].db == NULL) {
            return MPM_ERR_ARGUMENT;
        }
        tr.cb = cb;
        tr.user_ctx = user_ctx;
        tr.count = 0U;

        rc = hs_scan(db->slots[buffer_id].db, (const char *)scan_ptr, (unsigned int)len, 0U,
                     ws->scratch, mpm_on_match, &tr);
        ws->scans++;
        ws->matches += tr.count;
        if (match_count != NULL) {
            *match_count = tr.count;
        }
        if (rc == HS_SUCCESS || rc == HS_SCAN_TERMINATED) {
            return MPM_OK;
        }
        return MPM_ERR_SCAN;
    }
#endif
}

enum mpm_status mpm_group_scan_buf(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                                   const struct detect_buf *buf, mpm_match_cb cb, void *user_ctx,
                                   uint32_t *match_count)
{
    if (match_count != NULL) {
        *match_count = 0U;
    }
    if (buf == NULL || (buf->data == NULL && buf->length != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    return mpm_group_scan_block(db, ws, buf->buffer_id, buf->data, buf->length, cb, user_ctx,
                                match_count);
}
