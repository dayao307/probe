/* author : devin_ai */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mpm_engine.h"

/* 序列化库路径：头检查、反序列化、块扫描 / Serialized image path */
static void fuzz_image(const uint8_t *data, size_t size)
{
    struct mpm_serial_info info;
    struct mpm_group_db *db = NULL;
    struct mpm_compile_error err;

    (void)mpm_serial_inspect(data, size, &info);
    if (mpm_group_deserialize(data, size, &db, &err) == MPM_OK && db != NULL) {
        struct mpm_scratch_pool *pool = NULL;
        if (mpm_scratch_pool_create(db, 1U, &pool) == MPM_OK && pool != NULL) {
            struct mpm_worker_scratch *ws = mpm_scratch_pool_get(pool, 0U);
            uint32_t matches = 0U;
            uint16_t buf_id;

            for (buf_id = 0U; buf_id < MPM_GROUP_MAX_BUFFERS; buf_id++) {
                if (mpm_group_has_buffer(db, buf_id) &&
                    mpm_group_buffer_mode(db, buf_id) == MPM_MODE_BLOCK) {
                    (void)mpm_group_scan_block(db, ws, buf_id, data, size > 256U ? 256U : size,
                                               NULL, NULL, &matches);
                }
            }
            mpm_scratch_pool_destroy(pool);
        }
        mpm_group_destroy(db);
    }
}

/*
 * 规则文本路径：首字节选择各缓冲区模式，编译后用输入自身做分段流扫描。
 * Rule text path: compile the input as rules, then stream-scan the input in chunks.
 */
static void fuzz_rules(const uint8_t *data, size_t size)
{
    uint8_t modes[MPM_GROUP_MAX_BUFFERS];
    struct mpm_group_db *db = NULL;
    struct mpm_scratch_pool *sp = NULL;
    struct mpm_stream_pool *stp = NULL;
    struct mpm_stream_pool_config cfg = {2U, 1U, 512U};
    struct mpm_rules_stats rs;
    struct mpm_compile_error err;
    uint16_t b;

    if (size < 2U || size > 8192U) {
        return;
    }
    memset(modes, MPM_MODE_BLOCK, sizeof(modes));
    for (b = 0U; b < 8U; b++) {
        if ((data[1] & (1U << b)) != 0U) {
            modes[b] = MPM_MODE_STREAM;
        }
    }
    if (mpm_rules_compile_text(data + 2U, size - 2U, modes, sizeof(modes), MPM_MODE_BLOCK, &db, &rs,
                               &err) != MPM_OK) {
        return;
    }
    if (mpm_scratch_pool_create(db, 1U, &sp) == MPM_OK &&
        mpm_stream_pool_create(db, &cfg, &stp) == MPM_OK) {
        struct mpm_worker_scratch *ws = mpm_scratch_pool_get(sp, 0U);
        struct mpm_session_stream *s1 = mpm_stream_acquire(stp);
        struct mpm_session_stream *s2 = mpm_stream_acquire(stp);
        size_t chunk = 1U + (size_t)(data[0] & 0x3FU);
        size_t off;
        uint32_t n = 0U;

        for (off = 0U; off < size; off += chunk) {
            size_t len = size - off < chunk ? size - off : chunk;
            for (b = 0U; b < 8U; b++) {
                if (mpm_group_has_buffer(db, b) &&
                    mpm_group_buffer_mode(db, b) == MPM_MODE_STREAM) {
                    (void)mpm_stream_scan(s1, ws, b, data + off, len, NULL, NULL, &n);
                    (void)mpm_stream_scan(s2, ws, b, data + size - off - len, len, NULL, NULL, &n);
                }
            }
        }
        (void)mpm_stream_release(s1, ws, NULL, NULL, &n);
        (void)mpm_stream_release(s2, NULL, NULL, NULL, &n);
    }
    mpm_stream_pool_destroy(stp);
    mpm_scratch_pool_destroy(sp);
    mpm_group_destroy(db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size >= 4U && memcmp(data, "PMPM", 4U) == 0) {
        fuzz_image(data, size);
    } else {
        fuzz_rules(data, size);
    }
    return 0;
}
