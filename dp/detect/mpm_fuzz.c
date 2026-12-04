/* author : devin_ai */

#include <stddef.h>
#include <stdint.h>

#include "mpm_engine.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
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
    return 0;
}
