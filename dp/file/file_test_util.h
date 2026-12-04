#ifndef PROBE_FILE_TEST_UTIL_H
#define PROBE_FILE_TEST_UTIL_H

#include "../proto/smb/smb_test.h"
#include "file_restore.h"

static inline struct file_restore_config file_test_config(void)
{
    return (struct file_restore_config){
        .max_bytes = 65536U,
        .active_files = 12U,
        .queue_slots = 128U,
        .socket_id = SOCKET_ID_ANY,
        .idle_ns = 100U,
    };
}

#endif
