/* 文件偏移、分片与钩子状态的模糊测试。author : devin_ai */
#define _GNU_SOURCE

#include "file_test_util.h"

#include "../proto/http/http.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    return smb_test_eal() < 0 ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *p, size_t n)
{
    const struct file_restore_config cfg = file_test_config();
    struct file_restore *r = file_restore_create(&cfg);
    if (r == NULL) {
        return 0;
    }
    (void)file_restore_magic(p, n);
    struct http_file_event e = {.session_id = 1U, .type = HTTP_FILE_BEGIN};
    e.file_id = file_restore_http(r, &e);
    struct smb_file_chunk s = {
        .key = {.session_id = 2U, .smb_session_id = 3U},
        .phase = SMB_FILE_BEGIN,
        .has_key = true,
    };
    file_restore_smb(r, &s);
    for (unsigned i = 0U; i < 96U && n >= 4U; ++i) {
        const unsigned mode = p[0];
        const uint64_t offset = (uint64_t)p[1] << 8U | p[2];
        const uint32_t len = p[3] < n - 4U ? p[3] : (uint32_t)(n - 4U);
        e.offset = offset;
        e.size = offset;
        e.data = p + 4U;
        e.length = len;
        e.type = (mode % 8U) == 0U ? HTTP_FILE_END : HTTP_FILE_DATA;
        e.flags = (mode & 0x40U) != 0U ? HTTP_FILE_F_TRUNCATED : 0U;
        (void)file_restore_http(r, &e);
        s.offset = offset;
        s.len = len;
        s.message_id = mode & 7U;
        s.phase = (mode & 0x20U) != 0U ? SMB_FILE_WRITE_RESULT : SMB_FILE_DATA;
        s.data = p + 4U;
        s.write = (mode & 0x10U) != 0U;
        s.has_key = !s.write || (mode & 8U) != 0U;
        file_restore_smb(r, &s);
        p += 4U + len;
        n -= 4U + len;
        if ((mode & 0x80U) != 0U) {
            (void)file_restore_drain(r, 4U, i);
        }
    }
    s.phase = SMB_FILE_END;
    s.has_key = true;
    s.write = false;
    file_restore_smb(r, &s);
    (void)file_restore_drain(r, cfg.queue_slots, 1000U);
    file_restore_destroy(r);
    return 0;
}
