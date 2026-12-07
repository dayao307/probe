/* 还原、降级及仓库单元测试。author : devin_ai */
#define _GNU_SOURCE

#include "file_test_util.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "../proto/ftp/ftp.h"
#include "../proto/http/http.h"
#include "../proto/smtp/mail.h"

struct results {
    unsigned count;
    struct file_result last;
};

static void capture(void *arg, const struct file_result *r)
{
    struct results *results = arg;
    results->count++;
    results->last = *r;
}

static struct file_restore_config config(struct results *res)
{
    struct file_restore_config c = file_test_config();
    c.complete = capture;
    c.arg = res;
    return c;
}

static const char sha[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
static const uint8_t abc[] = "abc";

static void check_hash(const struct file_result *r)
{
    assert_int_equal(r->size, 3);
    assert_string_equal(r->md5, "900150983cd24fb0d6963f7d28e17f72");
    assert_string_equal(r->sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_string_equal(r->sha256, sha);
}

static void mail_abc(struct file_restore *r, unsigned proto, unsigned flags)
{
    struct mail_file_event e = {
        .type = MAIL_FILE_BEGIN,
        .proto = proto,
        .session_id = 6U,
        .txn_seq = 2U,
        .filename = {"../../anything.exe", 18U, false},
    };
    e.file_id = file_restore_mail(r, &e);
    assert_true(e.file_id != 0U);
    e.type = MAIL_FILE_DATA;
    e.data = abc;
    e.length = 1U;
    (void)file_restore_mail(r, &e);
    e.offset = 1U;
    e.data++;
    e.length = 2U;
    (void)file_restore_mail(r, &e);
    e.type = MAIL_FILE_END;
    e.size = 3U;
    e.flags = flags;
    (void)file_restore_mail(r, &e);
}

static void test_mail_repository(void **state)
{
    (void)state;
    struct results res = {0};
    struct file_restore_config c = config(&res);
    char dir[] = "/tmp/probe-file-XXXXXX";
    assert_non_null(mkdtemp(dir));
    c.directory = dir;
    c.repository_bytes = 3U;
    c.repository_files = 1U;
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    assert_null(file_restore_create(&c));
    mail_abc(r, MAIL_SMTP, 0U);
    mail_abc(r, MAIL_POP3, MAIL_FILE_F_TRUNCATED);
    assert_int_equal(file_restore_drain(r, 32U, 0U), 8);
    assert_int_equal(res.count, 1);
    assert_true(res.last.stored);
    check_hash(&res.last);
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.incomplete, 1);
    file_restore_destroy(r);

    char name[128];
    (void)snprintf(name, sizeof(name), "%s/%s", dir, sha);
    FILE *f = fopen(name, "rb");
    assert_non_null(f);
    uint8_t bytes[4];
    assert_int_equal(fread(bytes, 1U, sizeof(bytes), f), 3);
    assert_memory_equal(bytes, abc, 3);
    assert_int_equal(fclose(f), 0);

    r = file_restore_create(&c);
    assert_non_null(r);
    mail_abc(r, MAIL_IMAP, 0U);
    struct mail_file_event empty = {.type = MAIL_FILE_BEGIN};
    empty.file_id = file_restore_mail(r, &empty);
    empty.type = MAIL_FILE_END;
    (void)file_restore_mail(r, &empty);
    assert_int_equal(file_restore_drain(r, 32U, 0U), 6U);
    assert_int_equal(res.count, 3);
    assert_false(res.last.stored);
    assert_int_equal(res.last.size, 0U);
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.repository_full, 1);
    file_restore_destroy(r);
    assert_int_equal(unlink(name), 0);
    assert_int_equal(rmdir(dir), 0);
}

static void test_repository_not_writable(void **state)
{
    (void)state;
    if (geteuid() == 0U) {
        skip();
    }
    char dir[] = "/tmp/probe-file-ro-XXXXXX";
    assert_non_null(mkdtemp(dir));
    assert_int_equal(chmod(dir, 0500), 0);
    struct file_restore_config c = file_test_config();
    c.directory = dir;
    c.repository_bytes = 3U;
    c.repository_files = 1U;
    struct file_restore *r = file_restore_create(&c);
    const bool opened = r != NULL;
    file_restore_destroy(r);
    assert_int_equal(chmod(dir, 0700), 0);
    assert_int_equal(rmdir(dir), 0);
    assert_false(opened);
}

static void http_range(struct file_restore *r, uint64_t from, uint64_t to, const uint8_t *data)
{
    static const uint8_t host[] = "test";
    static const uint8_t uri[] = "/a";
    struct http_file_event e = {
        .type = HTTP_FILE_BEGIN,
        .flags = HTTP_FILE_F_RANGE,
        .status = 206U,
        .session_id = 18U,
        .txn_seq = (uint32_t)from + 1U,
        .direction = 1U,
        .host = {host, 4U, false},
        .uri_path = {uri, 2U, false},
        .range_start = from,
        .range_end = to,
        .range_total = 3U,
    };
    e.file_id = file_restore_http(r, &e);
    assert_true(e.file_id != 0U);
    e.type = HTTP_FILE_DATA;
    e.length = (uint32_t)(to + 1U - from);
    e.data = data;
    (void)file_restore_http(r, &e);
    e.type = HTTP_FILE_END;
    e.size = e.length;
    (void)file_restore_http(r, &e);
}

static void test_http_ranges(void **state)
{
    (void)state;
    struct results res = {0};
    const struct file_restore_config c = config(&res);
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    http_range(r, 1U, 2U, abc + 1U);
    assert_int_equal(file_restore_drain(r, 10U, 1U), 3);
    assert_int_equal(res.count, 0);
    http_range(r, 0U, 1U, abc);
    assert_int_equal(file_restore_drain(r, 10U, 2U), 3);
    assert_int_equal(res.count, 1);
    check_hash(&res.last);
    http_range(r, 1U, 2U, abc + 1U);
    http_range(r, 0U, 1U, (const uint8_t *)"ax");
    assert_int_equal(file_restore_drain(r, 10U, 3U), 6);
    assert_int_equal(res.count, 1);
    file_restore_destroy(r);
}

static void test_http_multipart_upload(void **state)
{
    (void)state;
    static const uint8_t type[] = "Multipart/Form-Data; boundary=b";
    static const uint8_t body[] = "--b\r\nContent-Disposition: form-data; name=\"f\"; "
                                  "filename=\"a.txt\"\r\n\r\nabc\r\n--b--\r\n";
    struct results res = {0};
    const struct file_restore_config c = config(&res);
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    struct http_file_event e = {
        .type = HTTP_FILE_BEGIN,
        .session_id = 18U,
        .txn_seq = 1U,
        .content_type = {type, sizeof(type) - 1U, false},
    };
    e.file_id = file_restore_http(r, &e);
    if (e.file_id != 0U) {
        e.type = HTTP_FILE_DATA;
        e.data = body;
        e.length = sizeof(body) - 1U;
        (void)file_restore_http(r, &e);
        e.type = HTTP_FILE_END;
        e.size = e.length;
        (void)file_restore_http(r, &e);
    }
    (void)file_restore_drain(r, 8U, 0U);
    assert_int_equal(res.count, 0);
    assert_int_equal(e.file_id, 0);
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.http_multipart_skipped, 1);
    file_restore_destroy(r);
}

static void test_http_multipart_reversed(void **state)
{
    (void)state;
    static const uint8_t type[] = "multipart/form-data; boundary=b";
    static const uint8_t body[] = "--b\r\nContent-Disposition: form-data; name=\"f\"; "
                                  "filename=\"a.txt\"\r\n\r\nabc\r\n--b--\r\n";
    struct results res = {0};
    const struct file_restore_config c = config(&res);
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    struct http_file_event e = {
        .type = HTTP_FILE_BEGIN,
        .session_id = 18U,
        .txn_seq = 1U,
        .direction = 1U,
        .content_type = {type, sizeof(type) - 1U, false},
    };
    assert_int_equal(file_restore_http(r, &e), 0);
    e.direction = 0U;
    e.status = 200U;
    e.file_id = file_restore_http(r, &e);
    assert_true(e.file_id != 0U);
    e.status = 0U;
    e.type = HTTP_FILE_DATA;
    e.data = body;
    e.length = sizeof(body) - 1U;
    (void)file_restore_http(r, &e);
    e.type = HTTP_FILE_END;
    e.size = e.length;
    (void)file_restore_http(r, &e);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 3);
    assert_int_equal(res.count, 1);
    assert_false(res.last.upload);
    assert_int_equal(res.last.size, sizeof(body) - 1U);
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.http_multipart_skipped, 1);
    file_restore_destroy(r);
}

static void ftp_part(struct file_restore *r, uint32_t seq, const char *name, uint64_t offset,
                     const uint8_t *data, uint32_t len, enum ftp_state end)
{
    struct ftp_record rec = {
        .session_id = 9U, .data_session_id = seq + 100U, .txn_seq = seq, .mode = FTP_PASSIVE};
    rec.name.len = (uint16_t)strlen(name);
    assert_true(rec.name.len < sizeof(rec.filename));
    memcpy(rec.filename, name, rec.name.len);
    struct ftp_file e = {.action = FTP_FILE_BEGIN, .offset = offset, .record = &rec};
    file_restore_ftp(r, &e);
    e.action = FTP_FILE_DATA;
    e.length = len;
    e.data = data;
    file_restore_ftp(r, &e);
    e.action = FTP_FILE_END;
    e.offset += len;
    e.state = end;
    file_restore_ftp(r, &e);
}

static void test_ftp_resume(void **state)
{
    (void)state;
    struct results res = {0};
    const struct file_restore_config c = config(&res);
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    ftp_part(r, 1U, "/bin", 0U, abc, 1U, FTP_INCOMPLETE);
    ftp_part(r, 2U, "/bin", 1U, abc + 1U, 2U, FTP_COMPLETE);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 6);
    assert_int_equal(res.count, 1);
    check_hash(&res.last);
    ftp_part(r, 3U, "/bin", 1U, abc + 1U, 2U, FTP_COMPLETE);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 3);
    assert_int_equal(res.count, 1);
    assert_int_equal(file_restore_drain(r, 8U, 100U), 0);
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.expired, 1);
    file_restore_destroy(r);
}

static void test_ftp_relative_resume(void **state)
{
    (void)state;
    struct results res = {0};
    const struct file_restore_config c = config(&res);
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    ftp_part(r, 1U, "bin", 0U, abc, 1U, FTP_INCOMPLETE);
    ftp_part(r, 2U, "bin", 1U, (const uint8_t *)"xy", 2U, FTP_COMPLETE);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 6);
    assert_int_equal(res.count, 0);
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.ftp_relative_resume_skipped, 1);
    ftp_part(r, 3U, "bin", 0U, abc, 3U, FTP_COMPLETE);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 3);
    assert_int_equal(res.count, 1);
    check_hash(&res.last);
    file_restore_destroy(r);
}

static void test_smb_write(void **state)
{
    (void)state;
    struct results res = {0};
    const struct file_restore_config c = config(&res);
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    struct smb_file_chunk e = {
        .phase = SMB_FILE_BEGIN, .has_key = true, .key = {.session_id = 5U, .smb_session_id = 2U}};
    file_restore_smb(r, &e);
    e.phase = SMB_FILE_DATA;
    e.data = abc;
    e.len = 1U;
    file_restore_smb(r, &e);
    e.offset = 1U;
    e.message_id = 7U;
    e.has_key = false;
    e.write = true;
    e.len = 3U;
    e.data = (const uint8_t *)"bcX";
    file_restore_smb(r, &e);
    e.has_key = true;
    e.phase = SMB_FILE_WRITE_RESULT;
    e.len = 2U;
    file_restore_smb(r, &e);
    e.phase = SMB_FILE_DATA;
    e.message_id++;
    e.offset = 3U;
    e.len = 1U;
    file_restore_smb(r, &e);
    e.phase = SMB_FILE_WRITE_RESULT;
    e.state = SMB_INCOMPLETE;
    e.len = 0U;
    file_restore_smb(r, &e);
    e.phase = SMB_FILE_END;
    e.state = SMB_COMPLETE;
    e.write = false;
    file_restore_smb(r, &e);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 7);
    assert_int_equal(res.count, 1);
    assert_true(res.last.upload);
    check_hash(&res.last);
    file_restore_destroy(r);
}

static void test_limits(void **state)
{
    (void)state;
    struct results res = {0};
    struct file_restore_config c = config(&res);
    c.max_bytes = 2U;
    struct file_restore *r = file_restore_create(&c);
    assert_non_null(r);
    mail_abc(r, MAIL_SMTP, 0U);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 4U);
    struct file_restore_stats stats;
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.size_limit, 1);
    assert_int_equal(res.count, 0);
    file_restore_destroy(r);

    c.max_bytes = 3U;
    c.queue_slots = 3U;
    r = file_restore_create(&c);
    assert_non_null(r);
    mail_abc(r, MAIL_SMTP, 0U);
    assert_int_equal(file_restore_drain(r, 8U, 0U), 3U);
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.queue_drops, 1);
    assert_int_equal(res.count, 0);
    file_restore_destroy(r);

    c.queue_slots = 16U;
    c.active_files = 2U;
    c.magic_mask = 1U << FILE_PDF;
    r = file_restore_create(&c);
    assert_non_null(r);
    for (unsigned i = 0U; i < 3U; ++i) {
        struct mail_file_event e = {.type = MAIL_FILE_BEGIN};
        (void)file_restore_mail(r, &e);
    }
    assert_int_equal(file_restore_drain(r, 8U, 0U), 3U);
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.active_full, 1);
    (void)file_restore_drain(r, 8U, 100U);
    mail_abc(r, MAIL_SMTP, 0U);
    (void)file_restore_drain(r, 8U, 100U);
    file_restore_read_stats(r, &stats);
    assert_int_equal(stats.filtered, 1);
    file_restore_destroy(r);
}

static void test_magic(void **state)
{
    (void)state;
    uint8_t pe[68] = {'M', 'Z', [60] = 64U, [64] = 'P', 'E'};
    assert_int_equal(file_restore_magic(pe, sizeof(pe)), FILE_PE);
    assert_int_equal(file_restore_magic(pe, sizeof(pe) - 1U), FILE_UNKNOWN);
    assert_int_equal(file_restore_magic((const uint8_t *)"\x7f"
                                                         "ELF",
                                        4),
                     FILE_ELF);
    assert_int_equal(file_restore_magic((const uint8_t *)"%PDF-", 5), FILE_PDF);
    assert_int_equal(file_restore_magic((const uint8_t *)"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8),
                     FILE_OFFICE_OLE);
    assert_int_equal(file_restore_magic((const uint8_t *)"PK\x03\x04", 4), FILE_ZIP);
    assert_int_equal(file_restore_magic((const uint8_t *)"#!", 2), FILE_SCRIPT);
    assert_int_equal(file_restore_magic(NULL, 0), FILE_UNKNOWN);
}

int main(void)
{
    if (smb_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mail_repository),
        cmocka_unit_test(test_http_ranges),
        cmocka_unit_test(test_ftp_resume),
        cmocka_unit_test(test_ftp_relative_resume),
        cmocka_unit_test(test_smb_write),
        cmocka_unit_test(test_limits),
        cmocka_unit_test(test_magic),
        cmocka_unit_test(test_http_multipart_upload),
        cmocka_unit_test(test_http_multipart_reversed),
        cmocka_unit_test(test_repository_not_writable),
    };
    const int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
