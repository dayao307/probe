/* MIME 多层解析、Base64/QP 解码与附件还原钩子单元测试。author : devin_ai */
#include "mail_test_util.h"

#include <stdio.h>

#define S MAIL_SMTP_APP_ID
#define P MAIL_POP3_APP_ID
#define I MAIL_IMAP_APP_ID

static void run_nested_mime(uint32_t step)
{
    file_fill_hashes = true;
    feed_step(S, 1U, "220 mx.example.test ESMTP\r\n", step);
    feed_step(S, 0U, "MAIL FROM:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\n",
              step);
    feed_step(S, 1U, "250 ok\r\n250 ok\r\n354 go\r\n", step);
    feed_step(S, 0U,
              "From: alice@example.test\r\n"
              "Subject: nested mime\r\n"
              "Content-Type: multipart/mixed; boundary=\"OUTER_B\"\r\n"
              "\r\n"
              "ignored preamble\r\n"
              "--OUTER_B\r\n"
              "Content-Type: multipart/alternative; boundary=INNER_B\r\n"
              "\r\n"
              "--INNER_B\r\n"
              "Content-Type: text/plain; charset=utf-8\r\n"
              "Content-Transfer-Encoding: quoted-printable\r\n"
              "\r\n"
              "Hello=20=\r\n"
              "World=21\r\n"
              "--INNER_B\r\n"
              "Content-Type: text/html\r\n"
              "Content-Transfer-Encoding: base64\r\n"
              "\r\n"
              "PGI+aGk8L2I+\r\n"
              "--INNER_B--\r\n"
              "--OUTER_B\r\n"
              "Content-Type: application/pdf; name=\"fallback.pdf\"\r\n"
              "Content-Disposition: attachment;\r\n"
              " filename*=UTF-8''%E6%8A%A5%E5%91%8A.pdf\r\n"
              "Content-Transfer-Encoding: base64\r\n"
              "\r\n"
              "JVBERi0xLjQK\r\n"
              "JSVFT0YK\r\n"
              "--OUTER_B\r\n"
              "Content-Type: message/rfc822\r\n"
              "\r\n"
              "From: inner@example.test\r\n"
              "Subject: forwarded\r\n"
              "Content-Type: multipart/mixed; boundary=\"FWD_B\"\r\n"
              "\r\n"
              "--FWD_B\r\n"
              "Content-Type: text/plain\r\n"
              "Content-Disposition: attachment; filename*0*=UTF-8''%E6%B5%8B; "
              "filename*1*=%E8%AF%95.txt\r\n"
              "Content-Transfer-Encoding: quoted-printable\r\n"
              "\r\n"
              "line1=0Aline=\r\n"
              "2=3D42\r\n"
              "--FWD_B--\r\n"
              "--OUTER_B--\r\n"
              "epilogue\r\n"
              ".\r\n",
              step);
    feed_step(S, 1U, "250 queued\r\n", step);
    finish();
}

static void check_nested_mime(void)
{
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.state, MAIL_COMPLETE);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "nested mime");
    /* 解码后的 text/plain + text/html 正文经 MAIL_BUF_BODY 推送。 */
    assert_int_equal(body_len, strlen("Hello World!<b>hi</b>"));
    assert_memory_equal(body_buf, "Hello World!<b>hi</b>", body_len);

    assert_int_equal(file_count, 2U);
    assert_true(files[0].ended && files[1].ended);
    assert_string_equal(files[0].filename, "报告.pdf");
    assert_string_equal(files[0].content_type, "application/pdf");
    assert_int_equal(files[0].encoding, MAIL_CTE_BASE64);
    assert_int_equal(files[0].end_flags, MAIL_FILE_F_DECODED);
    assert_int_equal(files[0].captured, strlen("%PDF-1.4\n%%EOF\n"));
    assert_memory_equal(files[0].data, "%PDF-1.4\n%%EOF\n", files[0].captured);

    assert_string_equal(files[1].filename, "测试.txt");
    assert_string_equal(files[1].content_type, "text/plain");
    assert_int_equal(files[1].encoding, MAIL_CTE_QUOTED_PRINTABLE);
    assert_int_equal(files[1].end_flags, MAIL_FILE_F_DECODED);
    assert_int_equal(files[1].captured, strlen("line1\nline2=42"));
    assert_memory_equal(files[1].data, "line1\nline2=42", files[1].captured);

    assert_int_equal(mails[0].r.attachment_count, 2U);
    assert_false(mails[0].r.attachments_truncated);
    assert_string_equal(mails[0].attach[0].name, "报告.pdf");
    assert_string_equal(mails[0].attach[0].mime, "application/pdf");
    assert_int_equal(mails[0].attach[0].size, strlen("%PDF-1.4\n%%EOF\n"));
    assert_int_equal(mails[0].attach[0].file_id, files[0].id);
    assert_string_equal(mails[0].attach[0].md5, "0123456789abcdef0123456789abcdef");

    assert_string_equal(mails[0].attach[1].name, "测试.txt");
    assert_int_equal(mails[0].attach[1].size, strlen("line1\nline2=42"));
    assert_int_equal(mails[0].attach[1].file_id, files[1].id);
    const struct mail_stats *st = mail_worker_stats(worker);
    assert_int_equal(st->attachments, 2U);
    assert_int_equal(st->file_begin, 2U);
    assert_int_equal(st->file_end, 2U);
    assert_int_equal(st->file_truncated, 0U);
}

static void nested_multipart_and_byte_split(void **state)
{
    (void)state;
    run_nested_mime(0U);
    check_nested_mime();
    fixture_teardown(state);
    fixture_setup(state);
    run_nested_mime(1U);
    check_nested_mime();
}

static void filenames_and_inline_and_json_escape(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\nRCPT TO:<b@x.test>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n250 ok\r\n354 go\r\n", 0U);
    feed_step(S, 0U,
              "Content-Type: multipart/mixed; boundary=B1\r\n\r\n"
              "--B1\r\n"
              "Content-Type: image/png; name=\"logo.png\"\r\n"
              "Content-Transfer-Encoding: base64\r\n\r\n"
              "iVBORw0K\r\n"
              "--B1\r\n"
              "Content-Type: application/octet-stream\r\n"
              "Content-Disposition: inline; filename=\"=?UTF-8?B?5rWL6K+V?=_\\\"q\\\".bin\"\r\n"
              "Content-Transfer-Encoding: 7bit\r\n\r\n"
              "raw-bytes\r\n"
              "--B1--\r\n.\r\n",
              0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.attachment_count, 2U);
    assert_string_equal(mails[0].attach[0].name, "logo.png");
    assert_string_equal(mails[0].attach[0].mime, "image/png");
    assert_int_equal(files[0].captured, 6U);
    assert_string_equal(mails[0].attach[1].name, "测试_\"q\".bin");
    assert_int_equal(files[1].captured, 9U);
    assert_memory_equal(files[1].data, "raw-bytes", 9U);
}

static void long_line_and_bdat_across_boundary(void **state)
{
    (void)state;
    /* 单行 1600 字节无换行的 Base64 附件（解码后 1200 字节 'A'），经 BDAT 两块切分。 */
    char msg[4096];
    char b64[1601];
    for (unsigned i = 0U; i < 1600U; i += 4U) {
        memcpy(b64 + i, "QUFB", 4U); /* base64("AAA") */
    }
    b64[1600] = '\0';
    const int total = snprintf(msg, sizeof(msg),
                               "From: a@x.test\r\n"
                               "Content-Type: multipart/mixed; boundary=\"BDAT_B\"\r\n\r\n"
                               "--BDAT_B\r\n"
                               "Content-Disposition: attachment; filename=\"big.bin\"\r\n"
                               "Content-Transfer-Encoding: base64\r\n\r\n"
                               "%s\r\n"
                               "--BDAT_B--\r\n",
                               b64);
    assert_true(total > 0);
    /* 在 boundary 行中间切分 BDAT 块。 */
    const size_t cut = (size_t)total - 6U;
    char hdr1[64], hdr2[64];
    (void)snprintf(hdr1, sizeof(hdr1), "BDAT %zu\r\n", cut);
    (void)snprintf(hdr2, sizeof(hdr2), "BDAT %zu LAST\r\n", (size_t)total - cut);
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\nRCPT TO:<b@x.test>\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n250 ok\r\n", 0U);
    feed_step(S, 0U, hdr1, 0U);
    assert_true(mail_tcp_stream(worker, &flow, S, (const uint8_t *)msg, (uint32_t)cut, 0U, ++now) !=
                PROTO_PARSE_REJECT);
    feed_step(S, 1U, "250 chunk\r\n", 0U);
    feed_step(S, 0U, hdr2, 0U);
    assert_true(mail_tcp_stream(worker, &flow, S, (const uint8_t *)msg + cut,
                                (uint32_t)((size_t)total - cut), 0U, ++now) != PROTO_PARSE_REJECT);
    feed_step(S, 1U, "250 done\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(file_count, 1U);
    assert_true(files[0].ended);
    assert_int_equal(files[0].end_size, 1200U);
    assert_int_equal(files[0].captured, 1200U);
    for (unsigned i = 0U; i < 1200U; i++) {
        assert_int_equal(files[0].data[i], 'A');
    }
}

static void depth_limit_and_outer_jump_and_errors(void **state)
{
    (void)state;
    char msg[4096];
    int n = snprintf(msg, sizeof(msg),
                     "From: a@x.test\r\nContent-Type: multipart/mixed; boundary=L0\r\n\r\n");
    for (unsigned d = 0U; d < MAIL_MIME_DEPTH_MAX; d++) {
        n += snprintf(msg + n, sizeof(msg) - (size_t)n,
                      "--L%u\r\nContent-Type: multipart/mixed; boundary=L%u\r\n\r\n", d, d + 1U);
    }
    /* 超深一层被跳过，随后直接跳回最外层 --L0，并附带一个非法 Base64 附件。 */
    n += snprintf(
        msg + n, sizeof(msg) - (size_t)n,
        "--L%u\r\nContent-Disposition: attachment; filename=\"deep.bin\"\r\n\r\nignored\r\n"
        "--L0\r\n"
        "Content-Disposition: attachment; filename=\"bad.bin\"\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n"
        "Zm9v!!!YmFy\r\n"
        "--L0--\r\n.\r\n",
        MAIL_MIME_DEPTH_MAX);
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n354 go\r\n", 0U);
    feed_step(S, 0U, msg, 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mail_worker_stats(worker)->mime_depth_limit, 1U);
    assert_int_equal(mail_worker_stats(worker)->mime_decode_errors, 1U);
    assert_int_equal(file_count, 1U);
    assert_string_equal(files[0].filename, "bad.bin");
    assert_true((files[0].end_flags & MAIL_FILE_F_ERROR) != 0U);
    assert_memory_equal(files[0].data, "foobar", 6U);
}

static int limited_setup(void **state)
{
    (void)state;
    struct mail_config cfg;
    mail_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.attach_limit = 1U;
    cfg.attach_max_bytes = 5U;
    cfg.body_detect_max = 4U;
    return fixture_setup_cfg(&cfg);
}

static void limits_and_reject_and_gap(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n354 go\r\n", 0U);
    feed_step(S, 0U,
              "Content-Type: multipart/mixed; boundary=LIM\r\n\r\n"
              "--LIM\r\nContent-Type: text/plain\r\n\r\n0123456789\r\n"
              "--LIM\r\nContent-Disposition: attachment; filename=\"a1.bin\"\r\n"
              "Content-Transfer-Encoding: 7bit\r\n\r\n123456789\r\n"
              "--LIM\r\nContent-Disposition: attachment; filename=\"a2.bin\"\r\n"
              "Content-Transfer-Encoding: 7bit\r\n\r\nxyz\r\n"
              "--LIM--\r\n.\r\n",
              0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(body_len, 4U);
    assert_true(body_truncated);
    assert_int_equal(mails[0].r.attachment_count, 1U);
    assert_true(mails[0].r.attachments_truncated);
    assert_int_equal(files[0].end_size, 5U);
    assert_true((files[0].end_flags & (MAIL_FILE_F_LIMIT | MAIL_FILE_F_TRUNCATED)) ==
                (MAIL_FILE_F_LIMIT | MAIL_FILE_F_TRUNCATED));
}

static void reject_and_early_close_and_gap(void **state)
{
    (void)state;
    /* 1. 回调返回 0 放弃还原时，不调用 DATA/END，仍记录附件元数据。 */
    file_reject_mode = true;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n354 go\r\n", 0U);
    feed_step(S, 0U,
              "Content-Type: application/pdf; name=\"skip.pdf\"\r\n"
              "Content-Transfer-Encoding: base64\r\n\r\nYWJj\r\n.\r\n",
              0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    /* 2. 传输中遇 gap 且未结束即关闭会话：必须配对发出 MAIL_FILE_END 并标 GAP|TRUNCATED。 */
    file_reject_mode = false;
    feed_step(S, 0U, "MAIL FROM:<b@x.test>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n354 go\r\n", 0U);
    feed_step(S, 0U,
              "Content-Type: multipart/mixed; boundary=G\r\n\r\n"
              "--G\r\nContent-Disposition: attachment; filename=\"cut.bin\"\r\n"
              "Content-Transfer-Encoding: 7bit\r\n\r\nabc",
              0U);
    mail_tcp_gap(worker, &flow, 0U, 10U, ++now);
    finish();
    assert_int_equal(mail_count, 2U);
    assert_int_equal(mails[0].r.attachment_count, 1U);
    assert_int_equal(mails[0].attach[0].file_id, 0U);
    assert_int_equal(mails[0].attach[0].size, 3U);
    assert_int_equal(file_count, 1U);
    assert_true(files[0].ended);
    assert_true((files[0].end_flags & (MAIL_FILE_F_GAP | MAIL_FILE_F_TRUNCATED)) ==
                (MAIL_FILE_F_GAP | MAIL_FILE_F_TRUNCATED));
    const struct mail_stats *st = mail_worker_stats(worker);
    assert_int_equal(st->file_begin, st->file_end);
}

static void pop3_and_imap_attachments(void **state)
{
    (void)state;
    /* POP3 RETR 附件 */
    feed_step(P, 1U, "+OK ready\r\n", 0U);
    feed_step(P, 0U, "RETR 1\r\n", 0U);
    feed_step(P, 1U,
              "+OK 200\r\n"
              "From: p@x.test\r\n"
              "Content-Type: multipart/mixed; boundary=P1\r\n\r\n"
              "--P1\r\nContent-Disposition: attachment; filename=\"pop.txt\"\r\n"
              "Content-Transfer-Encoding: base64\r\n\r\n"
              "cG9wMy1kYXRh\r\n"
              "--P1--\r\n.\r\n",
              1U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.attachment_count, 1U);
    assert_string_equal(mails[0].attach[0].name, "pop.txt");
    assert_int_equal(files[0].captured, 9U);
    assert_memory_equal(files[0].data, "pop3-data", 9U);

    /* IMAP FETCH BODY[HEADER] 不建空附件；FETCH BODY[] 还原附件。 */
    fixture_teardown(state);
    fixture_setup(state);
    static const char hdr_lit[] =
        "From: h@x.test\r\nContent-Type: application/pdf; name=\"onlyhdr.pdf\"\r\n\r\n";
    static const char full_lit[] =
        "From: i@x.test\r\nContent-Type: application/pdf; name=\"imap.pdf\"\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n"
        "aW1hcC1wZGY=\r\n";
    char cmd[256];
    feed_step(I, 1U, "* OK ready\r\n", 0U);
    feed_step(I, 0U, "A1 FETCH 1 BODY[HEADER]\r\n", 0U);
    (void)snprintf(cmd, sizeof(cmd), "* 1 FETCH (BODY[HEADER] {%zu}\r\n%s)\r\nA1 OK done\r\n",
                   strlen(hdr_lit), hdr_lit);
    feed_step(I, 1U, cmd, 0U);
    feed_step(I, 0U, "A2 FETCH 2 BODY[]\r\n", 0U);
    (void)snprintf(cmd, sizeof(cmd), "* 2 FETCH (BODY[] {%zu}\r\n%s)\r\nA2 OK done\r\n",
                   strlen(full_lit), full_lit);
    feed_step(I, 1U, cmd, 1U);
    finish();
    assert_int_equal(mail_count, 2U);
    assert_int_equal(mails[0].r.attachment_count, 0U);
    assert_int_equal(mails[1].r.attachment_count, 1U);
    assert_string_equal(mails[1].attach[0].name, "imap.pdf");
    assert_int_equal(file_count, 1U);
    assert_memory_equal(files[0].data, "imap-pdf", 8U);
}

int main(void)
{
    if (mail_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(nested_multipart_and_byte_split, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(filenames_and_inline_and_json_escape, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(long_line_and_bdat_across_boundary, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(depth_limit_and_outer_jump_and_errors, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(limits_and_reject_and_gap, limited_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(reject_and_early_close_and_gap, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(pop3_and_imap_attachments, fixture_setup, fixture_teardown),
    };
    const int failed = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return failed;
}
