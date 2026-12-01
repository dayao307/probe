/* SMTP 解析单元测试。author : devin_ai */
#include "mail_test_util.h"

#define S MAIL_SMTP_APP_ID

static void session(uint32_t step)
{
    feed_step(S, 1U, "220 mx.example.test ESMTP\r\n", step);
    feed_step(S, 0U, "EHLO client.test\r\n", step);
    feed_step(S, 1U, "250-mx.example.test\r\n250 AUTH PLAIN LOGIN\r\n", step);
    /* base64("\0alice\0secret") */
    feed_step(S, 0U, "AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n", step);
    feed_step(S, 1U, "235 2.7.0 Authentication successful\r\n", step);
    feed_step(S, 0U, "MAIL FROM:<alice@example.test> SIZE=100\r\n", step);
    feed_step(S, 1U, "250 OK\r\n", step);
    feed_step(S, 0U, "RCPT TO:<bob@example.test>\r\nRCPT TO:<carol@example.test>\r\n", step);
    feed_step(S, 1U, "250 OK\r\n250 OK\r\n", step);
    feed_step(S, 0U, "DATA\r\n", step);
    feed_step(S, 1U, "354 End data with <CR><LF>.<CR><LF>\r\n", step);
    feed_step(S, 0U,
              "From: \"Alice, A\" <alice@example.test>\r\nTo: Bob <bob@example.test>\r\n"
              "Cc: dave@example.test (Dave), Erin <erin@example.test>\r\n"
              "Subject: =?UTF-8?B?5rWL6K+V?= =?UTF-8?Q?_mail?=\r\n  folded\r\n"
              "Message-ID: <m1@example.test>\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\n"
              "X-Mailer: probe-test\r\n\r\nbody\r\n..dot\r\n.\r\n",
              step);
    feed_step(S, 1U, "250 2.0.0 queued as 1234\r\n", step);
    feed_step(S, 0U, "QUIT\r\n", step);
    feed_step(S, 1U, "221 bye\r\n", step);
    finish();
}

static void check_session(void)
{
    assert_int_equal(auth_count, 1U);
    assert_string_equal(auths[0].user, "alice");
    assert_true(auths[0].r.success && auths[0].r.has_result);
    assert_int_equal(auths[0].r.txn_seq, 1U);
    assert_int_equal(mail_count, 1U);
    const struct cap_mail *m = &mails[0];
    assert_int_equal(m->r.state, MAIL_COMPLETE);
    assert_int_equal(m->r.txn_seq, 2U);
    assert_int_equal(m->r.proto, MAIL_SMTP);
    assert_string_equal(m->field[MAIL_F_FROM], "alice@example.test");
    assert_int_equal(m->r.to_count, 2U);
    assert_string_equal(m->to[0], "bob@example.test");
    assert_string_equal(m->to[1], "carol@example.test");
    assert_int_equal(m->r.cc_count, 2U);
    assert_string_equal(m->cc[0], "dave@example.test");
    assert_string_equal(m->cc[1], "erin@example.test");
    assert_string_equal(m->field[MAIL_F_SUBJECT], "测试 mail  folded");
    assert_string_equal(m->field[MAIL_F_MESSAGE_ID], "<m1@example.test>");
    assert_string_equal(m->field[MAIL_F_DATE], "Mon, 1 Jan 2024 00:00:00 +0000");
    assert_string_equal(m->field[MAIL_F_X_MAILER], "probe-test");
    assert_string_equal(m->field[MAIL_F_STATUS], "250 2.0.0 queued as 1234");
    assert_false(m->r.starttls);
    assert_true(m->r.has_resp);
    assert_true(m->r.size > 200U);
    assert_null(strstr(inspected, "AGFsaWNl"));
    assert_non_null(strstr(inspected, "MAIL FROM"));
}

static void full_session(void **state)
{
    (void)state;
    session(0U);
    check_session();
    const uint64_t size = mails[0].r.size;
    fixture_teardown(state);
    fixture_setup(state);
    session(1U);
    check_session();
    assert_int_equal(mails[0].r.size, size);
}

static void starttls(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx ESMTP\r\n", 0U);
    feed_step(S, 0U, "EHLO c\r\nSTARTTLS\r\n", 0U);
    feed_step(S, 1U, "250 mx\r\n220 2.0.0 Ready to start TLS\r\n", 0U);
    feed_step(S, 0U, "\x16\x03\x01\x02\x00MAIL FROM:<x@y>\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_true(mails[0].r.starttls);
    assert_int_equal(mails[0].r.state, MAIL_INCOMPLETE);
    assert_string_equal(mails[0].field[MAIL_F_STATUS], "220 2.0.0 Ready to start TLS");
    assert_int_equal(mail_worker_stats(worker)->starttls, 1U);
}

static void auth_login_failed(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "AUTH LOGIN\r\n", 0U);
    feed_step(S, 1U, "334 VXNlcm5hbWU6\r\n", 0U);
    feed_step(S, 0U, "Ym9i\r\n", 0U);
    feed_step(S, 1U, "334 UGFzc3dvcmQ6\r\n", 0U);
    feed_step(S, 0U, "aHVudGVyMg==\r\n", 0U);
    feed_step(S, 1U, "535 5.7.8 Authentication failed\r\n", 0U);
    finish();
    assert_int_equal(auth_count, 1U);
    assert_string_equal(auths[0].user, "bob");
    assert_false(auths[0].r.success);
    assert_string_equal(auths[0].reason, "535 5.7.8 Authentication failed");
    assert_null(strstr(inspected, "aHVudGVy"));
}

static void rejected_and_incomplete(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<spam@bad.test>\r\n", 0U);
    feed_step(S, 1U, "550 rejected\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@b.test>\r\nRCPT TO:<c@d.test>\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 2U);
    assert_int_equal(mails[0].r.state, MAIL_COMPLETE);
    assert_string_equal(mails[0].field[MAIL_F_STATUS], "550 rejected");
    assert_int_equal(mails[1].r.state, MAIL_INCOMPLETE);
    assert_string_equal(mails[1].to[0], "c@d.test");
    assert_int_equal(mail_worker_stats(worker)->rejected, 1U);
}

static void pipelined_eviction(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    for (unsigned i = 0U; i < MAIL_TXN_MAX + 1U; i++) {
        feed_step(S, 0U, "MAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\nSubject: s\r\n\r\nx\r\n.\r\n",
                  0U);
    }
    assert_int_equal(mail_worker_stats(worker)->evicted, 1U);
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.txn_seq, 1U);
    finish();
    assert_int_equal(mail_count, MAIL_TXN_MAX + 1U);
    for (unsigned i = 1U; i < mail_count; i++) {
        assert_int_equal(mails[i].r.state, MAIL_INCOMPLETE);
        assert_int_equal(mails[i].r.txn_seq, i + 1U);
    }
}

static void gap_resync(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@b>\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    feed_step(S, 0U, "RCPT TO:<c@d>\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    feed_step(S, 0U, "DATA\r\n", 0U);
    feed_step(S, 1U, "354 go\r\n", 0U);
    feed_step(S, 0U, "Subject: hello\r\nFrom: x", 0U);
    mail_tcp_gap(worker, &flow, 0U, 100U, ++now);
    feed_step(S, 0U, "lost tail\r\nbody\r\n.\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.state, MAIL_GAP);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "hello");
    assert_int_equal(mail_worker_stats(worker)->gaps, 1U);
}

static void bdat(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nBDAT 15\r\nSubject: hi\r\n\r\n", 0U);
    feed_step(S, 0U, "BDAT 3 LAST\r\nabc", 0U);
    feed_step(S, 1U, "250 ok\r\n250 ok\r\n250 ok\r\n250 done\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.state, MAIL_COMPLETE);
    assert_int_equal(mails[0].r.size, 18U);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "hi");
    assert_string_equal(mails[0].field[MAIL_F_STATUS], "250 done");
}

static int truncating_setup(void **state)
{
    (void)state;
    struct mail_config cfg;
    mail_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.subject_limit = 4U;
    cfg.to_limit = 1U;
    return fixture_setup_cfg(&cfg);
}

static void truncation_and_pool(void **state)
{
    (void)state;
    feed_step(S, 0U, "MAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nRCPT TO:<e@f>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n250 ok\r\n250 ok\r\n354 go\r\n", 0U);
    feed_step(S, 0U, "Subject: =?UTF-8?B?5rWL6K+V?=\r\n\r\n.\r\n", 0U);
    struct dp_flow other;
    dp_flow_init(&other, 0U, 9U);
    assert_int_equal(mail_tcp_stream(worker, &other, S, (const uint8_t *)"EHLO x\r\n", 8U, 0U, 1U),
                     PROTO_PARSE_LIMIT);
    assert_int_equal(mail_worker_stats(worker)->pool_full, 1U);
    mail_flow_close(worker, &other, 2U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "测");
    assert_true(mails[0].r.field[MAIL_F_SUBJECT].truncated);
    assert_int_equal(mails[0].r.to_count, 1U);
    assert_true(mails[0].r.to_truncated);
}

static void entry_and_probe(void **state)
{
    (void)state;
    const struct mail_parser_entry *e = mail_parser_lookup(S);
    assert_non_null(e);
    assert_null(mail_parser_lookup(99U));
    assert_string_equal(e->parser->name, "smtp");
    assert_string_equal(e->buffers[MAIL_BUF_HEADER - 1U].name, "smtp.header");
    assert_true(e->probe((const uint8_t *)"220 mx ESMTP\r\n", 14U, 1U));
    assert_true(e->probe((const uint8_t *)"EHLO a\r\n", 8U, 0U));
    assert_false(e->probe((const uint8_t *)"GET / HTTP/1.1", 14U, 0U));
    assert_true(mail_session_bytes() <= 65536U);
    struct mail_config bad;
    mail_config_default(&bad, 1000U);
    bad.subject_limit = 4096U;
    assert_null(mail_worker_create(&bad));
}

static void decode_words(void **state)
{
    (void)state;
    uint8_t out[64];
    const char *in = "=?ISO-8859-1?Q?caf=E9?= =?KOI8-R?B?AAA=?= plain";
    const uint32_t n =
        mail_decode_words((const uint8_t *)in, (uint32_t)strlen(in), out, sizeof(out));
    assert_int_equal(n, strlen("café =?KOI8-R?B?AAA=?= plain"));
    assert_memory_equal(out, "café =?KOI8-R?B?AAA=?= plain", n);
    assert_int_equal(mail_base64_decode((const uint8_t *)"Zm9v!", 5U, out, sizeof(out)), 0U);
}

static void pipelined_reject_and_many_rcpt(void **state)
{
    (void)state;
    char cmd[1024], resp[1024];
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\nRCPT TO:<b@x.test>\r\nDATA\r\n", 0U);
    feed_step(S, 1U, "550 no\r\n554 no rcpt\r\n554 no valid recipients\r\n", 0U);
    /* 流水线 MAIL + 20 RCPT + DATA，超过命令队列容量。 */
    int n = snprintf(cmd, sizeof(cmd), "MAIL FROM:<c@x.test>\r\n");
    int r = snprintf(resp, sizeof(resp), "250 ok\r\n");
    for (int i = 0; i < 20; i++) {
        n += snprintf(cmd + n, sizeof(cmd) - (size_t)n, "RCPT TO:<r%d@x.test>\r\n", i);
        r += snprintf(resp + r, sizeof(resp) - (size_t)r, "250 ok\r\n");
    }
    (void)snprintf(cmd + n, sizeof(cmd) - (size_t)n, "DATA\r\n");
    (void)snprintf(resp + r, sizeof(resp) - (size_t)r, "354 go\r\n");
    feed_step(S, 0U, cmd, 0U);
    feed_step(S, 1U, resp, 0U);
    feed_step(S, 0U, "Subject: s2\r\n\r\nbody\r\n.\r\n", 0U);
    feed_step(S, 1U, "250 queued\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 2U);
    assert_string_equal(mails[1].field[MAIL_F_FROM], "c@x.test");
    assert_string_equal(mails[1].field[MAIL_F_SUBJECT], "s2");
    assert_string_equal(mails[1].field[MAIL_F_STATUS], "250 queued");
    assert_int_equal(mails[1].r.state, MAIL_COMPLETE);
    assert_int_equal(mails[1].r.to_count, 20U);
}

static void bdat_header_across_chunks(void **state)
{
    (void)state;
    static const char msg[] =
        "From: a@x.test\r\nSubject: hello world\r\nTo: t@x.test\r\n\r\nbody\r\n";
    const size_t cut = strlen("From: a@x.test\r\nSubject: hel");
    char line[256];
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<>\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    (void)snprintf(line, sizeof(line), "BDAT %zu\r\n%.*s", cut, (int)cut, msg);
    feed_step(S, 0U, line, 0U);
    feed_step(S, 1U, "250 chunk\r\n", 0U);
    (void)snprintf(line, sizeof(line), "BDAT %zu LAST\r\n%s", strlen(msg) - cut, msg + cut);
    feed_step(S, 0U, line, 0U);
    feed_step(S, 1U, "250 done\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_string_equal(mails[0].field[MAIL_F_FROM], "a@x.test");
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "hello world");
    assert_string_equal(mails[0].to[0], "t@x.test");
}

static void bdat_unanswered_last(void **state)
{
    (void)state;
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<a@x.test>\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    feed_step(S, 0U, "BDAT 14\r\nSubject: old\r\n", 0U);
    feed_step(S, 1U, "250 chunk\r\n", 0U);
    feed_step(S, 0U, "BDAT 0 LAST\r\nMAIL FROM:<b@x.test>\r\nBDAT 50\r\nSubject: new\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 2U);
    for (unsigned i = 0U; i < 2U; i++) {
        const bool old = strcmp(mails[i].field[MAIL_F_FROM], "a@x.test") == 0;
        assert_string_equal(mails[i].field[MAIL_F_SUBJECT], old ? "old" : "new");
    }
}

static void bdat_empty_last(void **state)
{
    (void)state;
    static const char hdr[] = "From: a@x.test\r\nSubject: only";
    char line[128];
    feed_step(S, 1U, "220 mx\r\n", 0U);
    feed_step(S, 0U, "MAIL FROM:<>\r\n", 0U);
    feed_step(S, 1U, "250 ok\r\n", 0U);
    (void)snprintf(line, sizeof(line), "BDAT %zu\r\n%s", strlen(hdr), hdr);
    feed_step(S, 0U, line, 0U);
    feed_step(S, 1U, "250 chunk\r\n", 0U);
    feed_step(S, 0U, "BDAT 0 LAST\r\n", 0U);
    feed_step(S, 1U, "250 done\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_string_equal(mails[0].field[MAIL_F_FROM], "a@x.test");
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "only");
}

int main(void)
{
    if (mail_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(full_session, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(starttls, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(auth_login_failed, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(rejected_and_incomplete, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(pipelined_eviction, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(gap_resync, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(bdat, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(truncation_and_pool, truncating_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(entry_and_probe, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(decode_words, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(pipelined_reject_and_many_rcpt, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(bdat_header_across_chunks, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(bdat_empty_last, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(bdat_unanswered_last, fixture_setup, fixture_teardown),
    };
    const int failed = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return failed;
}
