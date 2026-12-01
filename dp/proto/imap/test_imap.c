/* IMAP 解析单元测试。author : devin_ai */
#include "mail_test_util.h"

#define I MAIL_IMAP_APP_ID

static const char message[] = "From: Carol <carol@example.test>\r\nTo: dave@example.test\r\n"
                              "Subject: IMAP test\r\n\r\nhello\r\n";

static void session(uint32_t step)
{
    char line[256];
    feed_step(I, 1U, "* OK IMAP4rev1 ready\r\n", step);
    feed_step(I, 0U, "a1 LOGIN {5}\r\n", step);
    feed_step(I, 1U, "+ Ready\r\n", step);
    feed_step(I, 0U, "alice {6}\r\n", step);
    feed_step(I, 1U, "+ Ready\r\n", step);
    feed_step(I, 0U, "secret\r\n", step);
    feed_step(I, 1U, "a1 OK LOGIN completed\r\n", step);
    feed_step(I, 0U, "a2 SELECT INBOX\r\n", step);
    feed_step(I, 1U, "* 1 EXISTS\r\na2 OK [READ-WRITE] done\r\n", step);
    feed_step(I, 0U, "a3 UID FETCH 1 (FLAGS RFC822.SIZE BODY.PEEK[])\r\n", step);
    (void)snprintf(line, sizeof(line), "* 1 FETCH (UID 1 RFC822.SIZE 999 BODY[] {%zu}\r\n",
                   strlen(message));
    feed_step(I, 1U, line, step);
    feed_step(I, 1U, message, step);
    feed_step(I, 1U, " FLAGS (\\Seen))\r\n* 2 FETCH (FLAGS (\\Seen))\r\n", step);
    feed_step(I, 1U, "a3 OK FETCH completed\r\n", step);
    feed_step(I, 0U, "a4 LOGOUT\r\n", step);
    finish();
}

static void full_session(void **state)
{
    for (uint32_t step = 0U; step < 2U; step++) {
        if (step != 0U) {
            fixture_teardown(state);
            fixture_setup(state);
        }
        session(step);
        assert_int_equal(auth_count, 1U);
        assert_string_equal(auths[0].user, "alice");
        assert_true(auths[0].r.success);
        assert_int_equal(mail_count, 1U);
        const struct cap_mail *m = &mails[0];
        assert_int_equal(m->r.proto, MAIL_IMAP);
        assert_int_equal(m->r.state, MAIL_COMPLETE);
        assert_string_equal(m->field[MAIL_F_FROM], "carol@example.test");
        assert_string_equal(m->to[0], "dave@example.test");
        assert_string_equal(m->field[MAIL_F_SUBJECT], "IMAP test");
        assert_string_equal(m->field[MAIL_F_STATUS], "OK FETCH completed");
        assert_int_equal(m->r.size, 999U);
        assert_null(strstr(inspected, "secret"));
    }
}

static void starttls_and_auth(void **state)
{
    (void)state;
    feed_step(I, 1U, "* OK ready\r\n", 0U);
    feed_step(I, 0U, "b1 LOGIN \"bo\\\"b\" pw\r\n", 0U);
    feed_step(I, 1U, "b1 NO [AUTHENTICATIONFAILED] bad\r\n", 0U);
    feed_step(I, 0U, "b2 AUTHENTICATE PLAIN\r\n", 0U);
    feed_step(I, 1U, "+ \r\n", 0U);
    feed_step(I, 0U, "AGFsaWNlAHNlY3JldA==\r\n", 0U);
    feed_step(I, 1U, "b2 OK done\r\n", 0U);
    feed_step(I, 0U, "b3 STARTTLS\r\n", 0U);
    feed_step(I, 1U, "b3 OK Begin TLS negotiation now\r\n", 0U);
    feed_step(I, 0U, "b4 LOGIN x y\r\n", 0U);
    finish();
    assert_int_equal(auth_count, 2U);
    assert_string_equal(auths[0].user, "bo\"b");
    assert_false(auths[0].r.success);
    assert_string_equal(auths[0].reason, "NO [AUTHENTICATIONFAILED] bad");
    assert_string_equal(auths[1].user, "alice");
    assert_true(auths[1].r.success);
    assert_int_equal(mail_count, 1U);
    assert_true(mails[0].r.starttls);
}

static void header_fetch_and_flush(void **state)
{
    (void)state;
    feed_step(I, 1U, "* OK ready\r\n", 0U);
    feed_step(I, 0U, "c1 FETCH 1:2 (BODY.PEEK[HEADER.FIELDS (SUBJECT)])\r\n", 0U);
    feed_step(I, 1U, "* 1 FETCH (BODY[HEADER.FIELDS (SUBJECT)] {14}\r\nSubject: a\r\n\r\n)\r\n",
              0U);
    feed_step(I, 1U, "* 2 FETCH (BODY[HEADER.FIELDS (SUBJECT)] {14}\r\nSubject: b\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 2U);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "a");
    assert_int_equal(mails[0].r.state, MAIL_INCOMPLETE);
    assert_string_equal(mails[1].field[MAIL_F_SUBJECT], "b");
}

static void literal_rejected_and_pipelined_fetch(void **state)
{
    (void)state;
    static const char m1[] = "Subject: one\r\n\r\nx\r\n", m2[] = "Subject: two\r\n\r\ny\r\n";
    char line[512];
    feed_step(I, 1U, "* OK ready\r\n", 0U);
    feed_step(I, 0U, "d1 APPEND INBOX {10}\r\n", 0U);
    feed_step(I, 1U, "d1 NO [TRYCREATE] no\r\n", 0U);
    feed_step(I, 0U, "d2 LOGIN bob pw\r\n", 0U);
    feed_step(I, 1U, "d2 OK done\r\n", 0U);
    feed_step(I, 0U, "e1 FETCH 1 BODY[]\r\ne2 FETCH 2 BINARY[]\r\n", 0U);
    (void)snprintf(
        line, sizeof(line),
        "* 1 FETCH (BODY[] {%zu}\r\n%s)\r\ne1 OK one\r\n* 2 FETCH (BINARY[] ~{%zu}\r\n%s)"
        "\r\ne2 OK two\r\n",
        strlen(m1), m1, strlen(m2), m2);
    feed_step(I, 1U, line, 0U);
    finish();
    assert_int_equal(auth_count, 1U);
    assert_string_equal(auths[0].user, "bob");
    assert_true(auths[0].r.success);
    assert_int_equal(mail_count, 2U);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "one");
    assert_string_equal(mails[0].field[MAIL_F_STATUS], "OK one");
    assert_string_equal(mails[1].field[MAIL_F_SUBJECT], "two");
    assert_string_equal(mails[1].field[MAIL_F_STATUS], "OK two");
}

static void multi_header_literals(void **state)
{
    (void)state;
    static const char h1[] = "From: a@x.test\r\nTo: t@x.test\r\n\r\n";
    static const char h2[] = "Subject: multi\r\nTo: t@x.test\r\n\r\n";
    char line[512];
    feed_step(I, 1U, "* OK ready\r\n", 0U);
    feed_step(I, 0U,
              "f1 FETCH 1 (BODY[HEADER.FIELDS (FROM TO)] BODY[HEADER.FIELDS (SUBJECT TO)] "
              "RFC822.SIZE)\r\n",
              0U);
    (void)snprintf(line, sizeof(line),
                   "* 1 FETCH (BODY[HEADER.FIELDS (FROM TO)] {%zu}\r\n%s BODY[HEADER.FIELDS "
                   "(SUBJECT TO)] {%zu}\r\n%s RFC822.SIZE 4321)\r\nf1 OK done\r\n",
                   strlen(h1), h1, strlen(h2), h2);
    feed_step(I, 1U, line, 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_string_equal(mails[0].field[MAIL_F_FROM], "a@x.test");
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "multi");
    assert_int_equal(mails[0].r.to_count, 1U);
    assert_int_equal(mails[0].r.size, 4321U);
}

int main(void)
{
    if (mail_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(full_session, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(starttls_and_auth, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(header_fetch_and_flush, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(literal_rejected_and_pipelined_fetch, fixture_setup,
                                        fixture_teardown),
        cmocka_unit_test_setup_teardown(multi_header_literals, fixture_setup, fixture_teardown),
    };
    const int failed = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return failed;
}
