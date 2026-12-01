/* POP3 解析单元测试。author : devin_ai */
#include "mail_test_util.h"

#define P MAIL_POP3_APP_ID

static void session(uint32_t step)
{
    feed_step(P, 1U, "+OK POP3 ready\r\n", step);
    feed_step(P, 0U, "USER alice\r\n", step);
    feed_step(P, 1U, "+OK\r\n", step);
    feed_step(P, 0U, "PASS secret\r\n", step);
    feed_step(P, 1U, "+OK logged in\r\n", step);
    feed_step(P, 0U, "LIST\r\n", step);
    feed_step(P, 1U, "+OK 1 messages\r\n1 120\r\n.\r\n", step);
    feed_step(P, 0U, "RETR 1\r\n", step);
    feed_step(P, 1U,
              "+OK 120 octets\r\nFrom: Bob <bob@example.test>\r\nTo: alice@example.test\r\n"
              "Subject: =?utf-8?q?hi_there?=\r\n\r\n..stuffed\r\nbody\r\n.\r\n",
              step);
    feed_step(P, 0U, "RETR 9\r\n", step);
    feed_step(P, 1U, "-ERR no such message\r\n", step);
    feed_step(P, 0U, "QUIT\r\n", step);
    feed_step(P, 1U, "+OK bye\r\n", step);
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
        assert_int_equal(m->r.proto, MAIL_POP3);
        assert_int_equal(m->r.state, MAIL_COMPLETE);
        assert_int_equal(m->r.txn_seq, 2U);
        assert_string_equal(m->field[MAIL_F_FROM], "bob@example.test");
        assert_string_equal(m->to[0], "alice@example.test");
        assert_string_equal(m->field[MAIL_F_SUBJECT], "hi there");
        assert_string_equal(m->field[MAIL_F_STATUS], "+OK 120 octets");
        assert_int_equal(m->r.size, strlen("From: Bob <bob@example.test>\r\nTo: alice@example.test"
                                           "\r\nSubject: =?utf-8?q?hi_there?=\r\n\r\n.stuffed\r\n"
                                           "body\r\n"));
        assert_int_equal(mail_worker_stats(worker)->rejected, 1U);
        assert_null(strstr(inspected, "secret"));
    }
}

static void stls(void **state)
{
    (void)state;
    feed_step(P, 1U, "+OK ready\r\n", 0U);
    feed_step(P, 0U, "STLS\r\n", 0U);
    feed_step(P, 1U, "+OK begin TLS\r\n", 0U);
    feed_step(P, 0U, "USER nobody\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_true(mails[0].r.starttls);
    assert_int_equal(auth_count, 0U);
}

static void auth_plain(void **state)
{
    (void)state;
    feed_step(P, 1U, "+OK ready\r\n", 0U);
    feed_step(P, 0U, "AUTH PLAIN\r\n", 0U);
    feed_step(P, 1U, "+ \r\n", 0U);
    feed_step(P, 0U, "AGFsaWNlAHNlY3JldA==\r\n", 0U);
    feed_step(P, 1U, "-ERR [AUTH] invalid\r\n", 0U);
    finish();
    assert_int_equal(auth_count, 1U);
    assert_string_equal(auths[0].user, "alice");
    assert_false(auths[0].r.success);
    assert_string_equal(auths[0].reason, "-ERR [AUTH] invalid");
}

static void gap_in_body(void **state)
{
    (void)state;
    feed_step(P, 1U, "+OK ready\r\n", 0U);
    feed_step(P, 0U, "RETR 1\r\n", 0U);
    feed_step(P, 1U, "+OK\r\nSubject: s\r\n\r\nbo", 0U);
    mail_tcp_gap(worker, &flow, 1U, 40U, ++now);
    feed_step(P, 1U, "dy\r\n.\r\n", 0U);
    finish();
    assert_int_equal(mail_count, 1U);
    assert_int_equal(mails[0].r.state, MAIL_GAP);
    assert_string_equal(mails[0].field[MAIL_F_SUBJECT], "s");
}

int main(void)
{
    if (mail_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(full_session, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(stls, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(auth_plain, fixture_setup, fixture_teardown),
        cmocka_unit_test_setup_teardown(gap_in_body, fixture_setup, fixture_teardown),
    };
    const int failed = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return failed;
}
