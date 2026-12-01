/* 邮件单测公共夹具：捕获话单并复制字段。author : devin_ai */
#ifndef PROBE_MAIL_TEST_UTIL_H
#define PROBE_MAIL_TEST_UTIL_H

#define _GNU_SOURCE

#include "mail.h"
#include "mail_test.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include <cmocka.h>

#include "event.h"

#define CAP_MAX 16U

struct cap_mail {
    struct mail_record r;
    char field[MAIL_F_COUNT][2100];
    char to[8][330], cc[8][330];
};

struct cap_auth {
    struct mail_auth_record r;
    char user[MAIL_USER_MAX + 1U], reason[MAIL_REASON_MAX + 1U];
};

static struct mail_worker *worker;
static struct dp_flow flow;
static struct cap_mail mails[CAP_MAX];
static struct cap_auth auths[CAP_MAX];
static size_t mail_count, auth_count, inspect_count;
static char inspected[4096];
static uint8_t event_buf[DP_EVENT_MAX_BYTES], scratch_buf[DP_EVENT_MAX_BYTES];

static void copy(char *dst, size_t cap, const struct mail_str *s)
{
    const size_t n = s->length < cap - 1U ? s->length : cap - 1U;
    memcpy(dst, s->data, n);
    dst[n] = '\0';
}

static bool cap_emit(void *arg, const struct mail_record *r)
{
    (void)arg;
    assert_true(mail_count < CAP_MAX);
    assert_true(mail_record_event(r, r->tsc, 0U, event_buf, sizeof(event_buf), scratch_buf,
                                  sizeof(scratch_buf)) > DP_EVENT_HEADER_SIZE);
    struct cap_mail *c = &mails[mail_count++];
    c->r = *r;
    for (unsigned f = 0U; f < MAIL_F_COUNT; f++) {
        copy(c->field[f], sizeof(c->field[f]), &r->field[f]);
    }
    for (unsigned i = 0U; i < r->to_count && i < 8U; i++) {
        copy(c->to[i], sizeof(c->to[i]), &r->to[i]);
    }
    for (unsigned i = 0U; i < r->cc_count && i < 8U; i++) {
        copy(c->cc[i], sizeof(c->cc[i]), &r->cc[i]);
    }
    return true;
}

static bool cap_auth(void *arg, const struct mail_auth_record *r)
{
    (void)arg;
    assert_true(auth_count < CAP_MAX);
    assert_true(mail_auth_event(r, r->tsc, 0U, event_buf, sizeof(event_buf), scratch_buf,
                                sizeof(scratch_buf)) > DP_EVENT_HEADER_SIZE);
    struct cap_auth *c = &auths[auth_count++];
    c->r = *r;
    copy(c->user, sizeof(c->user), &r->user);
    copy(c->reason, sizeof(c->reason), &r->fail_reason);
    return true;
}

static void cap_inspect(void *arg, const struct dp_flow *f, uint8_t dir, const struct detect_buf *b)
{
    (void)arg;
    (void)dir;
    assert_ptr_equal(f, &flow);
    assert_true(detect_buf_valid(b));
    assert_true(b->buffer_id >= MAIL_BUF_COMMAND && b->buffer_id <= MAIL_BUF_COUNT);
    inspect_count++;
    const size_t used = strlen(inspected);
    if (used + b->length + 2U < sizeof(inspected)) {
        memcpy(inspected + used, b->data, b->length);
        inspected[used + b->length] = '|';
        inspected[used + b->length + 1U] = '\0';
    }
}

static int fixture_setup_cfg(const struct mail_config *base)
{
    struct mail_config cfg = *base;
    cfg.emit = cap_emit;
    cfg.emit_auth = cap_auth;
    cfg.inspect = cap_inspect;
    worker = mail_worker_create(&cfg);
    assert_non_null(worker);
    dp_flow_init(&flow, 0U, 7U);
    mail_count = auth_count = inspect_count = 0U;
    inspected[0] = '\0';
    return 0;
}

static int fixture_setup(void **state)
{
    (void)state;
    struct mail_config cfg;
    mail_config_default(&cfg, 1000U);
    cfg.sessions = 2U;
    return fixture_setup_cfg(&cfg);
}

static int fixture_teardown(void **state)
{
    (void)state;
    mail_worker_destroy(worker, 0U);
    worker = NULL;
    return 0;
}

static uint64_t now;

/* 按 step 字节切分输入；step=0 表示整段。 */
static void feed_step(uint16_t app, uint8_t dir, const char *text, uint32_t step)
{
    const uint32_t n = (uint32_t)strlen(text);
    now++;
    for (uint32_t off = 0U; off < n;) {
        const uint32_t take = step == 0U || n - off < step ? n - off : step;
        const enum proto_parse_status st =
            mail_tcp_stream(worker, &flow, app, (const uint8_t *)text + off, take, dir, now);
        assert_true(st == PROTO_PARSE_OK || st == PROTO_PARSE_NEED_MORE);
        off += take;
    }
}

static void finish(void) { mail_flow_close(worker, &flow, ++now); }

#endif
