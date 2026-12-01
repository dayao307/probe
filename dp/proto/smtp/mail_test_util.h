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
#define CAP_FILE_MAX 32U
#define CAP_DATA_MAX 4096U

struct cap_attach {
    char name[MAIL_FILENAME_MAX + 1U];
    char mime[MAIL_MIME_TYPE_MAX + 1U];
    char md5[33];
    char sha256[65];
    uint64_t size;
    uint64_t file_id;
};

struct cap_mail {
    struct mail_record r;
    char field[MAIL_F_COUNT][2100];
    char to[8][330], cc[8][330];
    struct cap_attach attach[MAIL_ATTACH_MAX];
};

struct cap_auth {
    struct mail_auth_record r;
    char user[MAIL_USER_MAX + 1U], reason[MAIL_REASON_MAX + 1U];
};

struct cap_file {
    uint64_t id;
    uint32_t txn_seq;
    uint8_t proto, dir, encoding;
    uint16_t begin_flags, end_flags;
    bool ended;
    char filename[MAIL_FILENAME_MAX + 1U];
    char content_type[MAIL_MIME_TYPE_MAX + 1U];
    uint8_t data[CAP_DATA_MAX];
    uint32_t captured;
    uint64_t next_off;
    uint64_t end_size;
};

static struct mail_worker *worker;
static struct dp_flow flow;
static struct cap_mail mails[CAP_MAX];
static struct cap_auth auths[CAP_MAX];
static struct cap_file files[CAP_FILE_MAX];
static size_t mail_count, auth_count, inspect_count, file_count, body_len;
static bool body_truncated, file_reject_mode, file_fill_hashes;
static char inspected[4096];
static uint8_t body_buf[CAP_DATA_MAX];
static uint8_t event_buf[DP_EVENT_MAX_BYTES], scratch_buf[DP_EVENT_MAX_BYTES];

static void copy(char *dst, size_t cap, const struct mail_str *s)
{
    const size_t n = s->length < cap - 1U ? s->length : cap - 1U;
    if (n != 0U) {
        memcpy(dst, s->data, n);
    }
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
    for (unsigned i = 0U; i < r->attachment_count && i < MAIL_ATTACH_MAX; i++) {
        copy(c->attach[i].name, sizeof(c->attach[i].name), &r->attachments[i].name);
        copy(c->attach[i].mime, sizeof(c->attach[i].mime), &r->attachments[i].mime);
        copy(c->attach[i].md5, sizeof(c->attach[i].md5), &r->attachments[i].md5);
        copy(c->attach[i].sha256, sizeof(c->attach[i].sha256), &r->attachments[i].sha256);
        c->attach[i].size = r->attachments[i].size;
        c->attach[i].file_id = r->attachments[i].file_id;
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
    if (b->buffer_id == MAIL_BUF_BODY) {
        if ((b->flags & DETECT_BUF_F_TRUNCATED) != 0U) {
            body_truncated = true;
        }
        const size_t room = sizeof(body_buf) - body_len;
        const size_t take = b->length < room ? b->length : room;
        if (take != 0U) {
            memcpy(body_buf + body_len, b->data, take);
            body_len += take;
        }
        return;
    }
    const size_t used = strlen(inspected);
    if (used + b->length + 2U < sizeof(inspected)) {
        memcpy(inspected + used, b->data, b->length);
        inspected[used + b->length] = '|';
        inspected[used + b->length + 1U] = '\0';
    }
}

static uint64_t cap_file(void *arg, const struct mail_file_event *ev)
{
    (void)arg;
    if (ev->type == MAIL_FILE_BEGIN) {
        if (file_reject_mode) {
            return 0U;
        }
        assert_true(file_count < CAP_FILE_MAX);
        struct cap_file *f = &files[file_count];
        memset(f, 0, sizeof(*f));
        f->id = 0x1000U + file_count++;
        f->txn_seq = ev->txn_seq;
        f->proto = ev->proto;
        f->dir = ev->direction;
        f->encoding = ev->encoding;
        f->begin_flags = ev->flags;
        copy(f->filename, sizeof(f->filename), &ev->filename);
        copy(f->content_type, sizeof(f->content_type), &ev->content_type);
        return f->id;
    }
    assert_true(ev->file_id >= 0x1000U);
    const size_t idx = (size_t)(ev->file_id - 0x1000U);
    assert_true(idx < file_count);
    struct cap_file *f = &files[idx];
    if (ev->type == MAIL_FILE_DATA) {
        assert_false(f->ended);
        assert_int_equal(ev->offset, f->next_off);
        const size_t room = sizeof(f->data) - f->captured;
        const size_t take = ev->length < room ? ev->length : room;
        if (take != 0U) {
            memcpy(f->data + f->captured, ev->data, take);
            f->captured += (uint32_t)take;
        }
        f->next_off += ev->length;
        return 0U;
    }
    assert_int_equal(ev->type, MAIL_FILE_END);
    assert_false(f->ended);
    f->ended = true;
    f->end_flags = ev->flags;
    f->end_size = ev->size;
    assert_int_equal(ev->size, f->next_off);
    if (file_fill_hashes && ev->hashes != NULL) {
        memcpy(ev->hashes->md5, "0123456789abcdef0123456789abcdef", 33U);
        memcpy(ev->hashes->sha256,
               "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 65U);
    }
    return 0U;
}

static int fixture_setup_cfg(const struct mail_config *base)
{
    struct mail_config cfg = *base;
    cfg.emit = cap_emit;
    cfg.emit_auth = cap_auth;
    cfg.inspect = cap_inspect;
    cfg.file = cap_file;
    worker = mail_worker_create(&cfg);
    assert_non_null(worker);
    dp_flow_init(&flow, 0U, 7U);
    mail_count = auth_count = inspect_count = file_count = body_len = 0U;
    body_truncated = file_reject_mode = file_fill_hashes = false;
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
