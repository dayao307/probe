#include "ftp_test.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "ftp_int.h"

#define TEXT(s, text, dir, tsc) ftp_process(s, (const uint8_t *)(text), sizeof(text) - 1U, dir, tsc)

struct fixture {
    struct ftp_expect_table *table;
    struct ftp_worker *root, *child;
    struct ftp_record last;
    uint64_t parent, next;
    unsigned events, begins, chunks, ends;
    enum ftp_state end_state;
    uint8_t begin_name[4];
};

static bool save(void *arg, const struct ftp_record *r)
{
    struct fixture *f = arg;
    f->last = *r;
    ++f->events;
    return true;
}

static void parent(void *arg, struct dp_flow *flow, uint64_t session)
{
    struct fixture *f = arg;
    assert_int_equal(flow->cl0.session_id, 2U);
    f->parent = session;
}

static void file(void *arg, const struct ftp_file *ev)
{
    struct fixture *f = arg;
    if (ev->action == FTP_FILE_BEGIN) {
        ++f->begins;
        f->next = ev->offset;
        memcpy(f->begin_name, ev->record->filename, sizeof(f->begin_name));
    } else if (ev->action == FTP_FILE_DATA) {
        assert_int_equal(ev->offset, f->next);
        f->next += ev->length;
        ++f->chunks;
    } else {
        assert_int_equal(ev->offset, f->next);
        ++f->ends;
        f->end_state = ev->state;
    }
}

static void setup(struct fixture *f)
{
    struct ftp_config cfg;
    ftp_config_default(&cfg, 1000U);
    cfg.sessions = 4U;
    cfg.file_limit = 3U;
    cfg.name_limit = 4U;
    cfg.arg_limit = 2U;
    cfg.commands = true;
    cfg.emit = save;
    cfg.parent = parent;
    cfg.file = file;
    cfg.arg = f;
    f->table = ftp_expect_create(4U);
    assert_non_null(f->table);
    f->root = ftp_worker_create(&cfg, f->table);
    f->child = ftp_worker_create(&cfg, f->table);
    assert_non_null(f->root);
    assert_non_null(f->child);
}

static void cleanup(struct fixture *f)
{
    ftp_worker_destroy(f->child);
    ftp_worker_destroy(f->root);
    ftp_expect_destroy(f->table);
}

static struct ftp_session *control(struct ftp_worker *w, struct dp_flow *flow)
{
    struct pkt_meta meta;
    dp_flow_init(flow, 0U, 1U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 21U);
    struct ftp_session *s = ftp_session_init(w, flow, FTP_CONTROL, &meta, NULL, 0U);
    assert_non_null(s);
    return s;
}

static void test_data_claim_allocates_only_on_match(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child, occupied[4];
    struct ftp_session *held[4];
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "PORT 192,0,2,2,156,65\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "200 Yes\r\n", 1U, 2U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "STOR example\r\n", 0U, 3U), PROTO_PARSE_OK);
    for (unsigned i = 0; i < 4U; ++i) {
        held[i] = control(f.child, &occupied[i]);
    }
    struct pkt_meta meta;
    static const uint8_t payload[8] = {0};
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 17U, 0U, 12345U, 9000U);
    meta.flow = &child;
    meta.timestamp_tsc = 4U;
    assert_null(ftp_attach_packet(f.child, &meta, payload, sizeof(payload)));
    assert_null(child.cl2.parser_state);
    assert_int_equal(ftp_worker_stats(f.child)->session_full, 0U);

    ftp_test_key(&meta, 6U, 1U, 40001U, 20U);
    meta.flow = &child;
    meta.timestamp_tsc = 5U;
    assert_null(ftp_attach_packet(f.child, &meta, NULL, 0U));
    assert_int_equal(ftp_worker_stats(f.child)->session_full, 1U);
    ftp_session_free(held[0], FTP_INCOMPLETE, 6U);
    meta.timestamp_tsc = 7U;
    struct ftp_session *d = ftp_attach_packet(f.child, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(f.parent, 1U);

    ftp_session_free(d, FTP_COMPLETE, 8U);
    for (unsigned i = 1U; i < 4U; ++i) {
        ftp_session_free(held[i], FTP_INCOMPLETE, 8U);
    }
    ftp_session_free(s, FTP_INCOMPLETE, 9U);
    cleanup(&f);
}

static void test_cross_worker_and_limits(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child;
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "PORT 192,0,2,2,156,65\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "200 Yes\r\n", 1U, 2U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "REST 12\r\n", 0U, 3U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "350 Continue\r\n", 1U, 4U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "STOR example\r\n", 0U, 5U), PROTO_PARSE_OK);
    struct pkt_meta meta;
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 6U, 1U, 40001U, 20U);
    meta.timestamp_tsc = 6U;
    const uint32_t src = meta.key.address.ipv4.src;
    meta.key.address.ipv4.src = 0U;
    assert_null(ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U));
    meta.key.address.ipv4.src = src;
    struct ftp_session *d = ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(f.parent, 1U);
    assert_int_equal(TEXT(d, "ignore", 1U, 7U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(d, "data", 0U, 8U), PROTO_PARSE_OK);
    assert_int_equal(f.next, 15U);
    ftp_session_free(d, FTP_COMPLETE, 9U);
    assert_int_equal(f.events, 2U);
    assert_int_equal(f.ends, 0U);
    assert_int_equal(TEXT(s, "226 Done\r\n", 1U, 10U), PROTO_PARSE_OK);
    assert_int_equal(f.events, 3U);
    assert_int_equal(f.last.reply, 226U);
    assert_int_equal(f.last.file_size, 4U);
    assert_int_equal(f.last.name.len, 4U);
    assert_true(f.last.name.truncated);
    assert_int_equal(f.last.data_session_id, 2U);
    assert_int_equal(f.begins, 1U);
    assert_int_equal(f.chunks, 1U);
    assert_int_equal(f.ends, 1U);
    assert_int_equal(f.end_state, FTP_INCOMPLETE);
    assert_int_equal(ftp_worker_stats(f.child)->file_limit, 1U);
    ftp_session_free(s, FTP_COMPLETE, 11U);
    assert_int_equal(f.events, 3U);
    cleanup(&f);
}

static void failed_transfer_file(bool control_first)
{
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child;
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "EPSV\r\nRETR x\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "229 (|||40001|)\r\n150 Opening\r\n", 1U, 2U), PROTO_PARSE_OK);
    struct pkt_meta meta;
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 40001U);
    meta.timestamp_tsc = 3U;
    struct ftp_session *d = ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(TEXT(d, "x", 1U, 4U), PROTO_PARSE_OK);
    if (control_first) {
        assert_int_equal(TEXT(s, "426 Transfer aborted\r\n", 1U, 5U), PROTO_PARSE_OK);
        ftp_session_free(d, FTP_COMPLETE, 6U);
    } else {
        ftp_session_free(d, FTP_COMPLETE, 5U);
        assert_int_equal(f.ends, 0U);
        assert_int_equal(TEXT(s, "426 Transfer aborted\r\n", 1U, 6U), PROTO_PARSE_OK);
    }
    assert_int_equal(f.ends, 1U);
    assert_int_equal(f.end_state, FTP_INCOMPLETE);
    assert_int_equal(f.last.reply, 426U);
    ftp_session_free(s, FTP_COMPLETE, 7U);
    cleanup(&f);
}

static void test_failed_transfer_file(void **state)
{
    (void)state;
    failed_transfer_file(true);
    failed_transfer_file(false);
}

static void test_contended_control_completion(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child;
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "EPSV\r\nRETR x\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "229 (|||40001|)\r\n150 Opening\r\n", 1U, 2U), PROTO_PARSE_OK);
    struct pkt_meta meta;
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 40001U);
    meta.timestamp_tsc = 3U;
    struct ftp_session *d = ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(TEXT(d, "x", 1U, 4U), PROTO_PARSE_OK);
    const struct ftp_lease lease = d->u.data.lease;
    struct ftp_slot *slot = &f.table->entries[lease.slot];
    const uint64_t ready = lease.generation | SLOT_READY;
    assert_int_equal(atomic_exchange(&slot->state, lease.generation | SLOT_BUSY), ready);
    assert_int_equal(TEXT(s, "226 Done\r\n", 1U, 5U), PROTO_PARSE_OK);
    assert_int_equal(ftp_worker_stats(f.root)->expectation_busy, 1U);
    ftp_expect_tick(f.root, 6U, 4U);
    assert_int_equal(f.ends, 0U);
    atomic_store(&slot->state, ready);
    ftp_session_free(d, FTP_COMPLETE, 7U);
    assert_int_equal(f.ends, 0U);
    ftp_session_free(s, FTP_COMPLETE, 8U);
    ftp_expect_tick(f.root, 9U, 4U);
    assert_int_equal(f.ends, 1U);
    assert_int_equal(f.end_state, FTP_COMPLETE);
    assert_int_equal(f.last.reply, 226U);
    assert_int_equal(ftp_worker_stats(f.root)->expectation_expired, 0U);
    cleanup(&f);
}

static void test_pipelined_rest(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child;
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "EPSV\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "229 (|||40001|)\r\n", 1U, 2U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "REST 12\r\nRETR x\r\n", 0U, 3U), PROTO_PARSE_OK);
    struct pkt_meta meta;
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 40001U);
    meta.timestamp_tsc = 4U;
    assert_null(ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U));
    assert_int_equal(TEXT(s, "350 Continue\r\n", 1U, 5U), PROTO_PARSE_OK);
    meta.timestamp_tsc = 6U;
    struct ftp_session *d = ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(TEXT(d, "x", 1U, 7U), PROTO_PARSE_OK);
    assert_int_equal(f.next, 13U);
    ftp_session_free(d, FTP_COMPLETE, 8U);
    ftp_session_free(s, FTP_COMPLETE, 9U);
    cleanup(&f);
}

static void test_flush_login_once(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow flow;
    struct ftp_session *s = control(f.root, &flow);
    assert_int_equal(TEXT(s, "USER probe\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "331 Password required\r\n", 1U, 2U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "PASS redacted\r\nACCT redacted\r\n", 0U, 3U), PROTO_PARSE_OK);
    ftp_session_free(s, FTP_COMPLETE, 4U);
    assert_int_equal(f.events, 1U);
    assert_int_equal(f.last.event, FTP_LOGIN);
    assert_int_equal(f.last.state, FTP_INCOMPLETE);
    assert_int_equal(f.last.txn_seq, 1U);
    cleanup(&f);
}

static void test_flush_and_overflow(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow flow;
    struct ftp_session *s = control(f.root, &flow);
    for (unsigned i = 0U; i <= FTP_PENDING; ++i) {
        assert_int_equal(TEXT(s, "NOOP param\r\n", 0U, i + 1U), PROTO_PARSE_OK);
    }
    assert_int_equal(f.events, 1U);
    assert_int_equal(f.last.state, FTP_INCOMPLETE);
    assert_int_equal(f.last.txn_seq, 1U);
    assert_int_equal(f.last.argument.len, 2U);
    assert_true(f.last.argument.truncated);
    assert_int_equal(TEXT(s, "200 evicted\r\n200 second\r\n", 1U, 20U), PROTO_PARSE_OK);
    assert_int_equal(f.events, 2U);
    assert_int_equal(f.last.txn_seq, 2U);
    ftp_gap(s, 21U);
    assert_int_equal(f.events, FTP_PENDING + 1U);
    assert_int_equal(f.last.state, FTP_GAP);
    assert_int_equal(ftp_worker_stats(f.root)->gaps, 1U);
    assert_int_equal(ftp_worker_stats(f.root)->transaction_full, 1U);
    assert_int_equal(TEXT(s, "PASS redacted\r\n", 0U, 22U), PROTO_PARSE_REJECT);
    ftp_session_free(s, FTP_COMPLETE, 23U);
    cleanup(&f);
}

static void test_pasv_without_parentheses(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child;
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "PASV\r\nRETR x\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "227 Entering Passive Mode 192,0,2,1,156,65.\r\n", 1U, 2U),
                     PROTO_PARSE_OK);
    struct pkt_meta meta;
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 40001U);
    meta.timestamp_tsc = 3U;
    struct ftp_session *d = ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(f.parent, 1U);
    ftp_session_free(d, FTP_COMPLETE, 4U);
    ftp_session_free(s, FTP_COMPLETE, 5U);
    cleanup(&f);
}

static void stou_server_filename(bool multiline)
{
    struct fixture f = {0};
    setup(&f);
    struct dp_flow root, child;
    struct ftp_session *s = control(f.root, &root);
    assert_int_equal(TEXT(s, "EPSV\r\nSTOU hint\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "229 (|||40001|)\r\n", 1U, 2U), PROTO_PARSE_OK);
    struct pkt_meta meta;
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 40001U);
    meta.timestamp_tsc = 3U;
    assert_null(ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U));
    if (multiline) {
        assert_int_equal(TEXT(s, "125-FILE: unique.txt\r\n125 Data connection open\r\n", 1U, 4U),
                         PROTO_PARSE_OK);
    } else {
        assert_int_equal(TEXT(s, "150 FILE: unique.txt\r\n", 1U, 4U), PROTO_PARSE_OK);
    }
    meta.timestamp_tsc = 5U;
    struct ftp_session *d = ftp_session_init(f.child, &child, FTP_DATA, &meta, NULL, 0U);
    assert_non_null(d);
    assert_int_equal(TEXT(d, "x", 0U, 6U), PROTO_PARSE_OK);
    assert_memory_equal(f.begin_name, "uniq", sizeof(f.begin_name));
    ftp_session_free(d, FTP_COMPLETE, 7U);
    assert_int_equal(TEXT(s, "226 Done\r\n", 1U, 8U), PROTO_PARSE_OK);
    assert_memory_equal(f.last.filename, "uniq", 4U);
    assert_true(f.last.name.truncated);
    ftp_session_free(s, FTP_COMPLETE, 9U);
    cleanup(&f);
}

static void test_stou_server_filename(void **state)
{
    (void)state;
    stou_server_filename(false);
    stou_server_filename(true);
}

static void test_timeout(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow flow;
    struct ftp_session *s = control(f.root, &flow);
    assert_int_equal(TEXT(s, "EPSV\r\nRETR empty\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "229 ()))40001))\r\n150 Opening\r\n", 1U, 2U), PROTO_PARSE_OK);
    ftp_expect_tick(f.child, 30002U, 4U);
    assert_int_equal(f.events, 2U);
    assert_int_equal(f.last.state, FTP_TIMEOUT);
    assert_int_equal(f.last.mode, FTP_PASSIVE);
    assert_int_equal(ftp_worker_stats(f.child)->expectation_expired, 1U);
    ftp_session_free(s, FTP_TIMEOUT, 31000U);
    assert_int_equal(f.events, 2U);
    cleanup(&f);
}

static void test_shutdown_timeout_timestamp(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct dp_flow flow;
    struct ftp_session *s = control(f.root, &flow);
    assert_int_equal(TEXT(s, "EPSV\r\nRETR empty\r\n", 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(TEXT(s, "229 ()))40001))\r\n150 Opening\r\n", 1U, 2U), PROTO_PARSE_OK);
    ftp_expect_tick(f.child, UINT64_MAX, 4U);
    assert_int_equal(f.last.state, FTP_TIMEOUT);
    assert_int_equal(f.last.tsc, 30002U);
    ftp_session_free(s, FTP_TIMEOUT, 31000U);
    cleanup(&f);
}

static void test_tftp_same_port(void **state)
{
    (void)state;
    struct fixture f = {0};
    setup(&f);
    struct pkt_meta meta;
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    ftp_test_key(&meta, 17U, 0U, 40000U, 69U);
    meta.flow = &flow;
    static const uint8_t wrq[] = "\0\2x\0octet";
    struct ftp_session *s = ftp_attach_packet(f.root, &meta, wrq, sizeof(wrq));
    assert_non_null(s);
    ftp_test_key(&meta, 17U, 1U, 40000U, 69U);
    meta.flow = &flow;
    static const uint8_t ack[] = {0, 4, 0, 0};
    assert_ptr_equal(ftp_attach_packet(f.root, &meta, ack, sizeof(ack)), s);
    static const uint8_t b[] = {0, 3, 0, 1, 'A', 'B'};
    assert_int_equal(ftp_process(s, b, sizeof(b), 0U, 3U), PROTO_PARSE_OK);
    assert_int_equal(ftp_process(s, b, sizeof(b), 0U, 3U), PROTO_PARSE_OK);
    assert_int_equal(f.events, 0U);
    static const uint8_t final[] = {0, 4, 0, 1};
    assert_int_equal(ftp_process(s, final, sizeof(final), 1U, 4U), PROTO_PARSE_OK);
    assert_int_equal(f.events, 1U);
    assert_int_equal(f.last.file_size, 2U);
    assert_int_equal(f.last.direction, FTP_UPLOAD);
    assert_int_equal(f.chunks, 1U);
    assert_int_equal(f.ends, 1U);
    assert_int_equal(ftp_process(s, wrq, sizeof(wrq), 0U, 5U), PROTO_PARSE_OK);
    assert_int_equal(ftp_process(s, ack, sizeof(ack), 1U, 6U), PROTO_PARSE_OK);
    assert_int_equal(ftp_process(s, b, sizeof(b), 0U, 7U), PROTO_PARSE_OK);
    assert_int_equal(ftp_process(s, final, sizeof(final), 1U, 8U), PROTO_PARSE_OK);
    assert_int_equal(f.events, 2U);
    assert_int_equal(f.last.txn_seq, 2U);
    ftp_session_free(s, FTP_COMPLETE, 9U);
    cleanup(&f);
}

static void tftp_reused_request_port(bool reuse_data_port, bool expire_first)
{
    struct fixture f = {0};
    setup(&f);
    struct pkt_meta meta;
    struct dp_flow root, child;
    dp_flow_init(&root, 0U, 1U);
    dp_flow_init(&child, 0U, 2U);
    ftp_test_key(&meta, 17U, 0U, 40000U, 69U);
    static const uint8_t req[] = "\0\1x\0octet";
    struct ftp_session *s = ftp_session_init(f.root, &root, TFTP_REQUEST, &meta, req, sizeof(req));
    assert_non_null(s);
    assert_int_equal(ftp_process(s, req, sizeof(req), 0U, 1U), PROTO_PARSE_OK);
    assert_int_equal(ftp_process(s, req, sizeof(req), 0U, 2U), PROTO_PARSE_OK);
    assert_int_equal(root.cl2.txn_seq, 1U);
    static const uint8_t block[] = {0, 3, 0, 1, 'A'}, ack[] = {0, 4, 0, 1};
    const uint64_t next_request = expire_first ? 30005U : 6U;
    for (uint16_t i = 0U; i < 2U; ++i) {
        ftp_test_key(&meta, 17U, 1U, 40000U, (uint16_t)(50000U + (reuse_data_port ? 0U : i)));
        meta.flow = &child;
        meta.timestamp_tsc = i == 0U ? 4U : next_request + 2U;
        struct ftp_session *d = ftp_attach_packet(f.child, &meta, block, sizeof(block));
        assert_non_null(d);
        if (i == 0U && expire_first) {
            ftp_expect_tick(f.root, next_request, 4U);
            assert_int_equal(f.last.state, FTP_TIMEOUT);
        } else {
            assert_int_equal(ftp_process(d, ack, sizeof(ack), 0U, meta.timestamp_tsc + 1U),
                             PROTO_PARSE_OK);
        }
        if (!reuse_data_port || i == 1U) {
            ftp_session_free(d, FTP_COMPLETE, meta.timestamp_tsc + 1U);
        }
        assert_int_equal(f.events, i + 1U);
        assert_int_equal(f.last.txn_seq, i + 1U);
        assert_int_equal(f.begins, i + 1U);
        assert_int_equal(f.ends, i == 0U && expire_first ? 0U : i + 1U);
        if (i == 0U) {
            assert_int_equal(ftp_process(s, req, sizeof(req), 0U, next_request), PROTO_PARSE_OK);
        }
    }
    ftp_session_free(s, FTP_COMPLETE, next_request + 4U);
    assert_int_equal(f.events, 2U);
    cleanup(&f);
}

static void test_tftp_reused_request_port(void **state)
{
    (void)state;
    tftp_reused_request_port(false, false);
    tftp_reused_request_port(true, false);
    tftp_reused_request_port(true, true);
}

static void test_port(void **state)
{
    (void)state;
    struct ftp_config cfg;
    ftp_config_default(&cfg, 1000U);
    struct ftp_expect_table *table = ftp_expect_create(8U);
    assert_non_null(table);
    struct ftp_worker *worker = ftp_worker_create(&cfg, table);
    assert_non_null(worker);
    struct dp_flow flow;
    struct pkt_meta meta;
    dp_flow_init(&flow, 0U, 9U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 21U);
    struct ftp_session *session = ftp_session_init(worker, &flow, FTP_CONTROL, &meta, NULL, 0U);
    assert_non_null(session);
    static const char port[] = "PORT 192,0,2,30,156,64\r\n";
    static const char reply[] = "200 OK\r\n";
    assert_int_equal(ftp_process(session, (const uint8_t *)port, sizeof(port) - 1U, 0U, 1U),
                     PROTO_PARSE_OK);
    assert_int_equal(ftp_process(session, (const uint8_t *)reply, sizeof(reply) - 1U, 1U, 2U),
                     PROTO_PARSE_OK);
    ftp_session_free(session, FTP_COMPLETE, 3U);
    ftp_worker_destroy(worker);
    ftp_expect_destroy(table);
}

static void test_tftp_request(void **state)
{
    (void)state;
    struct ftp_config cfg;
    ftp_config_default(&cfg, 1000U);
    struct ftp_expect_table *table = ftp_expect_create(8U);
    struct ftp_worker *worker = ftp_worker_create(&cfg, table);
    struct dp_flow flow;
    struct pkt_meta meta;
    dp_flow_init(&flow, 0U, 11U);
    ftp_test_key(&meta, 17U, 0U, 40000U, 69U);
    static const uint8_t request[] = {0, 1, 'x', 0, 'o', 'c', 't', 'e', 't', 0};
    struct ftp_session *session =
        ftp_session_init(worker, &flow, TFTP_REQUEST, &meta, request, sizeof(request));
    assert_non_null(session);
    assert_int_equal(ftp_process(session, request, sizeof(request), 0U, 1U), PROTO_PARSE_OK);
    ftp_session_free(session, FTP_INCOMPLETE, 2U);
    ftp_worker_destroy(worker);
    ftp_expect_destroy(table);
}

int main(void)
{
    if (ftp_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_port),
        cmocka_unit_test(test_tftp_request),
        cmocka_unit_test(test_data_claim_allocates_only_on_match),
        cmocka_unit_test(test_cross_worker_and_limits),
        cmocka_unit_test(test_failed_transfer_file),
        cmocka_unit_test(test_contended_control_completion),
        cmocka_unit_test(test_pipelined_rest),
        cmocka_unit_test(test_flush_login_once),
        cmocka_unit_test(test_flush_and_overflow),
        cmocka_unit_test(test_pasv_without_parentheses),
        cmocka_unit_test(test_stou_server_filename),
        cmocka_unit_test(test_timeout),
        cmocka_unit_test(test_shutdown_timeout_timestamp),
        cmocka_unit_test(test_tftp_same_port),
        cmocka_unit_test(test_tftp_reused_request_port),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
