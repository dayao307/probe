/* T38 流式边界、事务降级与加密测试。author : devin_ai */
#include "db_test.h"

#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>

struct seen {
    unsigned count, detections;
    enum db_state states[16];
    uint32_t seq[16];
    int64_t code[16];
    bool encrypted, cut, rows;
    uint64_t affected;
    char sql[64], name[DB_NAME_MAX + 1U];
};

static bool emit(void *arg, const struct db_record *r)
{
    struct seen *v = arg;
    uint8_t event[8192];
    assert_true(v->count < RTE_DIM(v->seq));
    v->states[v->count] = r->state;
    v->seq[v->count] = r->txn_seq;
    v->code[v->count++] = r->has_code ? r->ret_code : INT64_MIN;
    v->encrypted = r->encrypted;
    v->cut = r->sql.truncated;
    v->rows = r->has_rows;
    v->affected = r->affected_rows;
    assert_true(r->sql.len < sizeof(v->sql));
    if (r->sql.len != 0U) {
        memcpy(v->sql, r->sql.bytes, r->sql.len);
    }
    v->sql[r->sql.len] = 0;
    assert_true(r->name.len < sizeof(v->name));
    if (r->name.len != 0U) {
        memcpy(v->name, r->name.bytes, r->name.len);
    }
    v->name[r->name.len] = 0;
    assert_true(db_record_event(r, r->tsc, 0U, event, sizeof(event)) > 0U);
    assert_int_equal(db_record_event(r, r->tsc, 0U, event, 1U), 0);
    return true;
}

static void inspect(void *arg, struct dp_flow *f, uint8_t dir, const struct detect_buf *b)
{
    (void)f;
    struct seen *v = arg;
    assert_int_equal(dir, 0U);
    assert_true(detect_buf_valid(b));
    if (b->buffer_id == DB_BUFFER_SQL) {
        ++v->detections;
    }
}

static struct db_worker *worker(struct seen *v, uint16_t cap)
{
    struct db_config cfg;
    db_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.sql_max = cap;
    cfg.arg = v;
    cfg.emit = emit;
    cfg.inspect = inspect;
    struct db_worker *w = db_worker_create(&cfg);
    assert_non_null(w);
    return w;
}

static void split(struct db_session *s, struct pkt_meta *m, uint8_t dir, const uint8_t *p,
                  uint32_t n)
{
    for (uint32_t i = 0U; i < n; ++i) {
        const enum proto_parse_status r = db_feed(s, m, dir, p + i, 1U);
        assert_true(r == PROTO_PARSE_OK || r == PROTO_PARSE_NEED_MORE);
    }
}

static void mysql_queue(void **unused)
{
    (void)unused;
    struct seen v = {0};
    struct db_worker *w = worker(&v, 6U);
    struct dp_flow f, overflow;
    dp_flow_init(&f, 0U, 1U);
    dp_flow_init(&overflow, 0U, 2U);
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    const struct db_entry *e = &db_registry[DB_MYSQL];
    struct db_session *s = e->session_init(w, DB_MYSQL, &f, &m);
    assert_non_null(s);
    assert_null(e->session_init(w, DB_MYSQL, &overflow, &m));
    static const uint8_t query[] = {9, 0, 0, 0, 3, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'};
    static const uint8_t ok[] = {7, 0, 0, 1, 0, 4, 0, 2, 0, 0, 0};
    for (unsigned i = 0U; i < DB_TXN_MAX + 1U; ++i) {
        split(s, &m, 0U, query, sizeof(query));
    }
    assert_int_equal(v.count, 1U);
    assert_int_equal(v.states[0], DB_INCOMPLETE);
    assert_int_equal(v.detections, DB_TXN_MAX + 1U);
    assert_true(v.cut);
    assert_string_equal(v.sql, "SELECT");
    split(s, &m, 1U, ok, sizeof(ok));
    assert_int_equal(v.count, 1U);
    split(s, &m, 1U, ok, sizeof(ok));
    assert_int_equal(v.seq[1], 2U);
    assert_int_equal(v.states[1], DB_COMPLETE);
    assert_int_equal(v.code[1], 0);
    assert_true(v.rows);
    assert_int_equal(v.affected, 4U);
    e->gap(s, 100U);
    assert_int_equal(v.count, DB_TXN_MAX + 1U);
    assert_int_equal(v.states[2], DB_GAP);
    assert_int_equal(db_feed(s, &m, 0U, query, sizeof(query)), PROTO_PARSE_REJECT);
    e->session_free(s, DB_TIMEOUT, 101U);
    assert_null(f.cl2.parser_state);
    assert_int_equal(db_worker_stats(w)->txn_full, 1U);
    assert_int_equal(db_worker_stats(w)->session_full, 1U);
    assert_int_equal(db_worker_stats(w)->gaps, 1U);
    db_worker_destroy(w);
}

static void mysql_query(struct db_session *s, struct pkt_meta *m, const char *sql)
{
    uint8_t frame[64] = {0, 0, 0, 0, 3};
    const size_t n = strlen(sql);
    assert_true(n <= sizeof(frame) - 5U);
    frame[0] = (uint8_t)(n + 1U);
    memcpy(frame + 5U, sql, n);
    split(s, m, 0U, frame, (uint32_t)n + 5U);
}

static void mysql_use_database(void **unused)
{
    (void)unused;
    static const uint8_t init_db[] = {4, 0, 0, 0, 2, 'o', 'l', 'd'};
    static const uint8_t ok[] = {7, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0};
    static const uint8_t err[] = {3, 0, 0, 1, 0xff, 0x19, 0x04};
    struct seen v = {0};
    struct db_worker *w = worker(&v, 24U);
    struct dp_flow f;
    dp_flow_init(&f, 0U, 1U);
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    const struct db_entry *e = &db_registry[DB_MYSQL];
    struct db_session *s = e->session_init(w, DB_MYSQL, &f, &m);
    assert_non_null(s);
    split(s, &m, 0U, init_db, sizeof(init_db));
    split(s, &m, 1U, ok, sizeof(ok));
    assert_int_equal(v.count, 0U);
    mysql_query(s, &m, " \tuSe\n`a``b c` ; ");
    split(s, &m, 1U, ok, sizeof(ok));
    assert_int_equal(v.count, 1U);
    assert_int_equal(v.code[0], 0);
    assert_string_equal(v.name, "old");
    mysql_query(s, &m, "USE missing");
    split(s, &m, 1U, err, sizeof(err));
    assert_int_equal(v.code[1], 1049);
    assert_string_equal(v.name, "a`b c");
    mysql_query(s, &m, "USE clipped                    ;");
    split(s, &m, 1U, ok, sizeof(ok));
    assert_true(v.cut);
    mysql_query(s, &m, "SELECT 1");
    split(s, &m, 1U, ok, sizeof(ok));
    assert_string_equal(v.name, "a`b c");
    mysql_query(s, &m, "USE plain");
    split(s, &m, 1U, ok, sizeof(ok));
    mysql_query(s, &m, "SELECT 1");
    split(s, &m, 1U, ok, sizeof(ok));
    assert_int_equal(v.count, 6U);
    assert_string_equal(v.name, "plain");
    e->session_free(s, DB_TIMEOUT, 0U);
    db_worker_destroy(w);
}

static void encrypted(void **unused)
{
    (void)unused;
    static const uint8_t my[] = {32, 0, 0, 1, 0, 0x0a, 0, 0};
    static const uint8_t pg[] = {0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f};
    static const uint8_t tls[] = {22, 3, 3, 0, 2, 0, 0};
    static const uint8_t ps[] = {'S', 22, 3, 3, 0, 2, 0, 0};
    for (enum db_proto proto = DB_MYSQL; proto < DB_COUNT; ++proto) {
        struct seen v = {0};
        struct db_worker *w = worker(&v, DB_SQL_MAX);
        struct dp_flow f;
        dp_flow_init(&f, 0U, 1U);
        struct pkt_meta m = {.key = {.l4_proto = 6U}};
        const struct db_entry *e = &db_registry[proto];
        struct db_session *s = e->session_init(w, proto, &f, &m);
        assert_non_null(s);
        if (proto == DB_MYSQL) {
            uint8_t req[36] = {0};
            memcpy(req, my, sizeof(my));
            assert_true(e->probe(req, sizeof(req), 0U));
            split(s, &m, 0U, req, sizeof(req));
        } else if (proto == DB_PGSQL) {
            assert_true(e->probe(pg, sizeof(pg), 0U));
            split(s, &m, 0U, pg, sizeof(pg));
            split(s, &m, 1U, ps, sizeof(ps));
        } else {
            assert_true(e->probe(tls, sizeof(tls), 0U));
            split(s, &m, 0U, tls, sizeof(tls));
        }
        split(s, &m, 1U, tls, sizeof(tls));
        e->session_free(s, DB_TIMEOUT, 20U);
        assert_int_equal(v.count, 1U);
        assert_true(v.encrypted);
        assert_int_equal(v.detections, 0U);
        assert_int_equal(v.states[0], DB_COMPLETE);
        db_worker_destroy(w);
    }
}

static void tds_gap_unicode(void **unused)
{
    (void)unused;
    static const uint8_t q1[] = {1, 0, 0, 11, 0, 0, 1, 0, 'u', 0, 0x3d};
    static const uint8_t q2[] = {1, 1, 0, 11, 0, 0, 2, 0, 0xd8, 0, 0xde};
    struct seen v = {0};
    struct db_worker *w = worker(&v, 4U);
    struct dp_flow f;
    dp_flow_init(&f, 0U, 1U);
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    const struct db_entry *e = &db_registry[DB_TDS];
    struct db_session *s = e->session_init(w, DB_TDS, &f, &m);
    assert_non_null(s);
    split(s, &m, 0U, q1, sizeof(q1));
    split(s, &m, 0U, q2, sizeof(q2));
    e->session_free(s, DB_TIMEOUT, 30U);
    assert_int_equal(v.count, 1U);
    assert_int_equal(v.states[0], DB_TIMEOUT);
    assert_string_equal(v.sql, "u");
    assert_true(v.cut);
    db_worker_destroy(w);
}

static void pgsql_minor_version(void **unused)
{
    (void)unused;
    uint8_t startup[] = {0, 0, 0, 16, 0, 3, 0, 2, 'u', 's', 'e', 'r', 0, 'u', 0, 0};
    static const uint8_t ready[] = {'Z', 0, 0, 0, 5, 'I'};
    static const uint8_t query[] = {'Q', 0, 0, 0, 13, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1', 0};
    struct seen v = {0};
    struct db_worker *w = worker(&v, DB_SQL_MAX);
    struct dp_flow f;
    dp_flow_init(&f, 0U, 1U);
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    const struct db_entry *e = &db_registry[DB_PGSQL];
    struct db_session *s = e->session_init(w, DB_PGSQL, &f, &m);
    assert_non_null(s);
    assert_true(e->probe(startup, sizeof(startup), 0U));
    startup[5] = 4U;
    assert_false(e->probe(startup, sizeof(startup), 0U));
    startup[5] = 3U;
    split(s, &m, 0U, startup, sizeof(startup));
    split(s, &m, 1U, ready, sizeof(ready));
    split(s, &m, 0U, query, sizeof(query));
    split(s, &m, 1U, ready, sizeof(ready));
    assert_int_equal(v.count, 1U);
    assert_int_equal(v.states[0], DB_COMPLETE);
    assert_string_equal(v.sql, "SELECT 1");
    e->session_free(s, DB_TIMEOUT, 0U);
    db_worker_destroy(w);
}

static void tds_attention(void **unused)
{
    (void)unused;
    static const uint8_t batch[] = {1, 1, 0, 10, 0, 0, 1, 0, 'q', 0};
    static const uint8_t attention[] = {6, 1, 0, 8, 0, 0, 1, 0};
    static const uint8_t done[] = {4, 1, 0, 17, 0, 0, 1, 0, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t ack[] = {4, 1, 0, 17, 0, 0, 1, 0, 0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0};
    struct seen v = {0};
    struct db_worker *w = worker(&v, DB_SQL_MAX);
    struct dp_flow f;
    dp_flow_init(&f, 0U, 1U);
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    const struct db_entry *e = &db_registry[DB_TDS];
    struct db_session *s = e->session_init(w, DB_TDS, &f, &m);
    assert_non_null(s);
    split(s, &m, 0U, batch, sizeof(batch));
    split(s, &m, 0U, attention, sizeof(attention));
    split(s, &m, 1U, done, sizeof(done));
    assert_int_equal(v.count, 0U);
    split(s, &m, 1U, ack, sizeof(ack));
    assert_int_equal(v.count, 1U);
    assert_int_equal(v.states[0], DB_COMPLETE);
    assert_int_equal(v.code[0], -1);
    split(s, &m, 0U, batch, sizeof(batch));
    split(s, &m, 1U, ack, sizeof(ack));
    assert_int_equal(v.count, 1U);
    split(s, &m, 1U, done, sizeof(done));
    assert_int_equal(v.count, 2U);
    assert_int_equal(v.code[1], 0);
    assert_int_equal(db_worker_stats(w)->bad_frame, 0U);
    e->session_free(s, DB_TIMEOUT, 0U);
    db_worker_destroy(w);
}

int main(void)
{
    if (db_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(mysql_queue),     cmocka_unit_test(mysql_use_database),
        cmocka_unit_test(encrypted),       cmocka_unit_test(pgsql_minor_version),
        cmocka_unit_test(tds_gap_unicode), cmocka_unit_test(tds_attention),
    };
    const int r = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return r;
}
