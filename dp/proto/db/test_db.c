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
    static const uint8_t tls[] = {22, 3, 3, 0, 0xc8, 1, 0, 0, 0xc4, 3, 3, 0, 0, 0, 0, 0, 0};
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

static struct db_session *open_db(struct db_worker *w, enum db_proto proto, struct dp_flow *f,
                                  struct pkt_meta *m)
{
    dp_flow_init(f, 0U, 1U);
    struct db_session *s = db_registry[proto].session_init(w, proto, f, m);
    assert_non_null(s);
    return s;
}

static void redis_redact_select_gap(void **unused)
{
    (void)unused;
    static const char auth[] = "*3\r\n$4\r\nAUTH\r\n$5\r\nalice\r\n$6\r\ns3cret\r\n";
    static const char select[] = "*2\r\n$6\r\nSELECT\r\n$1\r\n3\r\n";
    static const char get[] = "GET k\r\n";
    static const char ok[] = "+OK\r\n";
    static const char fail[] = "-ERR wrong type\r\n";
    struct seen v = {0};
    struct db_worker *w = worker(&v, DB_SQL_MAX);
    struct dp_flow f;
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    struct db_session *s = open_db(w, DB_REDIS, &f, &m);
    assert_true(db_registry[DB_REDIS].probe((const uint8_t *)auth, sizeof(auth) - 1U, 0U));
    split(s, &m, 0U, (const uint8_t *)auth, sizeof(auth) - 1U);
    split(s, &m, 1U, (const uint8_t *)ok, sizeof(ok) - 1U);
    assert_int_equal(v.count, 1U);
    assert_string_equal(v.sql, "AUTH alice");
    split(s, &m, 0U, (const uint8_t *)select, sizeof(select) - 1U);
    split(s, &m, 1U, (const uint8_t *)ok, sizeof(ok) - 1U);
    split(s, &m, 0U, (const uint8_t *)get, sizeof(get) - 1U);
    split(s, &m, 1U, (const uint8_t *)fail, sizeof(fail) - 1U);
    assert_int_equal(v.count, 3U);
    assert_string_equal(v.name, "3");
    assert_string_equal(v.sql, "GET k");
    assert_int_equal(v.code[2], -1);
    split(s, &m, 0U, (const uint8_t *)get, sizeof(get) - 1U);
    db_registry[DB_REDIS].gap(s, 10U);
    assert_int_equal(v.count, 4U);
    assert_int_equal(v.states[3], DB_GAP);
    assert_int_equal(v.detections, 4U);
    assert_int_equal(db_worker_stats(w)->bad_frame, 0U);
    db_registry[DB_REDIS].session_free(s, DB_TIMEOUT, 20U);
    assert_int_equal(v.count, 4U);
    db_worker_destroy(w);
}

static void redis_hello_inline_pipeline(void **unused)
{
    (void)unused;
    static const char hello[] = "*7\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$7\r\nSETNAME\r\n$1\r\nx\r\n"
                                "$4\r\nAUTH\r\n$3\r\nbob\r\n$3\r\npw7\r\n";
    static const char quoted[] = "\"AUTH\" \"pw9\"\r\n";
    static const char pipe1[] = "*2\r\n$6\r\nSELECT\r\n$1\r\n5\r\n*2\r\n$3\r\nGET\r\n$5\r\nab";
    static const char pipe2[] = "cde\r\n";
    static const char ok[] = "+OK\r\n";
    static const char bad[] = "-ERR bad\r\n";
    static const char val[] = "$1\r\nv\r\n";
    struct seen v = {0};
    struct db_worker *w = worker(&v, DB_SQL_MAX);
    struct dp_flow f;
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    struct db_session *s = open_db(w, DB_REDIS, &f, &m);
    split(s, &m, 0U, (const uint8_t *)hello, sizeof(hello) - 1U);
    split(s, &m, 1U, (const uint8_t *)ok, sizeof(ok) - 1U);
    assert_int_equal(v.count, 1U);
    assert_string_equal(v.sql, "HELLO 3 SETNAME x AUTH bob");
    split(s, &m, 0U, (const uint8_t *)quoted, sizeof(quoted) - 1U);
    split(s, &m, 1U, (const uint8_t *)bad, sizeof(bad) - 1U);
    assert_int_equal(v.count, 2U);
    assert_null(strstr(v.sql, "pw9"));
    split(s, &m, 0U, (const uint8_t *)pipe1, sizeof(pipe1) - 1U);
    split(s, &m, 1U, (const uint8_t *)ok, sizeof(ok) - 1U);
    split(s, &m, 0U, (const uint8_t *)pipe2, sizeof(pipe2) - 1U);
    split(s, &m, 1U, (const uint8_t *)val, sizeof(val) - 1U);
    assert_int_equal(v.count, 4U);
    assert_string_equal(v.sql, "GET abcde");
    assert_string_equal(v.name, "5");
    static const char select9[] = "SELECT 99\r\n";
    static const char get[] = "GET k\r\n";
    split(s, &m, 0U, (const uint8_t *)select9, sizeof(select9) - 1U);
    split(s, &m, 1U, (const uint8_t *)bad, sizeof(bad) - 1U);
    split(s, &m, 0U, (const uint8_t *)get, sizeof(get) - 1U);
    split(s, &m, 1U, (const uint8_t *)val, sizeof(val) - 1U);
    assert_int_equal(v.count, 6U);
    assert_string_equal(v.name, "5");
    assert_int_equal(db_worker_stats(w)->bad_frame, 0U);
    db_registry[DB_REDIS].session_free(s, DB_TIMEOUT, 20U);
    db_worker_destroy(w);
}

static void mongodb_redact_truncate(void **unused)
{
    (void)unused;
    static const uint8_t create[] = {
        87, 0,   0,   0,   1, 0,   0,   0,   0,   0,   0,   0,   221, 7,   0,  0,   0,   0,
        0,  0,   0,   66,  0, 0,   0,   2,   99,  114, 101, 97,  116, 101, 85, 115, 101, 114,
        0,  2,   0,   0,   0, 117, 0,   2,   112, 119, 100, 0,   7,   0,   0,  0,   115, 101,
        99, 114, 101, 116, 0, 4,   114, 111, 108, 101, 115, 0,   5,   0,   0,  0,   0,   2,
        36, 100, 98,  0,   6, 0,   0,   0,   97,  100, 109, 105, 110, 0,   0};
    static const uint8_t ok[] = {38,  0,   0, 0, 9, 0, 0, 0, 1,  0,   0,  0, 221,
                                 7,   0,   0, 0, 0, 0, 0, 0, 17, 0,   0,  0, 1,
                                 111, 107, 0, 0, 0, 0, 0, 0, 0,  240, 63, 0};
    static const uint8_t runt[] = {15, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xdd, 7, 0, 0};
    for (uint16_t cap = DB_SQL_MAX; cap >= 8U; cap = (uint16_t)(cap == 8U ? 0U : 8U)) {
        struct seen v = {0};
        struct db_worker *w = worker(&v, cap);
        struct dp_flow f;
        struct pkt_meta m = {.key = {.l4_proto = 6U}};
        struct db_session *s = open_db(w, DB_MONGODB, &f, &m);
        assert_true(db_registry[DB_MONGODB].probe(create, sizeof(create), 0U));
        split(s, &m, 0U, create, sizeof(create));
        split(s, &m, 1U, ok, sizeof(ok));
        assert_int_equal(v.count, 1U);
        assert_int_equal(v.states[0], DB_COMPLETE);
        assert_int_equal(v.code[0], 0);
        assert_string_equal(v.name, "admin");
        assert_string_equal(
            v.sql, cap == 8U ? "{\"create" : "{\"createUser\":\"u\",\"pwd\":\"***\",\"roles\":[]}");
        assert_true(v.cut == (cap == 8U));
        assert_int_equal(db_feed(s, &m, 0U, runt, sizeof(runt)), PROTO_PARSE_REJECT);
        db_registry[DB_MONGODB].session_free(s, DB_TIMEOUT, 20U);
        db_worker_destroy(w);
    }
}

static void tns_error_ano_encrypted(void **unused)
{
    (void)unused;
    static const uint8_t connect[] = {
        0,  106, 0,  0,  1,  0,  0,  0,  1,  62, 1,  44, 0,  0,  32, 0,  255, 255, 127, 8,  0,  0,
        0,  1,   0,  48, 0,  58, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,   0,   0,   0,  0,  0,
        0,  0,   0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  40, 68, 69,  83,  67,  82, 73, 80,
        84, 73,  79, 78, 61, 40, 67, 79, 78, 78, 69, 67, 84, 95, 68, 65, 84,  65,  61,  40, 83, 69,
        82, 86,  73, 67, 69, 95, 78, 65, 77, 69, 61, 79, 82, 67, 76, 41, 41,  41};
    static const uint8_t accept[] = {0,   40,  0, 0, 2, 0, 0,  0, 1, 62, 0,   0,  32, 0,
                                     255, 255, 0, 1, 0, 0, 0,  0, 0, 0,  0,   0,  0,  0,
                                     0,   0,   0, 0, 0, 0, 32, 0, 0, 0,  255, 255};
    static const uint8_t ano[] = {0,  0,  0, 31, 6, 0, 0, 0, 0, 0, 222, 173, 190, 239, 0, 146,
                                  10, 32, 1, 0,  0, 4, 0, 0, 4, 0, 3,   0,   0,   0,   0};
    static const uint8_t sealed[] = {0, 0, 0, 16, 6, 0, 0, 0, 0, 0, 154, 124, 17, 224, 91, 61};
    static const uint8_t query[] = {0,  0,   0,  51, 6,  0,  0,  0,  0,  0,  3,  94, 3,
                                    2,  128, 97, 0,  1,  1,  13, 0,  1,  1,  0,  0,  13,
                                    68, 69,  76, 69, 84, 69, 32, 70, 82, 79, 77, 32, 116,
                                    0,  0,   0,  0,  0,  0,  0,  0,  0,  0,  0,  0};
    static const uint8_t error[] = {
        0,   0,  0,   55,  6,   0,   0,  0,   0,   0,   4,   1,   2,   0,   0,   79,  82,  65,  45,
        48,  48, 57,  52,  50,  58,  32, 116, 97,  98,  108, 101, 32,  111, 114, 32,  118, 105, 101,
        119, 32, 100, 111, 101, 115, 32, 110, 111, 116, 32,  101, 120, 105, 115, 116, 10};
    struct seen v = {0};
    struct db_worker *w = worker(&v, DB_SQL_MAX);
    struct dp_flow f;
    struct pkt_meta m = {.key = {.l4_proto = 6U}};
    struct db_session *s = open_db(w, DB_TNS, &f, &m);
    assert_true(db_registry[DB_TNS].probe(connect, sizeof(connect), 0U));
    assert_false(db_registry[DB_TNS].probe(query, sizeof(query), 0U));
    split(s, &m, 0U, connect, sizeof(connect));
    split(s, &m, 1U, accept, sizeof(accept));
    split(s, &m, 0U, query, sizeof(query));
    split(s, &m, 1U, error, sizeof(error));
    assert_int_equal(v.count, 1U);
    assert_string_equal(v.name, "ORCL");
    assert_string_equal(v.sql, "DELETE FROM t");
    assert_int_equal(v.code[0], 942);
    db_registry[DB_TNS].session_free(s, DB_TIMEOUT, 20U);
    s = open_db(w, DB_TNS, &f, &m);
    split(s, &m, 0U, connect, sizeof(connect));
    split(s, &m, 1U, accept, sizeof(accept));
    split(s, &m, 0U, ano, sizeof(ano));
    split(s, &m, 1U, ano, sizeof(ano));
    split(s, &m, 0U, sealed, sizeof(sealed));
    split(s, &m, 0U, query, sizeof(query));
    assert_int_equal(v.count, 2U);
    assert_true(v.encrypted);
    assert_int_equal(v.detections, 1U);
    db_registry[DB_TNS].session_free(s, DB_TIMEOUT, 30U);
    assert_int_equal(v.count, 2U);
    s = open_db(w, DB_TNS, &f, &m);
    split(s, &m, 0U, connect, sizeof(connect));
    split(s, &m, 1U, accept, sizeof(accept));
    split(s, &m, 0U, ano, sizeof(ano));
    split(s, &m, 0U, query, sizeof(query));
    split(s, &m, 1U, ano, sizeof(ano));
    split(s, &m, 0U, sealed, sizeof(sealed));
    assert_int_equal(v.count, 4U);
    assert_int_equal(v.states[2], DB_INCOMPLETE);
    assert_true(v.seq[2] < v.seq[3]);
    assert_true(v.encrypted);
    db_registry[DB_TNS].session_free(s, DB_TIMEOUT, 40U);
    assert_int_equal(v.count, 4U);
    db_worker_destroy(w);
}

int main(void)
{
    if (db_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(mysql_queue),
        cmocka_unit_test(mysql_use_database),
        cmocka_unit_test(encrypted),
        cmocka_unit_test(pgsql_minor_version),
        cmocka_unit_test(tds_gap_unicode),
        cmocka_unit_test(tds_attention),
        cmocka_unit_test(redis_redact_select_gap),
        cmocka_unit_test(redis_hello_inline_pipeline),
        cmocka_unit_test(mongodb_redact_truncate),
        cmocka_unit_test(tns_error_ano_encrypted),
    };
    const int r = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return r;
}
