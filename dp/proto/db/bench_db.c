/* 固定语句/响应微基准，仅计逐包解析。author : devin_ai */
#include "db_test.h"

#include <rte_cycles.h>

#define LOOPS 200000U

static const uint8_t my_q[] = {9, 0, 0, 0, 3, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'};
static const uint8_t my_r[] = {7, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0};
static const uint8_t pg_open[] = {0, 0, 0, 16, 0, 3, 0, 0, 'u', 's', 'e', 'r', 0, 'u', 0, 0};
static const uint8_t pg_z[] = {'Z', 0, 0, 0, 5, 'I'};
static const uint8_t pg_q[] = {'Q', 0, 0, 0, 13, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1', 0};
static const uint8_t tds_q[] = {1,   1, 0,   24, 0,   0, 1,   0, 'S', 0, 'E', 0,
                                'L', 0, 'E', 0,  'C', 0, 'T', 0, ' ', 0, '1', 0};
static const uint8_t tds_r[] = {4, 1, 0, 17, 0, 0, 1, 0, 0xfd, 0x10, 0, 0, 0, 1, 0, 0, 0};
static const uint8_t tns_open[] = {
    0,  92, 0,  0,  1,  0,  0,  0,  1,  62, 1,  44, 0,  0,  32, 0,  255, 255, 127, 8,  0,  0,  0,
    1,  0,  34, 0,  58, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,   0,   0,   0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  40, 67, 79, 78, 78,  69,  67,  84, 95, 68, 65,
    84, 65, 61, 40, 83, 69, 82, 86, 73, 67, 69, 95, 78, 65, 77, 69, 61,  79,  82,  67, 76, 41, 41};
static const uint8_t tns_accept[] = {0,   40,  0, 0, 2, 0, 0,  0, 1, 62, 0,   0,  32, 0,
                                     255, 255, 0, 1, 0, 0, 0,  0, 0, 0,  0,   0,  0,  0,
                                     0,   0,   0, 0, 0, 0, 32, 0, 0, 0,  255, 255};
static const uint8_t tns_q[] = {0,   0,  0,  56, 6,  0,  0,  0,  0,  0,  3,  94, 3,  2,
                                128, 97, 0,  1,  1,  13, 0,  1,  1,  0,  0,  18, 83, 69,
                                76,  69, 67, 84, 32, 49, 32, 70, 82, 79, 77, 32, 68, 85,
                                65,  76, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0};
static const uint8_t tns_r[] = {0, 0, 0, 15, 6, 0, 0, 0, 0, 0, 4, 1, 2, 0, 0};
static const uint8_t redis_q[] = {'G', 'E', 'T', ' ', 'k', '\r', '\n'};
static const uint8_t redis_r[] = {'$', '1', '\r', '\n', 'v', '\r', '\n'};
static const uint8_t mongo_q[] = {49, 0,   0, 0, 1,  0,   0,  0, 0, 0,   0,   0,   221, 7, 0, 0, 0,
                                  0,  0,   0, 0, 28, 0,   0,  0, 2, 102, 105, 110, 100, 0, 2, 0, 0,
                                  0,  116, 0, 2, 36, 100, 98, 0, 2, 0,   0,   0,   100, 0, 0};
static const uint8_t mongo_r[] = {38,  0,   0, 0, 2, 0, 0, 0, 1,  0,   0,  0, 221,
                                  7,   0,   0, 0, 0, 0, 0, 0, 17, 0,   0,  0, 1,
                                  111, 107, 0, 0, 0, 0, 0, 0, 0,  240, 63, 0};

int main(void)
{
    if (db_test_eal() < 0) {
        return 1;
    }
    struct db_config cfg;
    db_config_default(&cfg, rte_get_timer_hz());
    cfg.sessions = 1U;
    struct db_worker *w = db_worker_create(&cfg);
    if (w == NULL) {
        return 1;
    }
    static const struct {
        const uint8_t *q, *r;
        uint32_t qlen, rlen;
    } fixtures[] = {
        {my_q, my_r, sizeof(my_q), sizeof(my_r)},
        {pg_q, pg_z, sizeof(pg_q), sizeof(pg_z)},
        {tds_q, tds_r, sizeof(tds_q), sizeof(tds_r)},
        {tns_q, tns_r, sizeof(tns_q), sizeof(tns_r)},
        {redis_q, redis_r, sizeof(redis_q), sizeof(redis_r)},
        {mongo_q, mongo_r, sizeof(mongo_q), sizeof(mongo_r)},
    };
    for (unsigned i = 0U; i < DB_COUNT; ++i) {
        struct dp_flow f;
        dp_flow_init(&f, 0U, 1U);
        struct pkt_meta m = {.key = {.l4_proto = 6U}};
        const struct db_entry *e = &db_registry[i];
        struct db_session *s = e->session_init(w, i, &f, &m);
        if (s == NULL) {
            return 1;
        }
        if (i == DB_PGSQL && (db_feed(s, &m, 0U, pg_open, sizeof(pg_open)) != PROTO_PARSE_OK ||
                              db_feed(s, &m, 1U, pg_z, sizeof(pg_z)) != PROTO_PARSE_OK)) {
            return 1;
        }
        if (i == DB_TNS && (db_feed(s, &m, 0U, tns_open, sizeof(tns_open)) != PROTO_PARSE_OK ||
                            db_feed(s, &m, 1U, tns_accept, sizeof(tns_accept)) != PROTO_PARSE_OK)) {
            return 1;
        }
        const uint64_t start = rte_get_timer_cycles();
        for (unsigned j = 0U; j < LOOPS; ++j) {
            if (db_feed(s, &m, 0U, fixtures[i].q, fixtures[i].qlen) != PROTO_PARSE_OK ||
                db_feed(s, &m, 1U, fixtures[i].r, fixtures[i].rlen) != PROTO_PARSE_OK) {
                return 1;
            }
        }
        const double ns =
            (double)(rte_get_timer_cycles() - start) * 1e9 / cfg.tsc_hz / (2U * LOOPS);
        if (f.cl2.txn_seq != LOOPS) {
            return 1;
        }
        printf("%s: %zu B/session, %.2f ns/packet\n", e->parser->name, db_session_size(), ns);
        e->session_free(s, DB_INCOMPLETE, 0U);
    }
    db_worker_destroy(w);
    (void)rte_eal_cleanup();
    return 0;
}
