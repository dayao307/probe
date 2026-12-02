/* T38 分帧、事务及元数据内部接口。author : devin_ai */
#ifndef PROBE_DB_INTERNAL_H
#define PROBE_DB_INTERNAL_H

#include <string.h>
#include <sys/types.h>
#include <rte_mempool.h>
#include "db.h"

#define DB_PREFIX (2U * DB_SQL_MAX + 256U)
#define DB_WIRE_MAX (16U * PROTO_PARSER_MAX_INPUT)

/* 有界帧前缀；剩余载荷原位跳过。 / Bounded prefix; excess body is skipped. */
struct db_dir {
    uint32_t have, left, used, total;
    uint8_t hdr[8];
    uint8_t buf[DB_PREFIX];
};

struct db_identity {
    uint8_t user[DB_NAME_MAX], name[DB_NAME_MAX];
    uint16_t user_len, name_len;
    bool user_cut, name_cut;
};

struct db_txn {
    struct db_identity identity;
    uint64_t start, affected_rows;
    int64_t code;
    uint32_t seq;
    enum db_sql_type sql_type;
    uint16_t sql_len, msg_len;
    bool sql_cut, msg_cut, has_code, has_rows;
    uint8_t sql[DB_SQL_MAX], msg[DB_MSG_MAX];
};

#define DB_TNS_TAIL 2048U
#define DB_FIFO_MAX 16U

/* Oracle TNS/TTC 连接状态。 / Oracle TNS/TTC connection state. */
struct db_tns {
    uint32_t sdu, msg_len, tail_len;
    uint16_t version, fifo_bits, user_len;
    uint8_t fifo, ano, type[2];
    bool large, connect_pending, user_pending, in_msg[2];
    uint8_t user[DB_NAME_MAX];
    uint8_t tail[DB_TNS_TAIL];
};

/* Redis RESP 请求/应答状态。 / Redis RESP request/reply state. */
struct db_redis {
    uint64_t pending;
    struct db_redis_num {
        uint64_t value, bulk;
        uint32_t line;
        bool negative;
    } num[2];
    uint32_t args, arg, sql_len, word_used;
    uint16_t word_len[4], change_len, msg_len;
    uint8_t req, rep, top, reply_type, hello, change_kind;
    bool sql_cut, msg_cut, error, attr, push, inline_cmd, word_space, redact;
    uint32_t change_seq, prev_seq;
    uint16_t prev_len;
    bool prev_set;
    uint8_t kind[DB_TXN_MAX];
    uint8_t prev[DB_NAME_MAX];
    uint8_t word[4][DB_NAME_MAX];
    uint8_t change[DB_NAME_MAX];
    uint8_t msg[DB_MSG_MAX];
    uint8_t sql[DB_SQL_MAX];
};

/* MongoDB 线协议请求队列。 / MongoDB wire-protocol request queue. */
struct db_mongo {
    uint32_t ids[DB_FIFO_MAX];
    uint32_t change_id;
    uint16_t change_len;
    uint8_t head, fifo, kinds[DB_FIFO_MAX];
    bool change;
    uint8_t user[DB_NAME_MAX];
    uint8_t sql[DB_SQL_MAX];
};

struct db_worker {
    struct db_config cfg;
    struct db_stats stats;
    struct rte_mempool *pool;
} __rte_cache_aligned;

struct db_session {
    struct db_worker *w;
    struct dp_flow *flow;
    uint64_t started, now;
    enum db_proto proto;
    uint32_t seq, debt;
    uint8_t oldest, count, phase;
    bool stopped, encrypted, handshake;
    union {
        struct {
            uint32_t caps, server_caps, columns;
            uint8_t result, change_db;
            uint16_t database_len;
            bool continuation, server_continuation;
            uint8_t database[DB_NAME_MAX + 1U];
        } my;
        struct {
            uint8_t negotiation;
            bool executing, bound, known, sql_cut;
            uint8_t grouped;
            uint16_t groups;
            uint16_t sql_len, statement_len, portal_len;
            uint8_t statement[DB_NAME_MAX], portal[DB_NAME_MAX], sql[DB_SQL_MAX];
        } pg;
        struct {
            struct db_tds_dir {
                uint8_t type;
                bool eom, active;
            } stream[2];
            bool modern, client_prelogin, attention;
        } tds;
        struct db_tns tns;
        struct db_redis redis;
        struct db_mongo mongo;
    } wire;
    struct db_identity identity;
    struct db_dir dir[2];
    struct db_txn pending[DB_TXN_MAX];
} __rte_cache_aligned;

static inline uint32_t db_le(const uint8_t *p, unsigned n)
{
    uint32_t v = 0;
    for (unsigned i = n; i > 0U; --i) {
        v = v << 8U | p[i - 1U];
    }
    return v;
}

static inline uint32_t db_be(const uint8_t *p, unsigned n)
{
    uint32_t v = 0;
    for (unsigned i = 0U; i < n; ++i) {
        v = v << 8U | p[i];
    }
    return v;
}

uint32_t db_header(struct db_dir *, const uint8_t *, uint32_t, uint32_t);
uint32_t db_body(struct db_dir *, const uint8_t *, uint32_t);
uint16_t db_utf16(uint8_t *, uint16_t, const uint8_t *, uint32_t, bool *);
void db_identity_set(struct db_session *, bool, const uint8_t *, uint32_t, bool);
struct db_txn *db_front(struct db_session *);
struct db_txn *db_statement(struct db_session *, const uint8_t *, uint32_t, bool, bool);
void db_drop(struct db_session *);
void db_result(struct db_session *, int64_t, const uint8_t *, uint32_t, bool);
void db_rows(struct db_session *, uint64_t);
void db_finish(struct db_session *);
void db_handshake(struct db_session *, bool);

bool mysql_probe(const uint8_t *, uint32_t, uint8_t);
bool pgsql_probe(const uint8_t *, uint32_t, uint8_t);
bool tds_probe(const uint8_t *, uint32_t, uint8_t);
bool tns_probe(const uint8_t *, uint32_t, uint8_t);
bool redis_probe(const uint8_t *, uint32_t, uint8_t);
bool mongodb_probe(const uint8_t *, uint32_t, uint8_t);
enum proto_parse_status mysql_parse(struct db_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status pgsql_parse(struct db_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status tds_parse(struct db_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status tns_parse(struct db_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status redis_parse(struct db_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status mongodb_parse(struct db_session *, uint8_t, const uint8_t *, uint32_t);

#endif
