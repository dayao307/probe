/* T38 数据库解析器适配接口。author : devin_ai */
#ifndef PROBE_DB_H
#define PROBE_DB_H

#include <stddef.h>
#include "detect_buf.h"
#include "proto_parser.h"

#define DB_SQL_MAX 4096U
#define DB_NAME_MAX 256U
#define DB_MSG_MAX 1024U
#define DB_TXN_MAX 4U
#define DB_BUFFER_USER 0x3801U
#define DB_BUFFER_NAME 0x3802U
#define DB_BUFFER_SQL 0x3803U
#define DB_APP_REDIS 0x3804U

enum db_proto { DB_MYSQL, DB_PGSQL, DB_TDS, DB_TNS, DB_REDIS, DB_MONGODB, DB_COUNT };
enum db_state { DB_COMPLETE, DB_INCOMPLETE, DB_GAP, DB_TIMEOUT };
enum db_sql_type { DB_OTHER, DB_SELECT, DB_INSERT, DB_UPDATE, DB_DELETE, DB_DDL };

/* 同步借用的字段视图。 / Synchronously borrowed field view. */
struct db_text {
    const uint8_t *bytes;
    uint16_t len;
    bool truncated;
};

/* 单条数据库话单。 / One database record. */
struct db_record {
    uint64_t session_id, tsc, resp_time_ms, affected_rows;
    uint32_t txn_seq;
    enum db_proto proto;
    enum db_state state;
    enum db_sql_type sql_type;
    int64_t ret_code;
    bool encrypted, statement, has_response, has_code, has_rows;
    struct db_text user, name, sql, ret_msg;
};

/* 配置和同步回调。 / Configuration and synchronous callbacks. */
struct db_config {
    uint32_t sessions;
    uint64_t tsc_hz;
    uint16_t sql_max, user_max, name_max, msg_max;
    bool (*emit)(void *, const struct db_record *);
    void (*inspect)(void *, struct dp_flow *, uint8_t, const struct detect_buf *);
    void *arg;
};

struct db_stats {
    uint64_t session_full, txn_full, gaps, bad_frame, input_limit, event_drop;
};

struct db_worker;
struct db_session;

/* T11 解析器与模块局部生命周期。 / T11 parser and module-local lifecycle. */
struct db_entry {
    const struct proto_parser *parser;
    bool (*probe)(const uint8_t *, uint32_t, uint8_t);
    struct db_session *(*session_init)(struct db_worker *, enum db_proto, struct dp_flow *,
                                       const struct pkt_meta *);
    void (*gap)(struct db_session *, uint64_t);
    void (*session_free)(struct db_session *, enum db_state, uint64_t);
    const uint16_t *buffers;
    size_t buffer_count;
};

extern const struct db_entry db_registry[DB_COUNT];
void db_config_default(struct db_config *, uint64_t);
struct db_worker *db_worker_create(const struct db_config *);
void db_worker_destroy(struct db_worker *);
const struct db_stats *db_worker_stats(const struct db_worker *);
size_t db_session_size(void);
enum proto_parse_status db_feed(struct db_session *, struct pkt_meta *, uint8_t, const uint8_t *,
                                uint32_t);
size_t db_record_event(const struct db_record *, uint64_t, uint16_t, uint8_t *, size_t);

#endif
