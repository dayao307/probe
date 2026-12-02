/* 数据库话单 TLV 编码。author : devin_ai */
#include "db.h"

#include <string.h>
#include "event.h"
#include "gen/xdr_fields.h"

static void number(uint8_t *p, uint64_t val, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) {
        p[i] = (uint8_t)val;
        val >>= 8U;
    }
}

#define ID(x) DP_XDR_DB_FIELD_##x
#define TLV(id, p, n) (tlvs[count++] = (struct dp_event_tlv){id, n, p})
#define STR(id, s) TLV(ID(id), (const uint8_t *)(s), (uint16_t)strlen(s))
#define NUM(id, bytes, value)                                                                      \
    do {                                                                                           \
        number(bytes, value, sizeof(bytes));                                                       \
        TLV(ID(id), bytes, sizeof(bytes));                                                         \
    } while (0)

size_t db_record_event(const struct db_record *r, uint64_t ts_ns, uint16_t core, uint8_t *out,
                       size_t cap)
{
    static const char *const protos[] = {"mysql", "pgsql", "mssql", "oracle", "redis", "mongodb"};
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const char *const types[] = {"other", "select", "insert", "update", "delete", "ddl"};
    static const uint16_t ids[][3] = {
        {ID(DB_USER), ID(DB_USER_TRUNCATED), DB_NAME_MAX},
        {ID(DB_NAME), ID(DB_NAME_TRUNCATED), DB_NAME_MAX},
        {ID(DB_SQL), ID(DB_SQL_TRUNCATED), DB_SQL_MAX},
        {ID(DB_RET_MSG), ID(DB_RET_MSG_TRUNCATED), DB_MSG_MAX},
    };
    if (r == NULL || out == NULL || cap < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->proto >= RTE_DIM(protos) || (unsigned)r->state >= RTE_DIM(states) ||
        (unsigned)r->sql_type >= RTE_DIM(types)) {
        return 0U;
    }
    size_t count = 0U;
    struct dp_event_tlv tlvs[10U + 2U * RTE_DIM(ids)];
    uint8_t ts[8], seq[4], resp[8], code[8], rows[8];
    const uint8_t encrypted = r->encrypted, truncated = 1U;
    const struct db_text fields[] = {r->user, r->name, r->sql, r->ret_msg};
    STR(RECORD_TYPE, "db");
    NUM(TS, ts, ts_ns);
    NUM(TXN_SEQ, seq, r->txn_seq);
    STR(TXN_STATE, states[r->state]);
    STR(DB_TYPE, protos[r->proto]);
    TLV(ID(DB_ENCRYPTED), &encrypted, 1U);
    if (r->statement) {
        STR(DB_SQL_TYPE, types[r->sql_type]);
    }
    if (r->has_response) {
        NUM(RESP_TIME_MS, resp, r->resp_time_ms);
    }
    if (r->has_code) {
        NUM(DB_RET_CODE, code, (uint64_t)r->ret_code);
    }
    if (r->has_rows) {
        NUM(DB_AFFECTED_ROWS, rows, r->affected_rows);
    }
    for (unsigned i = 0U; i < RTE_DIM(ids); ++i) {
        const struct db_text *f = &fields[i];
        if (f->len > ids[i][2] || (f->bytes == NULL && (f->len != 0U || f->truncated))) {
            return 0U;
        }
        if (f->len != 0U || f->truncated) {
            TLV(ids[i][0], f->bytes, f->len);
        }
        if (f->truncated) {
            TLV(ids[i][1], &truncated, 1U);
        }
    }
    size_t written;
    if (dp_event_tlvs_encode(out + DP_EVENT_HEADER_SIZE, cap - DP_EVENT_HEADER_SIZE, tlvs, count,
                             &written) != DP_EVENT_OK) {
        return 0U;
    }
    const struct dp_event_header header = {.magic = DP_EVENT_MAGIC,
                                           .version = DP_EVENT_VERSION,
                                           .type = DP_EVENT_XDR,
                                           .length = DP_EVENT_HEADER_SIZE + written,
                                           .lcore_id = core,
                                           .tsc = r->tsc,
                                           .session_id = r->session_id};
    return dp_event_header_encode(out, &header) == DP_EVENT_OK ? header.length : 0U;
}
