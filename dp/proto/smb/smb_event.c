/* SMB 话单的 TLV 事件编码。author : devin_ai */

#include "smb.h"

#include <string.h>

#include "event.h"
#include "gen/xdr_fields.h"

static void le(uint8_t *out, uint64_t value, unsigned n)
{
    for (unsigned i = 0U; i < n; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8U;
    }
}

/* 方言编号转 schema 版本字符串。 */
static const char *dialect_name(uint16_t d)
{
    switch (d) {
    case 0x0202U:
        return "2.0.2";
    case 0x0210U:
        return "2.1";
    case 0x0300U:
        return "3.0";
    case 0x0302U:
        return "3.0.2";
    case 0x0311U:
        return "3.1.1";
    case 0x02FFU:
        return "2.x";
    default:
        return NULL;
    }
}

#define FIELD(id, p, n) (tlvs[count++] = (struct dp_event_tlv){DP_XDR_SMB_FIELD_##id, n, p})
#define TEXT(id, s) FIELD(id, (const uint8_t *)(s), (uint16_t)strlen(s))
#define VALUE(id, buf, v)                                                                          \
    do {                                                                                           \
        le(buf, v, sizeof(buf));                                                                   \
        FIELD(id, buf, sizeof(buf));                                                               \
    } while (0)
#define STR(id, t, b)                                                                              \
    do {                                                                                           \
        if ((t).len != 0U || (t).truncated) {                                                      \
            FIELD(id, b, (t).len);                                                                 \
            if ((t).truncated) {                                                                   \
                FIELD(id##_TRUNCATED, &truncated, 1U);                                             \
            }                                                                                      \
        }                                                                                          \
    } while (0)

size_t smb_record_event(const struct smb_record *r, uint64_t ts_ns, uint16_t lcore, uint8_t *output,
                        size_t cap)
{
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const char *const events[] = {"login", "tree_connect", "file", "delete", "rename"};
    static const char *const actions[] = {"create", "read", "write", "close", "delete", "rename"};
    if (r == NULL || output == NULL || cap < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->state >= RTE_DIM(states) || (unsigned)r->event >= RTE_DIM(events) ||
        r->user.len > sizeof(r->user_b) || r->domain.len > sizeof(r->domain_b) ||
        r->host.len > sizeof(r->host_b) || r->share.len > sizeof(r->share_b) ||
        r->file_name.len > sizeof(r->file_name_b)) {
        return 0U;
    }
    struct dp_event_tlv tlvs[24];
    size_t count = 0U;
    uint8_t seq[4], resp[8], ts[8], rd[8], wr[8], op[RTE_DIM(actions) * 8U];
    char status[11];
    const uint8_t truncated = 1U, encrypted = r->encrypted ? 1U : 0U;
    TEXT(RECORD_TYPE, "smb");
    VALUE(TXN_SEQ, seq, r->txn_seq);
    TEXT(TXN_STATE, states[r->state]);
    VALUE(TS, ts, ts_ns);
    TEXT(SMB_EVENT, events[r->event]);
    const char *version = dialect_name(r->dialect);
    if (version != NULL) {
        TEXT(SMB_VERSION, version);
    }
    STR(SMB_USER, r->user, r->user_b);
    STR(SMB_DOMAIN, r->domain, r->domain_b);
    STR(SMB_HOST, r->host, r->host_b);
    STR(SMB_SHARE, r->share, r->share_b);
    STR(SMB_FILE_NAME, r->file_name, r->file_name_b);
    if (r->actions != 0U) {
        uint16_t used = 0U;
        for (unsigned i = 0U; i < RTE_DIM(actions); ++i) {
            if ((r->actions & (1U << i)) != 0U) {
                const uint16_t n = (uint16_t)strlen(actions[i]);
                le(op + used, n, 2U);
                memcpy(op + used + 2U, actions[i], n);
                used = (uint16_t)(used + n + 2U);
            }
        }
        FIELD(SMB_ACTION, op, used);
        if (r->event == SMB_FILE) {
            VALUE(SMB_READ_BYTES, rd, r->read_bytes);
            VALUE(SMB_WRITE_BYTES, wr, r->write_bytes);
        }
    }
    if (r->has_status) {
        static const char hex[] = "0123456789ABCDEF";
        status[0] = '0';
        status[1] = 'x';
        for (unsigned i = 0U; i < 8U; ++i) {
            status[2U + i] = hex[(r->status >> (28U - 4U * i)) & 15U];
        }
        status[10] = '\0';
        TEXT(SMB_STATUS, status);
        VALUE(RESP_TIME_MS, resp, r->resp_ms);
    }
    FIELD(SMB_ENCRYPTED, &encrypted, 1U);
    size_t written;
    if (dp_event_tlvs_encode(output + DP_EVENT_HEADER_SIZE, cap - DP_EVENT_HEADER_SIZE, tlvs, count,
                             &written) != DP_EVENT_OK) {
        return 0U;
    }
    const struct dp_event_header header = {.magic = DP_EVENT_MAGIC,
                                           .version = DP_EVENT_VERSION,
                                           .type = DP_EVENT_XDR,
                                           .length = DP_EVENT_HEADER_SIZE + written,
                                           .lcore_id = lcore,
                                           .tsc = r->tsc,
                                           .session_id = r->session_id};
    return dp_event_header_encode(output, &header) == DP_EVENT_OK ? header.length : 0U;
}
