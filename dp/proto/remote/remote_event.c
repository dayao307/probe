/* 远程访问话单 TLV 编码。author : devin_ai */

#include "remote.h"

#include <string.h>
#include "event.h"
#include "gen/xdr_fields.h"

static void number(uint8_t *p, uint64_t value, size_t n)
{
    for (size_t i = 0U; i < n; ++i) {
        p[i] = (uint8_t)value;
        value >>= 8U;
    }
}

#define ID(x) DP_XDR_REMOTE_FIELD_##x
#define TLV(id, p, n) (tlvs[count++] = (struct dp_event_tlv){id, n, p})
#define TEXT(id, s) TLV(ID(id), (const uint8_t *)(s), (uint16_t)strlen(s))
#define NUMBER(id, b, value)                                                                       \
    do {                                                                                           \
        number(b, value, sizeof(b));                                                               \
        TLV(ID(id), b, sizeof(b));                                                                 \
    } while (0)

size_t remote_record_event(const struct remote_record *r, uint64_t ts_ns, uint16_t core,
                           uint8_t *out, size_t cap)
{
    static const char *const protos[] = {"ssh", "telnet", "rdp", "vnc"};
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const char *const auth[] = {"unknown", "success", "failed"};
    static const uint16_t ids[][2] = {
        {ID(REMOTE_CLIENT_VER), ID(REMOTE_CLIENT_VER_TRUNCATED)},
        {ID(REMOTE_SERVER_VER), ID(REMOTE_SERVER_VER_TRUNCATED)},
        {ID(REMOTE_HASSH), ID(REMOTE_HASSH_TRUNCATED)},
        {ID(REMOTE_HASSH_SERVER), ID(REMOTE_HASSH_SERVER_TRUNCATED)},
        {ID(REMOTE_USER), ID(REMOTE_USER_TRUNCATED)},
        {ID(REMOTE_SECURITY), ID(REMOTE_SECURITY_TRUNCATED)},
    };
    if (r == NULL || out == NULL || cap < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->proto >= RTE_DIM(protos) || (unsigned)r->state >= RTE_DIM(states) ||
        (unsigned)r->auth >= RTE_DIM(auth)) {
        return 0U;
    }
    struct dp_event_tlv tlvs[8U + 2U * REMOTE_FIELD_COUNT];
    size_t count = 0U;
    uint8_t ts[8], seq[4], resp[8], attempts[4];
    const uint8_t truncated = 1U;
    TEXT(RECORD_TYPE, "remote");
    NUMBER(TS, ts, ts_ns);
    NUMBER(TXN_SEQ, seq, r->txn_seq);
    TEXT(TXN_STATE, states[r->state]);
    TEXT(REMOTE_PROTO, protos[r->proto]);
    TEXT(REMOTE_AUTH_RESULT, auth[r->auth]);
    NUMBER(REMOTE_AUTH_ATTEMPTS, attempts, r->attempts);
    if (r->has_response) {
        NUMBER(RESP_TIME_MS, resp, r->resp_time_ms);
    }
    for (unsigned i = 0U; i < REMOTE_FIELD_COUNT; ++i) {
        const struct remote_text *t = &r->fields[i];
        if (t->len > sizeof(t->bytes)) {
            return 0U;
        }
        if (t->len != 0U || t->truncated) {
            TLV(ids[i][0], t->bytes, t->len);
            if (t->truncated) {
                TLV(ids[i][1], &truncated, 1U);
            }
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
