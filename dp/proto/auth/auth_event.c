#include "auth.h"

#include <string.h>
#include "event.h"
#include "gen/xdr_fields.h"

static void little(uint8_t *p, uint64_t val, unsigned n)
{
    for (unsigned i = 0U; i < n; ++i) {
        p[i] = (uint8_t)val;
        val >>= 8U;
    }
}

#define ID(x) DP_XDR_AUTH_FIELD_##x
#define TLV(id, p, n) (tlvs[count++] = (struct dp_event_tlv){id, n, p})
#define STR(id, s) TLV(ID(id), (const uint8_t *)(s), (uint16_t)strlen(s))
#define NUM(id, bytes, value)                                                                      \
    do {                                                                                           \
        little(bytes, value, sizeof(bytes));                                                       \
        TLV(ID(id), bytes, sizeof(bytes));                                                         \
    } while (0)

size_t auth_record_event(const struct auth_record *r, uint64_t ts_ns, uint16_t core, uint8_t *out,
                         size_t cap)
{
    static const char *const protos[] = {"ldap", "kerberos", "ntlm", "radius"};
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const char *const results[] = {NULL, "success", "failed"};
    static const uint16_t fields[AUTH_FIELDS][3] = {
        {ID(AUTH_USER), ID(AUTH_USER_TRUNCATED), 256U},
        {ID(AUTH_DOMAIN), ID(AUTH_DOMAIN_TRUNCATED), 256U},
        {ID(AUTH_SERVICE), ID(AUTH_SERVICE_TRUNCATED), 512U},
        {ID(AUTH_ETYPE), ID(AUTH_ETYPE_TRUNCATED), 64U},
        {ID(AUTH_CALLING_STATION), ID(AUTH_CALLING_STATION_TRUNCATED), 256U},
    };
    if (r == NULL || out == NULL || cap < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->proto >= RTE_DIM(protos) || (unsigned)r->state >= RTE_DIM(states) ||
        (unsigned)r->result >= RTE_DIM(results) ||
        (r->addr_len != 0U && r->addr_len != 4U && r->addr_len != 16U)) {
        return 0U;
    }
    struct dp_event_tlv tlvs[14U + 2U * AUTH_FIELDS];
    size_t count = 0U;
    uint8_t ts[8], seq[4], resp[8], sport[2], dport[2];
    const uint8_t truncated = 1U;
    STR(RECORD_TYPE, "auth");
    NUM(TS, ts, ts_ns);
    NUM(TXN_SEQ, seq, r->txn_seq);
    STR(TXN_STATE, states[r->state]);
    STR(AUTH_PROTO, protos[r->proto]);
    TLV(ID(PROTO), &r->l4, 1U);
    NUM(SRC_PORT, sport, r->src_port);
    NUM(DST_PORT, dport, r->dst_port);
    if (r->addr_len != 0U) {
        TLV(ID(SRC_IP), r->src, r->addr_len);
        TLV(ID(DST_IP), r->dst, r->addr_len);
    }
    if (r->result != AUTH_UNKNOWN) {
        STR(AUTH_RESULT, results[r->result]);
        NUM(RESP_TIME_MS, resp, r->resp_time_ms);
    }
    if (r->reason != NULL) {
        STR(AUTH_FAIL_REASON, r->reason);
    }
    if (r->has_ip) {
        TLV(ID(AUTH_FRAMED_IP), r->framed_ip, sizeof(r->framed_ip));
    }
    for (unsigned i = 0U; i < AUTH_FIELDS; ++i) {
        const struct auth_text *f = &r->fields[i];
        if (f->len > fields[i][2] || (f->bytes == NULL && (f->len != 0U || f->truncated))) {
            return 0U;
        }
        if (f->len != 0U || f->truncated) {
            TLV(fields[i][0], f->bytes, f->len);
        }
        if (f->truncated) {
            TLV(fields[i][1], &truncated, 1U);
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
