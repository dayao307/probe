#include "dns_wire.h"

#include <string.h>

#include "event.h"
#include "gen/xdr_fields.h"

struct writer {
    uint8_t *data;
    size_t pos, size;
    bool failed;
};

static void put(struct writer *w, const void *data, size_t length)
{
    if (length > w->size - w->pos) {
        w->failed = true;
        return;
    }
    memcpy(w->data + w->pos, data, length);
    w->pos += length;
}

static void text(struct writer *w, const char *str) { put(w, str, strlen(str)); }

static void le(struct writer *w, uint64_t value, unsigned width)
{
    uint8_t bytes[8];
    for (unsigned i = 0U; i < width; i++) {
        bytes[i] = (uint8_t)(value >> (i * 8U));
    }
    put(w, bytes, width);
}

static void decimal(struct writer *w, uint32_t value)
{
    char digits[10];
    unsigned n = sizeof(digits);
    do {
        digits[--n] = (char)('0' + value % 10U);
        value /= 10U;
    } while (value != 0U);
    put(w, digits + n, sizeof(digits) - n);
}

static void enum_text(struct writer *w, const char *known, const char *prefix, uint16_t value)
{
    if (known != NULL) {
        text(w, known);
    } else {
        text(w, prefix);
        decimal(w, value);
    }
}

static void item(struct writer *w, const char *str)
{
    size_t n = strlen(str);
    le(w, n, 2U);
    put(w, str, n);
}

static void write_answer(struct writer *w, const struct dns_answer *answer)
{
    size_t start = w->pos;
    le(w, 0U, 2U);
    text(w, "{\"type\":\"");
    enum_text(w, dns_type_text(answer->type), "TYPE", answer->type);
    text(w, "\",\"data\":\"");
    for (size_t i = 0U; i <= DNS_RDATA_TEXT_MAX && answer->data[i] != '\0'; i++) {
        if (answer->data[i] == '\\' || answer->data[i] == '"') {
            text(w, "\\");
        }
        put(w, answer->data + i, 1U);
    }
    text(w, "\",\"ttl\":");
    decimal(w, answer->ttl);
    text(w, "}");
    if (!w->failed) {
        size_t n = w->pos - start - 2U;
        w->data[start] = (uint8_t)n;
        w->data[start + 1U] = (uint8_t)(n >> 8U);
    }
}

size_t dns_record_event(const struct dns_record *r, uint64_t ts_ns, uint16_t lcore_id,
                        uint8_t *event, size_t event_capacity, uint8_t *scratch,
                        size_t scratch_capacity)
{
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    if (r == NULL || (unsigned)r->state >= RTE_DIM(states) || event == NULL ||
        event_capacity < DP_EVENT_HEADER_SIZE || scratch == NULL) {
        return 0U;
    }
    struct writer w = {.data = scratch, .size = scratch_capacity};
    struct dp_event_tlv tlvs[21];
    size_t count = 0U, start = 0U, written;
#define FIELD(name)                                                                                \
    do {                                                                                           \
        tlvs[count++] = (struct dp_event_tlv){DP_XDR_DNS_FIELD_##name, (uint16_t)(w.pos - start),  \
                                              scratch + start};                                    \
        start = w.pos;                                                                             \
    } while (0)

    text(&w, "dns");
    FIELD(RECORD_TYPE);
    le(&w, r->txn_seq, 4U);
    FIELD(TXN_SEQ);
    text(&w, states[r->state]);
    FIELD(TXN_STATE);
    le(&w, ts_ns, 8U);
    FIELD(TS);
    if (r->state == DNS_COMPLETE) {
        le(&w, r->resp_time_ms, 8U);
        FIELD(RESP_TIME_MS);
        enum_text(&w, dns_rcode_text(r->rcode), "RCODE", r->rcode);
    }
    FIELD(DNS_RCODE);
    le(&w, r->dns_trans_id, 2U);
    FIELD(DNS_TRANS_ID);
    text(&w, r->dns_qname);
    FIELD(DNS_QNAME);
    if (r->qname_truncated) {
        le(&w, 1U, 1U);
        FIELD(DNS_QNAME_TRUNCATED);
    }
    bool has_question = r->dns_qname[0] != '\0' || r->qname_truncated;
    if (has_question) {
        enum_text(&w, dns_type_text(r->qtype), "TYPE", r->qtype);
    }
    FIELD(DNS_QTYPE);
    if (has_question) {
        enum_text(&w, dns_class_text(r->qclass), "CLASS", r->qclass);
    }
    FIELD(DNS_QCLASS);
    static const struct {
        uint16_t mask;
        const char *name;
    } flags[] = {{0x0400U, "aa"}, {0x0200U, "tc"}, {0x0100U, "rd"},
                 {0x0080U, "ra"}, {0x0020U, "ad"}, {0x0010U, "cd"}};
    for (unsigned i = 0U; i < RTE_DIM(flags); i++) {
        if ((r->flags & flags[i].mask) != 0U) {
            item(&w, flags[i].name);
        }
    }
    FIELD(DNS_FLAGS);
    for (unsigned i = 0U; i < r->answer_count && i < DNS_ANSWER_MAX; i++) {
        write_answer(&w, &r->answers[i]);
    }
    FIELD(DNS_ANSWERS);
    if (r->answers_truncated) {
        le(&w, 1U, 1U);
        FIELD(DNS_ANSWERS_TRUNCATED);
    }
    for (unsigned i = 0U; i < r->ip_count && i < DNS_ANSWER_MAX; i++) {
        item(&w, r->ips[i]);
    }
    FIELD(DNS_ANSWER_IPS);
    if (r->ips_truncated) {
        le(&w, 1U, 1U);
        FIELD(DNS_ANSWER_IPS_TRUNCATED);
    }
    text(&w, r->transport == DNS_TCP ? "tcp" : "udp");
    FIELD(DNS_TRANSPORT);
    le(&w, r->dns_retrans, 4U);
    FIELD(DNS_RETRANS);
    le(&w, r->state == DNS_TIMEOUT, 1U);
    FIELD(DNS_UNANSWERED);
#undef FIELD
    if (w.failed || w.pos > UINT16_MAX ||
        dp_event_tlvs_encode(event + DP_EVENT_HEADER_SIZE, event_capacity - DP_EVENT_HEADER_SIZE,
                             tlvs, count, &written) != DP_EVENT_OK) {
        return 0U;
    }
    struct dp_event_header header = {
        .magic = DP_EVENT_MAGIC,
        .version = DP_EVENT_VERSION,
        .type = DP_EVENT_XDR,
        .length = DP_EVENT_HEADER_SIZE + written,
        .lcore_id = lcore_id,
        .tsc = r->tsc,
        .session_id = r->session_id,
    };
    return dp_event_header_encode(event, &header) == DP_EVENT_OK ? header.length : 0U;
}
