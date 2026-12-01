/* 邮件与认证话单的 TLV 事件编码。author : devin_ai */

#include "mail_int.h"

#include <inttypes.h>
#include <stdio.h>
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
    if (length != 0U) {
        memcpy(w->data + w->pos, data, length);
    }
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

static void item(struct writer *w, const struct mail_str *s)
{
    le(w, s->length, 2U);
    put(w, s->data, s->length);
}

static size_t json_escape(char *dst, size_t cap, const struct mail_str *s)
{
    static const char hex[] = "0123456789abcdef";
    size_t o = 0U;
    for (uint16_t i = 0U; i < s->length; i++) {
        const uint8_t c = (uint8_t)s->data[i];
        if (c == '"' || c == '\\') {
            if (o + 2U > cap) {
                break;
            }
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c < 0x20U) {
            if (o + 6U > cap) {
                break;
            }
            dst[o++] = '\\';
            dst[o++] = 'u';
            dst[o++] = '0';
            dst[o++] = '0';
            dst[o++] = hex[c >> 4U];
            dst[o++] = hex[c & 0x0fU];
        } else {
            if (o + 1U > cap) {
                break;
            }
            dst[o++] = (char)c;
        }
    }
    return o;
}

/* 按 schema/fields.yaml 格式化单个附件 JSON 文本。 */
static void attach_item(struct writer *w, const struct mail_attachment *a)
{
    char buf[1536];
    size_t o = 0U;
    const size_t cap = sizeof(buf);
    int n = snprintf(buf, cap, "{\"name\":\"");
    if (n < 0 || (size_t)n >= cap) {
        w->failed = true;
        return;
    }
    o = (size_t)n;
    o += json_escape(buf + o, cap - o, &a->name);
    n = snprintf(buf + o, cap - o, "\",\"size\":%" PRIu64 ",\"mime\":\"", a->size);
    if (n < 0 || (size_t)n >= cap - o) {
        w->failed = true;
        return;
    }
    o += (size_t)n;
    o += json_escape(buf + o, cap - o, &a->mime);
    n = snprintf(buf + o, cap - o, "\",\"md5\":\"");
    if (n < 0 || (size_t)n >= cap - o) {
        w->failed = true;
        return;
    }
    o += (size_t)n;
    o += json_escape(buf + o, cap - o, &a->md5);
    n = snprintf(buf + o, cap - o, "\",\"sha256\":\"");
    if (n < 0 || (size_t)n >= cap - o) {
        w->failed = true;
        return;
    }
    o += (size_t)n;
    o += json_escape(buf + o, cap - o, &a->sha256);
    if (a->file_id != 0U) {
        n = snprintf(buf + o, cap - o, "\",\"file_id\":\"%016" PRIx64 "\"}", a->file_id);
    } else {
        n = snprintf(buf + o, cap - o, "\",\"file_id\":\"\"}");
    }
    if (n < 0 || (size_t)n >= cap - o) {
        w->failed = true;
        return;
    }
    o += (size_t)n;
    const struct mail_str s = {.data = buf, .length = (uint16_t)o};
    item(w, &s);
}

static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
static const char *const protos[] = {"smtp", "pop3", "imap"};

static size_t finish(struct writer *w, const struct dp_event_tlv *tlvs, size_t count, uint64_t tsc,
                     uint64_t session_id, uint16_t lcore_id, uint8_t *event, size_t event_capacity)
{
    size_t written;
    if (w->failed || w->pos > UINT16_MAX ||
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
        .tsc = tsc,
        .session_id = session_id,
    };
    return dp_event_header_encode(event, &header) == DP_EVENT_OK ? header.length : 0U;
}

#define FIELD(prefix, name)                                                                        \
    do {                                                                                           \
        tlvs[count++] =                                                                            \
            (struct dp_event_tlv){prefix##name, (uint16_t)(w.pos - start), scratch + start};       \
        start = w.pos;                                                                             \
    } while (0)
#define FLAG(prefix, name, cond)                                                                   \
    do {                                                                                           \
        if (cond) {                                                                                \
            le(&w, 1U, 1U);                                                                        \
            FIELD(prefix, name);                                                                   \
        }                                                                                          \
    } while (0)

size_t mail_record_event(const struct mail_record *r, uint64_t ts_ns, uint16_t lcore_id,
                         uint8_t *event, size_t event_capacity, uint8_t *scratch,
                         size_t scratch_capacity)
{
    if (r == NULL || (unsigned)r->state >= RTE_DIM(states) ||
        (unsigned)r->proto >= RTE_DIM(protos) || event == NULL ||
        event_capacity < DP_EVENT_HEADER_SIZE || scratch == NULL || r->to_count > MAIL_ADDR_MAX ||
        r->cc_count > MAIL_ADDR_MAX || r->attachment_count > MAIL_ATTACH_MAX) {
        return 0U;
    }
    struct writer w = {.data = scratch, .size = scratch_capacity};
    struct dp_event_tlv tlvs[32];
    size_t count = 0U, start = 0U;
    static const uint16_t ids[MAIL_F_COUNT] = {
        DP_XDR_MAIL_FIELD_MAIL_FROM,       DP_XDR_MAIL_FIELD_MAIL_SUBJECT,
        DP_XDR_MAIL_FIELD_MAIL_MESSAGE_ID, DP_XDR_MAIL_FIELD_MAIL_DATE,
        DP_XDR_MAIL_FIELD_MAIL_X_MAILER,   DP_XDR_MAIL_FIELD_MAIL_STATUS,
    };
    static const uint16_t trunc_ids[MAIL_F_COUNT] = {
        DP_XDR_MAIL_FIELD_MAIL_FROM_TRUNCATED,       DP_XDR_MAIL_FIELD_MAIL_SUBJECT_TRUNCATED,
        DP_XDR_MAIL_FIELD_MAIL_MESSAGE_ID_TRUNCATED, DP_XDR_MAIL_FIELD_MAIL_DATE_TRUNCATED,
        DP_XDR_MAIL_FIELD_MAIL_X_MAILER_TRUNCATED,   DP_XDR_MAIL_FIELD_MAIL_STATUS_TRUNCATED,
    };

    text(&w, "mail");
    FIELD(DP_XDR_MAIL_FIELD_, RECORD_TYPE);
    le(&w, r->txn_seq, 4U);
    FIELD(DP_XDR_MAIL_FIELD_, TXN_SEQ);
    text(&w, states[r->state]);
    FIELD(DP_XDR_MAIL_FIELD_, TXN_STATE);
    le(&w, ts_ns, 8U);
    FIELD(DP_XDR_MAIL_FIELD_, TS);
    if (r->has_resp) {
        le(&w, r->resp_time_ms, 8U);
        FIELD(DP_XDR_MAIL_FIELD_, RESP_TIME_MS);
    }
    text(&w, protos[r->proto]);
    FIELD(DP_XDR_MAIL_FIELD_, MAIL_PROTO);
    for (unsigned f = 0U; f < MAIL_F_COUNT; f++) {
        /* 未提取到的字符串字段不输出。 */
        if (r->field[f].length == 0U && !r->field[f].truncated) {
            continue;
        }
        put(&w, r->field[f].data, r->field[f].length);
        tlvs[count++] = (struct dp_event_tlv){ids[f], (uint16_t)(w.pos - start), scratch + start};
        start = w.pos;
        if (r->field[f].truncated) {
            le(&w, 1U, 1U);
            tlvs[count++] =
                (struct dp_event_tlv){trunc_ids[f], (uint16_t)(w.pos - start), scratch + start};
            start = w.pos;
        }
    }
    for (unsigned i = 0U; i < r->to_count; i++) {
        item(&w, &r->to[i]);
    }
    FIELD(DP_XDR_MAIL_FIELD_, MAIL_TO);
    FLAG(DP_XDR_MAIL_FIELD_, MAIL_TO_TRUNCATED, r->to_truncated);
    for (unsigned i = 0U; i < r->cc_count; i++) {
        item(&w, &r->cc[i]);
    }
    FIELD(DP_XDR_MAIL_FIELD_, MAIL_CC);
    FLAG(DP_XDR_MAIL_FIELD_, MAIL_CC_TRUNCATED, r->cc_truncated);
    le(&w, r->starttls, 1U);
    FIELD(DP_XDR_MAIL_FIELD_, MAIL_STARTTLS);
    le(&w, r->size, 8U);
    FIELD(DP_XDR_MAIL_FIELD_, MAIL_SIZE);
    for (unsigned i = 0U; i < r->attachment_count; i++) {
        attach_item(&w, &r->attachments[i]);
    }
    FIELD(DP_XDR_MAIL_FIELD_, MAIL_ATTACHMENTS);
    FLAG(DP_XDR_MAIL_FIELD_, MAIL_ATTACHMENTS_TRUNCATED, r->attachments_truncated);
    return finish(&w, tlvs, count, r->tsc, r->session_id, lcore_id, event, event_capacity);
}

size_t mail_auth_event(const struct mail_auth_record *r, uint64_t ts_ns, uint16_t lcore_id,
                       uint8_t *event, size_t event_capacity, uint8_t *scratch,
                       size_t scratch_capacity)
{
    if (r == NULL || (unsigned)r->state >= RTE_DIM(states) ||
        (unsigned)r->proto >= RTE_DIM(protos) || event == NULL ||
        event_capacity < DP_EVENT_HEADER_SIZE || scratch == NULL) {
        return 0U;
    }
    struct writer w = {.data = scratch, .size = scratch_capacity};
    struct dp_event_tlv tlvs[12];
    size_t count = 0U, start = 0U;
    text(&w, "auth");
    FIELD(DP_XDR_AUTH_FIELD_, RECORD_TYPE);
    le(&w, r->txn_seq, 4U);
    FIELD(DP_XDR_AUTH_FIELD_, TXN_SEQ);
    text(&w, states[r->state]);
    FIELD(DP_XDR_AUTH_FIELD_, TXN_STATE);
    le(&w, ts_ns, 8U);
    FIELD(DP_XDR_AUTH_FIELD_, TS);
    if (r->has_result) {
        le(&w, r->resp_time_ms, 8U);
        FIELD(DP_XDR_AUTH_FIELD_, RESP_TIME_MS);
    }
    /* schema 枚举尚无 smtp/pop3/imap，见 docs/interface-change/T34-邮件认证协议枚举.md。 */
    text(&w, protos[r->proto]);
    FIELD(DP_XDR_AUTH_FIELD_, AUTH_PROTO);
    put(&w, r->user.data, r->user.length);
    FIELD(DP_XDR_AUTH_FIELD_, AUTH_USER);
    FLAG(DP_XDR_AUTH_FIELD_, AUTH_USER_TRUNCATED, r->user.truncated);
    if (r->has_result) {
        text(&w, r->success ? "success" : "failed");
        FIELD(DP_XDR_AUTH_FIELD_, AUTH_RESULT);
        if (!r->success) {
            put(&w, r->fail_reason.data, r->fail_reason.length);
            FIELD(DP_XDR_AUTH_FIELD_, AUTH_FAIL_REASON);
            FLAG(DP_XDR_AUTH_FIELD_, AUTH_FAIL_REASON_TRUNCATED, r->fail_reason.truncated);
        }
    }
    return finish(&w, tlvs, count, r->tsc, r->session_id, lcore_id, event, event_capacity);
}
