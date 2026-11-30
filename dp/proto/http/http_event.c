/* 事务 → T11 事件（DP_EVENT_XDR + TLV）。字段 ID 与名称来自 schema 生成头，不手写字段名。 */
#include <string.h>

#include "event.h"
#include "gen/xdr_fields.h"
#include "http.h"

#define HTTP_EVENT_MAX_TLVS 48U

static const uint16_t field_ids[HTTP_F_COUNT][2] = {
    [HTTP_F_METHOD] = {DP_XDR_HTTP_FIELD_HTTP_METHOD, DP_XDR_HTTP_FIELD_HTTP_METHOD_TRUNCATED},
    [HTTP_F_HOST] = {DP_XDR_HTTP_FIELD_HTTP_HOST, DP_XDR_HTTP_FIELD_HTTP_HOST_TRUNCATED},
    [HTTP_F_URI] = {DP_XDR_HTTP_FIELD_HTTP_URI, DP_XDR_HTTP_FIELD_HTTP_URI_TRUNCATED},
    [HTTP_F_URI_PATH] = {DP_XDR_HTTP_FIELD_HTTP_URI_PATH,
                         DP_XDR_HTTP_FIELD_HTTP_URI_PATH_TRUNCATED},
    [HTTP_F_VERSION] = {DP_XDR_HTTP_FIELD_HTTP_VERSION, DP_XDR_HTTP_FIELD_HTTP_VERSION_TRUNCATED},
    [HTTP_F_USER_AGENT] = {DP_XDR_HTTP_FIELD_HTTP_USER_AGENT,
                           DP_XDR_HTTP_FIELD_HTTP_USER_AGENT_TRUNCATED},
    [HTTP_F_REFERER] = {DP_XDR_HTTP_FIELD_HTTP_REFERER, DP_XDR_HTTP_FIELD_HTTP_REFERER_TRUNCATED},
    [HTTP_F_XFF] = {DP_XDR_HTTP_FIELD_HTTP_XFF, DP_XDR_HTTP_FIELD_HTTP_XFF_TRUNCATED},
    [HTTP_F_COOKIE] = {DP_XDR_HTTP_FIELD_HTTP_COOKIE, DP_XDR_HTTP_FIELD_HTTP_COOKIE_TRUNCATED},
    [HTTP_F_REQ_CONTENT_TYPE] = {DP_XDR_HTTP_FIELD_HTTP_REQ_CONTENT_TYPE,
                                 DP_XDR_HTTP_FIELD_HTTP_REQ_CONTENT_TYPE_TRUNCATED},
    [HTTP_F_AUTH_USER] = {DP_XDR_HTTP_FIELD_HTTP_AUTH_USER,
                          DP_XDR_HTTP_FIELD_HTTP_AUTH_USER_TRUNCATED},
    [HTTP_F_RESP_CONTENT_TYPE] = {DP_XDR_HTTP_FIELD_HTTP_RESP_CONTENT_TYPE,
                                  DP_XDR_HTTP_FIELD_HTTP_RESP_CONTENT_TYPE_TRUNCATED},
    [HTTP_F_LOCATION] = {DP_XDR_HTTP_FIELD_HTTP_LOCATION,
                         DP_XDR_HTTP_FIELD_HTTP_LOCATION_TRUNCATED},
    [HTTP_F_SERVER] = {DP_XDR_HTTP_FIELD_HTTP_SERVER, DP_XDR_HTTP_FIELD_HTTP_SERVER_TRUNCATED},
};

static const char *const state_names[] = {
    [HTTP_TXN_COMPLETE] = "complete",
    [HTTP_TXN_INCOMPLETE] = "incomplete",
    [HTTP_TXN_GAP] = "gap",
    [HTTP_TXN_TIMEOUT] = "timeout",
};

/* http_file_ids：list_string，每个元素为 2 字节小端长度 + 16 位十六进制文件 ID。 */
#define HTTP_FILE_ID_HEX 16U

static void put_le(uint8_t *out, uint64_t v, uint32_t width)
{
    for (uint32_t i = 0; i < width; i++) {
        out[i] = (uint8_t)(v >> (i * 8U));
    }
}

bool http_txn_encode(const struct http_txn_view *txn, uint64_t ts_ns, uint8_t *out,
                     uint32_t capacity, uint32_t *written)
{
    static const uint8_t yes = 1U;
    if (txn == NULL || out == NULL || written == NULL || capacity < DP_EVENT_HEADER_SIZE ||
        (unsigned)txn->state > HTTP_TXN_TIMEOUT) {
        return false;
    }
    struct dp_event_tlv tlvs[HTTP_EVENT_MAX_TLVS];
    uint8_t seq[4];
    uint8_t ts[8];
    uint8_t rt[8];
    uint8_t status[2];
    uint8_t req_len[8];
    uint8_t resp_len[8];
    uint8_t file_ids[HTTP_FILE_IDS_MAX * (2U + HTTP_FILE_ID_HEX)];
    size_t n = 0;
    const char *state = state_names[txn->state];
    tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_RECORD_TYPE, 4U, (const uint8_t *)"http"};
    put_le(seq, txn->txn_seq, 4U);
    tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_TXN_SEQ, 4U, seq};
    put_le(ts, ts_ns, 8U);
    tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_TS, 8U, ts};
    tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_TXN_STATE, (uint16_t)strlen(state),
                                      (const uint8_t *)state};
    if (txn->has_resp_time) {
        put_le(rt, txn->resp_time_ms, 8U);
        tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_RESP_TIME_MS, 8U, rt};
    }
    if (txn->has_status) {
        put_le(status, txn->status, 2U);
        tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_HTTP_STATUS, 2U, status};
        put_le(resp_len, txn->resp_body_len, 8U);
        tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_HTTP_RESP_BODY_LEN, 8U, resp_len};
    }
    if (txn->has_request) {
        put_le(req_len, txn->req_body_len, 8U);
        tlvs[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_HTTP_REQ_BODY_LEN, 8U, req_len};
    }
    for (uint32_t f = 0; f < HTTP_F_COUNT; f++) {
        const struct http_str *s = &txn->field[f];
        if (s->length != 0U) {
            tlvs[n++] = (struct dp_event_tlv){field_ids[f][0], s->length, s->data};
        }
        if (s->truncated) {
            tlvs[n++] = (struct dp_event_tlv){field_ids[f][1], 1U, &yes};
        }
    }
    uint32_t ids_len = 0;
    for (uint32_t i = 0; i < txn->file_count && i < HTTP_FILE_IDS_MAX; i++) {
        static const char hex[] = "0123456789abcdef";
        put_le(file_ids + ids_len, HTTP_FILE_ID_HEX, 2U);
        ids_len += 2U;
        for (uint32_t k = 0; k < HTTP_FILE_ID_HEX; k++) {
            file_ids[ids_len++] = (uint8_t)hex[(txn->file_id[i] >> ((15U - k) * 4U)) & 0xFU];
        }
    }
    if (ids_len != 0U) {
        tlvs[n++] =
            (struct dp_event_tlv){DP_XDR_HTTP_FIELD_HTTP_FILE_IDS, (uint16_t)ids_len, file_ids};
    }
    size_t body = 0;
    if (dp_event_tlvs_encode(out + DP_EVENT_HEADER_SIZE, capacity - DP_EVENT_HEADER_SIZE, tlvs, n,
                             &body) != DP_EVENT_OK) {
        return false;
    }
    const struct dp_event_header header = {
        .magic = DP_EVENT_MAGIC,
        .version = DP_EVENT_VERSION,
        .type = DP_EVENT_XDR,
        .length = (uint32_t)(DP_EVENT_HEADER_SIZE + body),
        .tsc = txn->req_tsc,
        .session_id = txn->session_id,
    };
    if (dp_event_header_encode(out, &header) != DP_EVENT_OK) {
        return false;
    }
    *written = header.length;
    return true;
}
