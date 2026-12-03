/* author : devin_ai */
#include "http2.h"

#include "event.h"
#include "gen/xdr_fields.h"

bool http2_encode(const struct http2_txn *txn, uint64_t ts_ns, uint8_t *out, uint32_t capacity,
                  uint32_t *written)
{
    if (txn == NULL || !http_txn_encode(&txn->http, ts_ns, out, capacity, written)) {
        return false;
    }
    static const uint8_t yes = 1U;
    static const uint16_t ids[2][2] = {
        {DP_XDR_HTTP_FIELD_HTTP_REQ_HEADERS, DP_XDR_HTTP_FIELD_HTTP_REQ_HEADERS_TRUNCATED},
        {DP_XDR_HTTP_FIELD_HTTP_RESP_HEADERS, DP_XDR_HTTP_FIELD_HTTP_RESP_HEADERS_TRUNCATED},
    };
    struct dp_event_tlv fields[5];
    size_t n = 0U;
    for (unsigned d = 0U; d < 2U; ++d) {
        const struct http_str v = txn->header_json[d];
        if (v.length != 0U) {
            fields[n++] = (struct dp_event_tlv){ids[d][0], v.length, v.data};
        }
        if (v.truncated) {
            fields[n++] = (struct dp_event_tlv){ids[d][1], 1U, &yes};
        }
    }
    if (txn->request_body.length != 0U) {
        fields[n++] = (struct dp_event_tlv){DP_XDR_HTTP_FIELD_HTTP_REQ_BODY,
                                            txn->request_body.length, txn->request_body.data};
    }
    if (n != 0U) {
        struct dp_event_header hdr;
        size_t extra;
        if (dp_event_header_decode(out, *written, &hdr) != DP_EVENT_OK ||
            dp_event_tlvs_encode(out + *written, capacity - *written, fields, n, &extra) !=
                DP_EVENT_OK ||
            extra > DP_EVENT_MAX_BYTES - *written) {
            return false;
        }
        hdr.length += (uint32_t)extra;
        if (dp_event_header_encode(out, &hdr) != DP_EVENT_OK) {
            return false;
        }
        *written = hdr.length;
    }
    return true;
}
