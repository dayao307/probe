/* 会话话单编码与 TCP 头提取（T22 第 2 部分）。
 * Session record encoding and TCP header extraction (T22 part 2). */
#include <netinet/in.h>
#include <string.h>

#include <rte_mbuf.h>
#include <rte_tcp.h>

#include "event.h"
#include "flow_table.h"
#include "gen/xdr_fields.h"

#define RECORD_MAX_TLVS 40U
#define RECORD_VALUE_BYTES 512U
#define TCP_READ_MAX_SEGS 16U

static bool tcp_bytes(const struct rte_mbuf *m, uint32_t offset, uint8_t out[20])
{
    uint32_t copied = 0U;

    for (uint32_t i = 0U; i < TCP_READ_MAX_SEGS && m != NULL; i++, m = m->next) {
        if (m->buf_addr == NULL || m->data_off > m->buf_len ||
            m->data_len > m->buf_len - m->data_off) {
            return false;
        }
        if (offset >= m->data_len) {
            offset -= m->data_len;
            continue;
        }
        uint32_t n = RTE_MIN((uint32_t)m->data_len - offset, 20U - copied);

        memcpy(out + copied, rte_pktmbuf_mtod_offset(m, const uint8_t *, offset), n);
        copied += n;
        if (copied == 20U) {
            return true;
        }
        offset = 0U;
    }
    return false;
}

bool flow_packet_from_mbuf(const struct rte_mbuf *m, const struct pkt_meta *meta,
                           struct flow_packet *p)
{
    uint8_t tcp[20];
    uint32_t offset;

    if (p == NULL) {
        return false;
    }
    memset(p, 0, sizeof(*p));
    if (m == NULL || meta == NULL) {
        return false;
    }
    p->wire_len = rte_pktmbuf_pkt_len(m);
    /* 未解封装时只填 outer_l4。 / Only outer_l4 is set without decapsulation. */
    offset = meta->offsets.inner_l4 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
    if (meta->key.l4_proto != IPPROTO_TCP || offset == 0U || offset > m->pkt_len ||
        m->pkt_len - offset < sizeof(struct rte_tcp_hdr) || !tcp_bytes(m, offset, tcp)) {
        return false;
    }
    p->seq = (uint32_t)tcp[4] << 24U | (uint32_t)tcp[5] << 16U | (uint32_t)tcp[6] << 8U | tcp[7];
    p->ack = (uint32_t)tcp[8] << 24U | (uint32_t)tcp[9] << 16U | (uint32_t)tcp[10] << 8U | tcp[11];
    p->tcp_flags = tcp[13];
    p->window = (uint16_t)((uint16_t)tcp[14] << 8U | tcp[15]);
    p->tcp_valid = 1U;
    return true;
}

struct record_writer {
    struct dp_event_tlv tlvs[RECORD_MAX_TLVS];
    uint8_t values[RECORD_VALUE_BYTES];
    size_t count;
    size_t used;
};

static void put(struct record_writer *w, uint16_t field, const void *value, uint16_t length)
{
    if (w->count < RECORD_MAX_TLVS && length <= RECORD_VALUE_BYTES - w->used) {
        memcpy(w->values + w->used, value, length);
        w->tlvs[w->count++] = (struct dp_event_tlv){
            .field_id = field, .length = length, .value = w->values + w->used};
        w->used += length;
    }
}

static void put_uint(struct record_writer *w, uint16_t field, uint64_t value, uint16_t length)
{
    uint8_t le[8];

    for (uint16_t i = 0U; i < length; i++) {
        le[i] = (uint8_t)(value >> (8U * i));
    }
    put(w, field, le, length);
}

size_t flow_record_encode(const struct flow_session_record *r, uint16_t lcore_id, uint8_t *output,
                          size_t capacity)
{
    struct record_writer w = {0};
    struct dp_event_header header = {0};
    size_t written = 0U;
    bool tcp;

    if (r == NULL || output == NULL || capacity < DP_EVENT_HEADER_SIZE) {
        return 0U;
    }
    tcp = r->tcp_state != FLOW_TCP_NONE;
    /* 整数按小端；IP 为网络序原字节；ts 字段为 TSC，由输出线程换算墙钟。
     * Integers are little-endian; IPs keep network order; ts fields carry TSC. */
    put_uint(&w, DP_XDR_SESSION_FIELD_INGRESS_PORT, r->ingress_port, 2U);
    put_uint(&w, DP_XDR_SESSION_FIELD_SESSION_ID, r->session_id, 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_RECORD_TYPE, 0U, 1U);
    put(&w, DP_XDR_SESSION_FIELD_SCHEMA_VERSION, DP_XDR_SCHEMA_VERSION,
        (uint16_t)(sizeof(DP_XDR_SCHEMA_VERSION) - 1U));
    put_uint(&w, DP_XDR_SESSION_FIELD_TS, r->end_tsc, 8U);
    if (r->key.ip_version == 4U) {
        put(&w, DP_XDR_SESSION_FIELD_SRC_IP, &r->key.address.ipv4.src, 4U);
        put(&w, DP_XDR_SESSION_FIELD_DST_IP, &r->key.address.ipv4.dst, 4U);
    } else {
        put(&w, DP_XDR_SESSION_FIELD_SRC_IP, r->key.address.ipv6.src, 16U);
        put(&w, DP_XDR_SESSION_FIELD_DST_IP, r->key.address.ipv6.dst, 16U);
    }
    put_uint(&w, DP_XDR_SESSION_FIELD_SRC_PORT, rte_be_to_cpu_16(r->key.src_port), 2U);
    put_uint(&w, DP_XDR_SESSION_FIELD_DST_PORT, rte_be_to_cpu_16(r->key.dst_port), 2U);
    put_uint(&w, DP_XDR_SESSION_FIELD_PROTO, r->key.l4_proto, 1U);
    put_uint(&w, DP_XDR_SESSION_FIELD_START_TS, r->start_tsc, 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_END_TS, r->end_tsc, 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_DURATION_MS, r->duration_ms, 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_UP_PKTS, r->pkts[0], 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_DOWN_PKTS, r->pkts[1], 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_UP_BYTES, r->bytes[0], 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_DOWN_BYTES, r->bytes[1], 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_UP_PAYLOAD, r->payload[0], 8U);
    put_uint(&w, DP_XDR_SESSION_FIELD_DOWN_PAYLOAD, r->payload[1], 8U);
    if (tcp) {
        put_uint(&w, DP_XDR_SESSION_FIELD_TCP_FLAGS, r->tcp_flags, 2U);
        put_uint(&w, DP_XDR_SESSION_FIELD_RETRANS_PKTS, r->retrans_pkts, 4U);
        put_uint(&w, DP_XDR_SESSION_FIELD_OOO_PKTS, r->ooo_pkts, 4U);
    }
    if ((r->rtt_valid & 1U) != 0U) {
        put_uint(&w, DP_XDR_SESSION_FIELD_RTT_CLIENT_US, r->rtt_client_us, 8U);
    }
    if ((r->rtt_valid & 2U) != 0U) {
        put_uint(&w, DP_XDR_SESSION_FIELD_RTT_SERVER_US, r->rtt_server_us, 8U);
    }
    put_uint(&w, DP_XDR_SESSION_FIELD_END_REASON, r->end_reason, 1U);
    put_uint(&w, DP_XDR_SESSION_FIELD_INTERIM_SEQ, r->interim_seq, 4U);
    put_uint(&w, DP_XDR_SESSION_FIELD_IS_FINAL, r->is_final != 0U, 1U);
    put_uint(&w, DP_XDR_SESSION_FIELD_COUNTER_MODE, r->counter_delta != 0U, 1U);
    if (tcp) {
        put_uint(&w, DP_XDR_SESSION_FIELD_TCP_STATE, r->tcp_state, 1U);
        put_uint(&w, DP_XDR_SESSION_FIELD_ZERO_WIN_CNT, r->zero_win_cnt, 4U);
    }
    if (r->first_resp_valid != 0U) {
        put_uint(&w, DP_XDR_SESSION_FIELD_FIRST_RESP_MS, r->first_resp_ms, 8U);
    }
    if (r->is_final != 0U) {
        put_uint(&w, DP_XDR_SESSION_FIELD_TXN_COUNT, r->txn_count, 4U);
        put_uint(&w, DP_XDR_SESSION_FIELD_ALERT_COUNT, r->alert_count, 4U);
    }
    if (dp_event_tlvs_encode(output + DP_EVENT_HEADER_SIZE, capacity - DP_EVENT_HEADER_SIZE, w.tlvs,
                             w.count, &written) != DP_EVENT_OK) {
        return 0U;
    }
    header.magic = DP_EVENT_MAGIC;
    header.version = DP_EVENT_VERSION;
    header.type = DP_EVENT_SESSION;
    header.length = (uint32_t)(DP_EVENT_HEADER_SIZE + written);
    header.lcore_id = lcore_id;
    header.flags = r->is_final != 0U ? 0U : 1U;
    header.tsc = r->end_tsc;
    header.session_id = r->session_id;
    if (dp_event_header_encode(output, &header) != DP_EVENT_OK) {
        return 0U;
    }
    return DP_EVENT_HEADER_SIZE + written;
}
