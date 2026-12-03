/* author : devin_ai */
#include "basic.h"

#include <string.h>

#include "event.h"
#include "gen/xdr_fields.h"

static void little(uint8_t *out, uint64_t value, unsigned width)
{
    for (unsigned i = 0U; i < width; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8U;
    }
}

#define ID(x) DP_XDR_SESSION_FIELD_##x
#define FIELD(x) DP_XDR_BASIC_FIELD_##x
#define DHCP(x) DP_XDR_DHCP_FIELD_DHCP_##x
#define TLV(id, data, len) (tlvs[count++] = (struct dp_event_tlv){id, len, data})
#define STR(id, s) TLV(id, (const uint8_t *)(s), (uint16_t)strlen(s))
#define NUM(id, bytes, value)                                                                      \
    do {                                                                                           \
        little(bytes, value, sizeof(bytes));                                                       \
        TLV(id, bytes, sizeof(bytes));                                                             \
    } while (0)
#define TEXT(id, f)                                                                                \
    do {                                                                                           \
        const struct basic_text *value = &r->text[f];                                              \
        if (value->len > BASIC_TEXT) {                                                             \
            return 0U;                                                                             \
        }                                                                                          \
        if (value->len != 0U || value->truncated) {                                                \
            TLV(id, value->bytes, value->len);                                                     \
        }                                                                                          \
        if (value->truncated) {                                                                    \
            TLV(id##_TRUNCATED, &yes, 1U);                                                         \
        }                                                                                          \
    } while (0)

size_t basic_record_event(const struct basic_record *r, uint64_t ts_ns, uint16_t core, uint8_t *out,
                          size_t cap)
{
    static const char *const names[] = {"dhcp", "arp", "icmp", "ntp", "snmp"};
    if (r == NULL || out == NULL || cap < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->proto >= RTE_DIM(names) || r->vlan_count > BASIC_MAX_VLANS ||
        (r->addr_len != 0U && r->addr_len != 4U && r->addr_len != 16U)) {
        return 0U;
    }
    const bool dhcp = r->proto == BASIC_DHCP;
    struct dp_event_tlv tlvs[24];
    size_t count = 0U;
    uint8_t ts[8], seq[4], latency[8], src[2], dst[2], lease[8], port[2];
    uint8_t vlan[2U * BASIC_MAX_VLANS];
    uint8_t oids[BASIC_OIDS * (BASIC_OID_TEXT + 2U)];
    const uint8_t yes = 1U;
    STR(ID(RECORD_TYPE), dhcp ? "dhcp" : "basic");
    NUM(ID(TS), ts, ts_ns);
    NUM(ID(TXN_SEQ), seq, r->txn_seq);
    NUM(ID(INGRESS_PORT), port, r->port);
    if (r->vlan_count != 0U) {
        for (unsigned i = 0U; i < r->vlan_count; ++i) {
            little(vlan + 2U * i, r->vlan_ids[i], 2U);
        }
        TLV(ID(VLAN_ID), vlan, 2U * r->vlan_count);
    }
    if (r->addr_len != 0U) {
        TLV(ID(SRC_IP), r->src, r->addr_len);
        TLV(ID(DST_IP), r->dst, r->addr_len);
        TLV(ID(PROTO), &r->l4, 1U);
        if (r->l4 == 17U) {
            NUM(ID(SRC_PORT), src, r->src_port);
            NUM(ID(DST_PORT), dst, r->dst_port);
        }
    }
    if (!dhcp) {
        STR(FIELD(BASIC_PROTO), names[r->proto]);
    }
    STR(dhcp ? DP_XDR_DHCP_FIELD_TXN_STATE : FIELD(TXN_STATE), "complete");
    if (r->has_latency) {
        NUM(dhcp ? DP_XDR_DHCP_FIELD_RESP_TIME_MS : FIELD(RESP_TIME_MS), latency, r->resp_time_ms);
    }
    switch (r->proto) {
    case BASIC_DHCP:
        if (r->type != 5U && r->type != 6U) {
            return 0U;
        }
        STR(DHCP(MSG_TYPE), r->type == 5U ? "ACK" : "NAK");
        TLV(DHCP(CLIENT_MAC), r->mac, sizeof(r->mac));
        if (r->has_ip) {
            TLV(DHCP(ASSIGNED_IP), r->ip, sizeof(r->ip));
        }
        if (r->has_lease) {
            NUM(DHCP(LEASE_S), lease, r->lease);
        }
        TEXT(DP_XDR_DHCP_FIELD_DHCP_HOSTNAME, BASIC_HOSTNAME);
        TEXT(DP_XDR_DHCP_FIELD_DHCP_VENDOR_CLASS, BASIC_VENDOR_CLASS);
        break;
    case BASIC_ARP:
        TLV(FIELD(ARP_IP), r->ip, sizeof(r->ip));
        TLV(FIELD(ARP_MAC), r->mac, sizeof(r->mac));
        if (r->has_prev_mac) {
            TLV(FIELD(ARP_PREV_MAC), r->prev_mac, sizeof(r->prev_mac));
        }
        break;
    case BASIC_ICMP:
        TLV(FIELD(ICMP_TYPE), &r->type, 1U);
        TLV(FIELD(ICMP_CODE), &r->code, 1U);
        break;
    case BASIC_NTP:
        TLV(FIELD(NTP_VERSION), &r->version, 1U);
        TLV(FIELD(NTP_MODE), &r->mode, 1U);
        TLV(FIELD(NTP_STRATUM), &r->stratum, 1U);
        break;
    case BASIC_SNMP: {
        const char *pdu = basic_snmp_pdu(r->type);
        if (pdu == NULL || (r->version != 0U && r->version != 1U && r->version != 3U) ||
            r->oid_count > BASIC_OIDS) {
            return 0U;
        }
        STR(FIELD(SNMP_VERSION), r->version == 0U ? "v1" : r->version == 1U ? "v2c" : "v3");
        STR(FIELD(SNMP_PDU_TYPE), pdu);
        TEXT(DP_XDR_BASIC_FIELD_SNMP_COMMUNITY, BASIC_COMMUNITY);
        size_t n = 0U;
        for (unsigned i = 0U; i < r->oid_count; ++i) {
            const char *end = memchr(r->oids[i], 0, BASIC_OID_TEXT);
            if (end == NULL) {
                return 0U;
            }
            const size_t len = (size_t)(end - r->oids[i]);
            little(oids + n, len, 2U);
            memcpy(oids + n + 2U, r->oids[i], len);
            n += 2U + len;
        }
        TLV(FIELD(SNMP_OIDS), oids, n);
        if (r->oids_truncated) {
            TLV(FIELD(SNMP_OIDS_TRUNCATED), &yes, 1U);
        }
        break;
    }
    case BASIC_COUNT:
        return 0U;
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
