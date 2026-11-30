#include "gen/xdr_fields.h"
#include "quic.h"
#include "tls_event.h"
#include "tls_internal.h"

static void le(uint8_t *out, uint64_t value, size_t width)
{
    for (size_t i = 0; i < width; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t cert_ts_ns(uint64_t ns) { return ns > INT64_MAX ? INT64_MAX : ns; }

static size_t encode_list(uint8_t *out, const struct tls_text *list, size_t n, bool opaque)
{
    uint8_t *p = out;
    for (size_t i = 0; i < n; ++i) {
        uint8_t *entry = p;
        p += 2;
        for (size_t j = 0; j < list[i].len; ++j) {
            uint8_t ch = list[i].data[j];
            if (opaque && (ch < 0x20 || ch >= 0x7f || ch == '%')) {
                *p++ = '%';
                *p++ = tls_hex(ch >> 4);
                *p++ = tls_hex(ch);
            } else {
                *p++ = ch;
            }
        }
        le(entry, (size_t)(p - entry) - 2, 2);
    }
    return (size_t)(p - out);
}

static bool list_valid(const struct tls_text *list, size_t n, size_t max)
{
    if (n > max) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (list[i].len > sizeof(list[i].data)) {
            return false;
        }
    }
    return true;
}

bool quic_event_encode(const struct quic_record *r, uint64_t session_id,
                       const struct pkt_meta *meta, uint16_t lcore, uint8_t *out, size_t capacity,
                       size_t *written)
{
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const uint8_t type[] = "quic";
    static const uint8_t version[] = "0x00000001";
    static const uint8_t cut = 1;
    if (!r || !out || !written || capacity < DP_EVENT_HEADER_SIZE || r->version != 1 ||
        (unsigned)r->txn_state >= sizeof(states) / sizeof(states[0]) || r->sni.len > 253 ||
        !list_valid(r->alpn, r->alpn_count, TLS_ALPN_MAX)) {
        return false;
    }
    uint8_t seq[4], start[8], duration[8], alpn[TLS_ALPN_MAX * (3 * TLS_TEXT_MAX + 2)];
    le(seq, r->txn_seq, sizeof(seq));
    struct dp_event_tlv tlvs[10];
    size_t n = 0;
#define ADD(id, ptr, len)                                                                          \
    (tlvs[n++] = (struct dp_event_tlv){DP_XDR_QUIC_FIELD_##id, (len), (const uint8_t *)(ptr)})
    ADD(RECORD_TYPE, type, sizeof(type) - 1);
    ADD(TXN_SEQ, seq, sizeof(seq));
    ADD(TXN_STATE, states[r->txn_state], strlen(states[r->txn_state]));
    ADD(QUIC_VERSION, version, sizeof(version) - 1);
    if (r->start_ns) {
        le(start, r->start_ns, sizeof(start));
        ADD(TS, start, sizeof(start));
        if (r->end_ns >= r->start_ns) {
            le(duration, (r->end_ns - r->start_ns) / 1000000U, sizeof(duration));
            ADD(RESP_TIME_MS, duration, sizeof(duration));
        }
    }
    if (r->sni.len) {
        ADD(QUIC_SNI, r->sni.data, r->sni.len);
    }
    if (r->sni_cut) {
        ADD(QUIC_SNI_TRUNCATED, &cut, 1);
    }
    if (r->alpn_count) {
        ADD(QUIC_ALPN, alpn, encode_list(alpn, r->alpn, r->alpn_count, true));
    }
    if (r->alpn_cut) {
        ADD(QUIC_ALPN_TRUNCATED, &cut, 1);
    }
#undef ADD

    size_t payload;
    if (dp_event_tlvs_encode(out + DP_EVENT_HEADER_SIZE, capacity - DP_EVENT_HEADER_SIZE, tlvs, n,
                             &payload) != DP_EVENT_OK) {
        return false;
    }
    struct dp_event_header hdr = {
        .magic = DP_EVENT_MAGIC,
        .version = DP_EVENT_VERSION,
        .type = DP_EVENT_XDR,
        .length = (uint32_t)(DP_EVENT_HEADER_SIZE + payload),
        .lcore_id = lcore,
        .tsc = meta ? meta->timestamp_tsc : 0,
        .session_id = session_id,
    };
    *written = hdr.length;
    return dp_event_header_encode(out, &hdr) == DP_EVENT_OK;
}

static const char *version_name(uint16_t version)
{
    switch (version) {
    case 0x0300:
        return "SSL 3.0";
    case 0x0301:
        return "TLS 1.0";
    case 0x0302:
        return "TLS 1.1";
    case 0x0303:
        return "TLS 1.2";
    case 0x0304:
        return "TLS 1.3";
    default:
        return NULL;
    }
}

bool tls_event_encode(const struct tls_record *r, uint64_t session_id, const struct pkt_meta *meta,
                      uint16_t lcore, uint8_t *out, size_t capacity, size_t *written)
{
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const char *const results[] = {"ok", "alert", "incomplete"};
    if (!r || !out || !written || capacity < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->txn_state >= sizeof(states) / sizeof(states[0]) ||
        (unsigned)r->result >= sizeof(results) / sizeof(results[0]) || r->sni.len > 253 ||
        !list_valid(r->alpn, r->alpn_count, TLS_ALPN_MAX) ||
        !list_valid(r->cert.san, r->cert.san_count, TLS_SAN_MAX)) {
        return false;
    }
    struct dp_event_tlv tlvs[48];
    size_t n = 0, num = 0;
    uint8_t numbers[20][8];
    uint8_t alpn[TLS_ALPN_MAX * (3 * TLS_TEXT_MAX + 2)], san[TLS_SAN_MAX * (TLS_TEXT_MAX + 2)];
    char cipher[] = {'0',
                     'x',
                     tls_hex(r->cipher >> 12),
                     tls_hex(r->cipher >> 8),
                     tls_hex(r->cipher >> 4),
                     tls_hex(r->cipher),
                     '\0'};

#define ADD(id, ptr, len)                                                                          \
    (tlvs[n++] = (struct dp_event_tlv){DP_XDR_TLS_FIELD_##id, (len), (const uint8_t *)(ptr)})
#define TEXT(id, ptr) ADD(id, ptr, strlen(ptr))
#define NUM(id, value, width)                                                                      \
    do {                                                                                           \
        le(numbers[num], (value), (width));                                                        \
        ADD(id, numbers[num], width);                                                              \
        ++num;                                                                                     \
    } while (0)
#define CUT(id, value)                                                                             \
    do {                                                                                           \
        if (value) {                                                                               \
            NUM(id##_TRUNCATED, 1, 1);                                                             \
        }                                                                                          \
    } while (0)

    TEXT(RECORD_TYPE, "tls");
    NUM(TXN_SEQ, r->txn_seq, 4);
    TEXT(TXN_STATE, states[r->txn_state]);
    if (r->start_ns) {
        NUM(TS, r->start_ns, 8);
        if (r->end_ns >= r->start_ns) {
            NUM(RESP_TIME_MS, (r->end_ns - r->start_ns) / 1000000U, 8);
        }
    }
    if (meta) {
        NUM(INGRESS_PORT, meta->port_id, 2);
        NUM(PROTO, meta->key.l4_proto, 1);
        const bool reverse = meta->direction == PKT_DIR_S2C;
        const uint8_t *ports[2] = {(const uint8_t *)&meta->key.src_port,
                                   (const uint8_t *)&meta->key.dst_port};
        const size_t ip_len = meta->key.ip_version == 4 ? 4 : meta->key.ip_version == 6 ? 16 : 0;
        const uint8_t *ip[2] = {
            ip_len == 4 ? (const uint8_t *)&meta->key.address.ipv4.src : meta->key.address.ipv6.src,
            ip_len == 4 ? (const uint8_t *)&meta->key.address.ipv4.dst : meta->key.address.ipv6.dst,
        };
        NUM(SRC_PORT, tls_be(ports[reverse], 2), 2);
        NUM(DST_PORT, tls_be(ports[!reverse], 2), 2);
        if (ip_len) {
            ADD(SRC_IP, ip[reverse], ip_len);
            ADD(DST_IP, ip[!reverse], ip_len);
        }
    }
    const char *version = version_name(r->version);
    if (version) {
        TEXT(TLS_VERSION, version);
    }
    if (r->version) {
        TEXT(TLS_CIPHER, cipher);
        NUM(TLS_RESUMED, r->resumed, 1);
    }
    if (r->sni.len) {
        ADD(TLS_SNI, r->sni.data, r->sni.len);
    }
    CUT(TLS_SNI, r->sni_cut);
    if (r->alpn_count) {
        ADD(TLS_ALPN, alpn, encode_list(alpn, r->alpn, r->alpn_count, true));
    }
    CUT(TLS_ALPN, r->alpn_cut);
    if (*r->ja3) {
        TEXT(TLS_JA3, r->ja3);
        TEXT(TLS_JA4, r->ja4);
    }
    if (*r->ja3s) {
        TEXT(TLS_JA3S, r->ja3s);
    }
    TEXT(TLS_HANDSHAKE_RESULT, results[r->result]);
    if (r->result == TLS_ALERT) {
        NUM(TLS_ALERT_CODE, r->alert, 2);
    }
    if (r->cert.present) {
        TEXT(TLS_CERT_SUBJECT, r->cert.subject);
        TEXT(TLS_CERT_ISSUER, r->cert.issuer);
        TEXT(TLS_CERT_SERIAL, r->cert.serial);
        TEXT(TLS_CERT_SHA1, r->cert.sha1);
        TEXT(TLS_CERT_SHA256, r->cert.sha256);
        CUT(TLS_CERT_SUBJECT, r->cert.subject_cut);
        CUT(TLS_CERT_ISSUER, r->cert.issuer_cut);
        CUT(TLS_CERT_SERIAL, r->cert.serial_cut);
        CUT(TLS_CERT_SAN, r->cert.san_cut);
        NUM(TLS_CERT_NOT_BEFORE, cert_ts_ns(r->cert.not_before), 8);
        NUM(TLS_CERT_NOT_AFTER, cert_ts_ns(r->cert.not_after), 8);
        NUM(TLS_CERT_CHAIN_LEN, r->cert.chain_len, 1);
        if (r->cert.self_signed_known) {
            NUM(TLS_CERT_SELF_SIGNED, r->cert.self_signed, 1);
        }
        if (r->cert.expiry_known) {
            NUM(TLS_CERT_EXPIRED, r->cert.expired, 1);
        }
        if (r->cert.san_count) {
            ADD(TLS_CERT_SAN, san, encode_list(san, r->cert.san, r->cert.san_count, false));
        }
    }
#undef CUT
#undef NUM
#undef TEXT
#undef ADD

    size_t payload;
    if (dp_event_tlvs_encode(out + DP_EVENT_HEADER_SIZE, capacity - DP_EVENT_HEADER_SIZE, tlvs, n,
                             &payload) != DP_EVENT_OK) {
        return false;
    }
    struct dp_event_header hdr = {
        .magic = DP_EVENT_MAGIC,
        .version = DP_EVENT_VERSION,
        .type = DP_EVENT_XDR,
        .length = (uint32_t)(DP_EVENT_HEADER_SIZE + payload),
        .lcore_id = lcore,
        .tsc = meta ? meta->timestamp_tsc : 0,
        .session_id = session_id,
    };
    *written = hdr.length;
    return dp_event_header_encode(out, &hdr) == DP_EVENT_OK;
}
