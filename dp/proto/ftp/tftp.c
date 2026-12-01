#include "ftp_int.h"

#include <string.h>

#define RRQ 1U
#define WRQ 2U
#define DATA 3U
#define ACK 4U
#define ERROR 5U
#define OACK 6U
#define TFTP_OPTIONS 16U

static uint16_t read16(const uint8_t *bytes)
{
    return (uint16_t)((uint16_t)bytes[0] << 8U | bytes[1]);
}

static bool word(const uint8_t *bytes, uint32_t n, uint32_t *pos, const uint8_t **value,
                 uint32_t *length)
{
    if (*pos >= n) {
        return false;
    }
    *value = bytes + *pos;
    const uint8_t *end = memchr(*value, 0, n - *pos);
    if (end == NULL || end == *value) {
        return false;
    }
    *length = (uint32_t)(end - *value);
    *pos += *length + 1U;
    return true;
}

static bool options(const uint8_t *bytes, uint32_t n, uint32_t pos, uint16_t *block)
{
    for (unsigned i = 0U; i < TFTP_OPTIONS && pos < n; ++i) {
        const uint8_t *key, *val;
        uint32_t k, v;
        if (!word(bytes, n, &pos, &key, &k) || !word(bytes, n, &pos, &val, &v)) {
            return false;
        }
        if (ftp_word(key, k, "BLKSIZE")) {
            const uint16_t size = ftp_number(val, v);
            if (*block != 0U || size < 8U || size > TFTP_BLOCK_MAX) {
                return false;
            }
            *block = size;
        }
    }
    return pos == n;
}

static bool request(const uint8_t *bytes, uint32_t n, const uint8_t **name, uint32_t *len,
                    uint16_t *block)
{
    if (bytes == NULL || n < 6U || n > TFTP_REQUEST_MAX || bytes[0] != 0U ||
        (bytes[1] != RRQ && bytes[1] != WRQ)) {
        return false;
    }
    uint32_t pos = 2U, size;
    const uint8_t *mode;
    return word(bytes, n, &pos, name, len) && word(bytes, n, &pos, &mode, &size) &&
           (ftp_word(mode, size, "OCTET") || ftp_word(mode, size, "NETASCII")) &&
           options(bytes, n, pos, block);
}

bool tftp_probe(const uint8_t *bytes, uint32_t n, uint8_t dir)
{
    const uint8_t *name;
    uint32_t len;
    uint16_t block = 0U;
    return dir == 0U && request(bytes, n, &name, &len, &block);
}

static bool error_packet(const uint8_t *bytes, uint32_t n)
{
    return n >= 5U && n <= TFTP_REQUEST_MAX && memchr(bytes + 4U, 0, n - 4U) == bytes + n - 1U;
}

static bool oack(const struct ftp_transfer *transfer, const uint8_t *bytes, uint32_t n,
                 uint16_t *block)
{
    return n > 2U && n <= TFTP_REQUEST_MAX && options(bytes, n, 2U, block) &&
           (*block == 0U || *block <= transfer->block_size);
}

bool tftp_server_start(const uint8_t *bytes, uint32_t n)
{
    if (bytes == NULL || n < 2U || bytes[0] != 0U) {
        return false;
    }
    switch (bytes[1]) {
    case DATA:
        return n >= 4U && n <= TFTP_BLOCK_DEFAULT + 4U && read16(bytes + 2U) == 1U;
    case ACK:
        return n == 4U && read16(bytes + 2U) == 0U;
    case OACK:
        return n > 2U && n <= TFTP_REQUEST_MAX;
    case ERROR:
        return error_packet(bytes, n);
    default:
        return false;
    }
}

bool tftp_first(const struct ftp_transfer *transfer, const uint8_t *bytes, uint32_t n)
{
    if (!tftp_server_start(bytes, n)) {
        return false;
    }
    switch (bytes[1]) {
    case DATA:
        return transfer->record.direction == FTP_DOWNLOAD;
    case ACK:
        return transfer->record.direction == FTP_UPLOAD;
    case OACK: {
        uint16_t block = 0U;
        return oack(transfer, bytes, n, &block);
    }
    case ERROR:
        return true;
    default:
        return false;
    }
}

enum proto_parse_status tftp_claim_data(struct ftp_session *s, const uint8_t *bytes, uint32_t n,
                                        uint64_t id, uint64_t tsc)
{
    struct pkt_flow_key key = {.ip_version = s->peers.ip,
                               .l4_proto = 17U,
                               .src_port = s->server_port,
                               .dst_port = s->client_port};
    if (key.ip_version == 4U) {
        memcpy(&key.address.ipv4.src, s->peers.server, 4U);
        memcpy(&key.address.ipv4.dst, s->peers.client, 4U);
    } else {
        memcpy(key.address.ipv6.src, s->peers.server, 16U);
        memcpy(key.address.ipv6.dst, s->peers.client, 16U);
    }
    struct ftp_data d = {.next_block = 1U};
    uint8_t dir = 1U;
    d.lease = ftp_claim(s->worker, &key, bytes, n, id, tsc, &d.transfer, &dir);
    if (d.lease.generation == 0U) {
        return PROTO_PARSE_REJECT;
    }
    s->kind = TFTP_DATA;
    s->u.data = d;
    s->stopped = false;
    if (id != 0U && s->worker->cfg.parent != NULL) {
        s->worker->cfg.parent(s->worker->cfg.arg, s->flow, d.transfer.record.session_id);
    }
    return tftp_data(s, bytes, n, dir, tsc);
}

enum proto_parse_status tftp_request(struct ftp_session *s, const uint8_t *bytes, uint32_t n,
                                     uint8_t dir, uint64_t tsc)
{
    if (dir == 1U && s->u.data.lease.generation != 0U) {
        return tftp_claim_data(s, bytes, n, 0U, tsc);
    }
    const uint8_t *name;
    uint32_t len;
    uint16_t block = 0U;
    if (dir != 0U || !request(bytes, n, &name, &len, &block)) {
        return PROTO_PARSE_REJECT;
    }
    if (n == s->u.data.request_length && memcmp(bytes, s->u.data.request_bytes, n) == 0 &&
        ftp_lease_live(s->worker, s->u.data.lease, tsc)) {
        return PROTO_PARSE_OK;
    }
    ftp_control_done(s, s->u.data.lease, FTP_INCOMPLETE, 0U, tsc);
    s->u.data.request_length = (uint16_t)n;
    memcpy(s->u.data.request_bytes, bytes, n);
    struct ftp_transfer d = {
        .record = {.session_id = s->flow->cl0.session_id,
                   .tsc = tsc,
                   .txn_seq = ++s->flow->cl2.txn_seq,
                   .event = FTP_TRANSFER,
                   .mode = FTP_TFTP,
                   .state = FTP_INCOMPLETE,
                   .direction = bytes[1] == RRQ ? FTP_DOWNLOAD : FTP_UPLOAD},
        .block_size = block,
    };
    d.record.name = ftp_copy(d.record.filename, s->worker->cfg.name_limit, name, len);
    ftp_inspect(s, 0U, FTP_BUF_COMMAND, bytes + 1U, 1U, false);
    ftp_inspect(s, 0U, FTP_BUF_FILENAME, d.record.filename, d.record.name.len,
                d.record.name.truncated);
    struct ftp_route route = s->peers;
    route.client_port = true;
    route.port = s->client_port;
    s->u.data.lease = ftp_publish(s->worker, &route, &d, tsc);
    if (s->u.data.lease.generation == 0U) {
        ftp_emit(s->worker, &d.record);
        return PROTO_PARSE_LIMIT;
    }
    return PROTO_PARSE_OK;
}

enum proto_parse_status tftp_data(struct ftp_session *s, const uint8_t *bytes, uint32_t n,
                                  uint8_t dir, uint64_t tsc)
{
    if (n < 2U || bytes[0] != 0U) {
        return PROTO_PARSE_REJECT;
    }
    struct ftp_data *d = &s->u.data;
    const uint8_t sender = d->transfer.record.direction == FTP_DOWNLOAD ? 1U : 0U;
    switch (bytes[1]) {
    case OACK: {
        uint16_t block = 0U;
        if (dir != 1U || d->seen_data || d->initial_ack || !oack(&d->transfer, bytes, n, &block)) {
            return PROTO_PARSE_REJECT;
        }
        d->negotiated = true;
        if (block != 0U) {
            d->transfer.block_size = block;
        } else {
            d->transfer.block_size = TFTP_BLOCK_DEFAULT;
        }
        return PROTO_PARSE_OK;
    }
    case DATA: {
        const uint16_t block = d->negotiated ? d->transfer.block_size : TFTP_BLOCK_DEFAULT;
        if (dir != sender || n < 4U || n - 4U > block ||
            (sender == 0U && !d->negotiated && !d->initial_ack)) {
            return PROTO_PARSE_REJECT;
        }
        if (d->terminal || read16(bytes + 2U) != d->next_block) {
            return PROTO_PARSE_OK;
        }
        d->seen_data = true;
        d->last_block = d->next_block++;
        d->terminal = n - 4U < block;
        ftp_file_data(s, dir, bytes + 4U, n - 4U);
        ftp_data_refresh(s, tsc);
        return PROTO_PARSE_OK;
    }
    case ACK:
        if (dir == sender || n != 4U) {
            return PROTO_PARSE_REJECT;
        }
        if (!d->seen_data && read16(bytes + 2U) == 0U) {
            d->initial_ack = true;
        }
        if (d->terminal && read16(bytes + 2U) == d->last_block) {
            s->stopped = true;
            ftp_data_done(s, FTP_COMPLETE, FTP_NO_REPLY, tsc);
        }
        return PROTO_PARSE_OK;
    case ERROR:
        if (!error_packet(bytes, n)) {
            return PROTO_PARSE_REJECT;
        }
        s->stopped = true;
        ftp_data_done(s, FTP_COMPLETE, read16(bytes + 2U), tsc);
        return PROTO_PARSE_OK;
    default:
        return PROTO_PARSE_REJECT;
    }
}
