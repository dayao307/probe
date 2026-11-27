#include <inttypes.h>
#include <string.h>

#include "pcap_archive.h"

static uint64_t get64(const uint8_t *data)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value |= (uint64_t)data[i] << (8U * i);
    }
    return value;
}

static uint32_t get32(const uint8_t *data)
{
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
           (uint32_t)data[3] << 24;
}

static uint16_t get16(const uint8_t *data)
{
    return (uint16_t)((uint16_t)data[0] | (uint16_t)data[1] << 8);
}

bool pcap_store_id_valid(const char *store)
{
    size_t len = strnlen(store, PCAP_SHARD_NAME_SIZE);
    if (len == 0 || len == PCAP_SHARD_NAME_SIZE) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        char ch = store[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '_')) {
            return false;
        }
    }
    return true;
}

static bool decimal(const char **pos, char end, uint64_t limit, uint64_t *out)
{
    const char *p = *pos;
    uint64_t value = 0;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9') {
        unsigned digit = (unsigned)(*p++ - '0');
        if (value > (limit - digit) / 10U) {
            return false;
        }
        value = value * 10U + digit;
    }
    if (*p != end) {
        return false;
    }
    *out = value;
    *pos = p + 1;
    return true;
}

bool pcap_shard_parse(const char *file, const char *suffix, struct pcap_shard *shard)
{
    const char *pos = file;
    uint64_t instance = 0, opened = 0, seq = 0;
    int len;

    if (strncmp(pos, "probe-", 6) != 0) {
        return false;
    }
    pos += 6;
    if (!decimal(&pos, '-', UINT16_MAX, &instance) || !decimal(&pos, '-', UINT64_MAX, &opened) ||
        !decimal(&pos, '.', UINT32_MAX, &seq) || strcmp(pos - 1, suffix) != 0) {
        return false;
    }
    len = snprintf(shard->name, sizeof(shard->name), "probe-%" PRIu64 "-%020" PRIu64 "-%06" PRIu64,
                   instance, opened, seq);
    if (len <= 0 || (size_t)len >= sizeof(shard->name) || pos - file != len + 1 ||
        memcmp(file, shard->name, (size_t)len) != 0) {
        return false;
    }
    shard->instance = (uint16_t)instance;
    shard->opened_ns = opened;
    shard->sequence = (uint32_t)seq;
    return true;
}

bool pcap_index_decode_header(const uint8_t *raw, uint64_t size, struct pcap_index_meta *meta)
{
    if (size < DP_PCAP_INDEX_HEADER_SIZE || memcmp(raw, DP_PCAP_INDEX_MAGIC, 8) != 0 ||
        get32(raw + 8) != 1 || get32(raw + 12) != DP_PCAP_INDEX_RECORD_SIZE) {
        return false;
    }
    meta->sequence = get32(raw + 16);
    meta->instance = get16(raw + 20);
    meta->opened_ns = get64(raw + 24);
    meta->records = get64(raw + 32);
    meta->reason_hint = get32(raw + 40);
    size -= DP_PCAP_INDEX_HEADER_SIZE;
    return size % DP_PCAP_INDEX_RECORD_SIZE == 0 &&
           size / DP_PCAP_INDEX_RECORD_SIZE == meta->records;
}

bool pcap_index_decode_row(const uint8_t *raw, uint64_t pcap_size, uint64_t previous_end,
                           struct dp_pcap_index_record *row)
{
    row->ts_ns = get64(raw);
    row->session_id = get64(raw + 8);
    row->offset = get64(raw + 16);
    row->block_len = get32(raw + 24);
    row->orig_len = get32(raw + 28);
    memcpy(row->src, raw + 32, sizeof(row->src));
    memcpy(row->dst, raw + 48, sizeof(row->dst));
    row->src_port = get16(raw + 64);
    row->dst_port = get16(raw + 66);
    row->ip_version = raw[68];
    row->l4_proto = raw[69];
    row->direction = raw[70];
    row->reason = raw[71];
    row->worker = get16(raw + 72);
    row->port_id = get16(raw + 74);
    row->caplen = get32(raw + 76);

    return row->offset >= 48 && (row->offset & 3U) == 0 &&
           (previous_end == 0 || row->offset == previous_end) && row->offset <= pcap_size &&
           row->block_len <= pcap_size - row->offset && row->caplen <= DP_PCAP_MAX_SNAPLEN &&
           row->caplen <= row->orig_len && row->block_len == dp_pcapng_epb_size(row->caplen) &&
           (row->ip_version == 0 || row->ip_version == 4 || row->ip_version == 6) &&
           row->reason > DP_PCAP_REASON_NONE && row->reason < DP_PCAP_REASON_COUNT;
}

bool pcap_index_inspect(FILE *index, uint64_t index_size, uint64_t pcap_size,
                        const struct pcap_shard *shard, struct pcap_index_meta *meta,
                        uint32_t wanted, uint32_t *reasons)
{
    uint8_t raw[DP_PCAP_INDEX_RECORD_SIZE];
    uint64_t previous_end = 0;
    *reasons = 0;
    if (fread(raw, 1, DP_PCAP_INDEX_HEADER_SIZE, index) != DP_PCAP_INDEX_HEADER_SIZE ||
        !pcap_index_decode_header(raw, index_size, meta) || meta->instance != shard->instance ||
        meta->sequence != shard->sequence || meta->opened_ns != shard->opened_ns) {
        return false;
    }
    /* 迁移仅筛选不相交的分片时可跳过大索引；旧版头保留全量扫描。 */
    bool has_hint = (meta->reason_hint & DP_PCAP_INDEX_REASON_MASK_VALID) != 0;
    if (wanted != 0 && has_hint && (meta->reason_hint & wanted) == 0) {
        return true;
    }
    for (uint64_t i = 0; i < meta->records; ++i) {
        struct dp_pcap_index_record row;
        if (fread(raw, 1, sizeof(raw), index) != sizeof(raw) ||
            !pcap_index_decode_row(raw, pcap_size, previous_end, &row)) {
            return false;
        }
        previous_end = row.offset + row.block_len;
        *reasons |= 1U << row.reason;
    }
    return (!has_hint || (meta->reason_hint & ~DP_PCAP_INDEX_REASON_MASK_VALID) == *reasons) &&
           (meta->records == 0 || previous_end == pcap_size) &&
           fseeko(index, DP_PCAP_INDEX_HEADER_SIZE, SEEK_SET) == 0;
}
