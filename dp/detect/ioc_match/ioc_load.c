/* author : devin_ai */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ioc.h"
#include "ioc_key.h"

#define IOC_LOAD_MAX_FILE_BYTES (1024ULL * 1024ULL * 1024ULL)

static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) | ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static uint64_t read_le64(const uint8_t *p)
{
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4U) << 32U);
}

static uint32_t ioc_crc32_ieee(const uint8_t *data, size_t len)
{
    static uint32_t table[256];
    static _Atomic bool ready = false;

    if (!atomic_load_explicit(&ready, memory_order_acquire)) {
        for (uint32_t i = 0U; i < 256U; i++) {
            uint32_t c = i;
            for (int j = 0; j < 8; j++) {
                c = (c & 1U) != 0U ? (UINT32_C(0xedb88320) ^ (c >> 1U)) : (c >> 1U);
            }
            table[i] = c;
        }
        atomic_store_explicit(&ready, true, memory_order_release);
    }

    uint32_t crc = UINT32_C(0xffffffff);
    for (size_t i = 0U; i < len; i++) {
        crc = table[(crc ^ data[i]) & 0xffU] ^ (crc >> 8U);
    }
    return crc ^ UINT32_C(0xffffffff);
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static bool valid_kind(uint8_t raw_kind) { return raw_kind <= (uint8_t)IOC_CERT_SHA256; }

struct parsed_header {
    uint32_t record_count;
    struct ioc_limits limits;
    uint64_t payload_bytes;
    uint32_t crc32;
};

static int parse_header(const uint8_t *buf, size_t len, struct parsed_header *hdr)
{
    if (buf == NULL || len < IOC_SNAPSHOT_HEADER_SIZE) {
        return -EINVAL;
    }
    if (read_le32(buf) != IOC_SNAPSHOT_MAGIC) {
        return -EBADMSG;
    }
    const uint16_t version = read_le16(buf + 4U);
    if (version != IOC_SNAPSHOT_VERSION) {
        return -EPROTONOSUPPORT;
    }
    hdr->record_count = read_le32(buf + 8U);
    hdr->limits.ipv4_rules = read_le32(buf + 12U);
    hdr->limits.ipv4_tbl8 = read_le32(buf + 16U);
    hdr->limits.ipv6_rules = read_le32(buf + 20U);
    hdr->limits.ipv6_tbl8 = read_le32(buf + 24U);
    hdr->limits.text_rules = read_le32(buf + 28U);
    hdr->limits.text_bytes = read_le32(buf + 32U);
    hdr->payload_bytes = read_le64(buf + 36U);
    hdr->crc32 = read_le32(buf + 44U);

    if (hdr->record_count > IOC_ID_MAX) {
        return -EINVAL;
    }
    if (hdr->payload_bytes != (uint64_t)(len - IOC_SNAPSHOT_HEADER_SIZE)) {
        return -EBADMSG;
    }
    const uint32_t actual_crc =
        ioc_crc32_ieee(buf + IOC_SNAPSHOT_HEADER_SIZE, (size_t)hdr->payload_bytes);
    if (actual_crc != hdr->crc32) {
        return -EBADMSG;
    }
    return 0;
}

int ioc_load_validate(const uint8_t *buf, size_t len, struct ioc_limits *limits_out,
                      uint32_t *count_out)
{
    struct parsed_header hdr;
    const int rc = parse_header(buf, len, &hdr);
    if (rc != 0) {
        return rc;
    }

    const uint8_t *payload = buf + IOC_SNAPSHOT_HEADER_SIZE;
    const size_t payload_len = (size_t)hdr.payload_bytes;
    size_t offset = 0U;

    for (uint32_t i = 0U; i < hdr.record_count; i++) {
        if (payload_len - offset < IOC_SNAPSHOT_RECORD_HEADER_SIZE) {
            return -EBADMSG;
        }
        const uint8_t raw_kind = payload[offset];
        const uint8_t depth = payload[offset + 1U];
        const uint16_t key_len = read_le16(payload + offset + 2U);
        const uint32_t id = read_le32(payload + offset + 4U);
        offset += IOC_SNAPSHOT_RECORD_HEADER_SIZE;

        if (!valid_kind(raw_kind) || id == 0U || id > IOC_ID_MAX ||
            payload_len - offset < key_len) {
            return -EBADMSG;
        }
        const enum ioc_kind kind = (enum ioc_kind)raw_kind;
        if (kind == IOC_IPV4) {
            if (key_len != 4U || depth > 32U) {
                return -EBADMSG;
            }
        } else if (kind == IOC_IPV6) {
            if (key_len != 16U || depth > 128U) {
                return -EBADMSG;
            }
        } else {
            if (depth != 0U) {
                return -EBADMSG;
            }
            struct ioc_key key = {.data = payload + offset, .length = key_len, .kind = kind};
            struct ioc_normalized norm;
            if (!ioc_normalize(&key, &norm)) {
                return -EBADMSG;
            }
        }
        offset += key_len;
    }
    if (offset != payload_len) {
        return -EBADMSG;
    }
    if (limits_out != NULL) {
        *limits_out = hdr.limits;
    }
    if (count_out != NULL) {
        *count_out = hdr.record_count;
    }
    return 0;
}

int ioc_load_buffer(const uint8_t *buf, size_t len, int socket_id, struct ioc_table **out,
                    struct ioc_load_stats *stats)
{
    if (out == NULL) {
        return -EINVAL;
    }
    *out = NULL;
    if (stats != NULL) {
        memset(stats, 0, sizeof(*stats));
    }

    const uint64_t t0 = monotonic_ns();
    struct parsed_header hdr;
    int rc = parse_header(buf, len, &hdr);
    if (rc != 0) {
        return rc;
    }

    struct ioc_table *table = ioc_create(&hdr.limits, socket_id);
    if (table == NULL) {
        return -ENOMEM;
    }

    const uint8_t *payload = buf + IOC_SNAPSHOT_HEADER_SIZE;
    const size_t payload_len = (size_t)hdr.payload_bytes;
    size_t offset = 0U;
    uint32_t loaded = 0U;

    for (uint32_t i = 0U; i < hdr.record_count; i++) {
        if (payload_len - offset < IOC_SNAPSHOT_RECORD_HEADER_SIZE) {
            rc = -EBADMSG;
            goto fail;
        }
        const uint8_t raw_kind = payload[offset];
        const uint8_t depth = payload[offset + 1U];
        const uint16_t key_len = read_le16(payload + offset + 2U);
        const uint32_t id = read_le32(payload + offset + 4U);
        offset += IOC_SNAPSHOT_RECORD_HEADER_SIZE;

        if (!valid_kind(raw_kind) || payload_len - offset < key_len) {
            rc = -EBADMSG;
            goto fail;
        }
        const struct ioc_key key = {
            .data = payload + offset,
            .length = key_len,
            .kind = (enum ioc_kind)raw_kind,
        };
        offset += key_len;

        rc = ioc_add(table, &key, depth, id);
        if (rc != 0) {
            goto fail;
        }
        loaded++;
    }
    if (offset != payload_len) {
        rc = -EBADMSG;
        goto fail;
    }

    ioc_seal(table);
    if (stats != NULL) {
        struct ioc_table_stats tstats;
        ioc_table_get_stats(table, &tstats);
        stats->record_count = hdr.record_count;
        stats->loaded = loaded;
        stats->rejected = (uint32_t)tstats.rejected;
        stats->payload_bytes = hdr.payload_bytes;
        stats->memory_bytes = tstats.memory_bytes;
        stats->load_ns = monotonic_ns() - t0;
    }
    *out = table;
    return 0;

fail:
    ioc_destroy(table);
    return rc;
}

int ioc_load_file(const char *path, int socket_id, struct ioc_table **out,
                  struct ioc_load_stats *stats)
{
    if (path == NULL || out == NULL) {
        return -EINVAL;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -errno;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        const int err = -errno;
        (void)fclose(fp);
        return err;
    }
    const long fsize = ftell(fp);
    if (fsize < 0 || (uint64_t)fsize > IOC_LOAD_MAX_FILE_BYTES) {
        (void)fclose(fp);
        return -EFBIG;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        const int err = -errno;
        (void)fclose(fp);
        return err;
    }

    const size_t len = (size_t)fsize;
    uint8_t *buf = malloc(len > 0U ? len : 1U);
    if (buf == NULL) {
        (void)fclose(fp);
        return -ENOMEM;
    }
    if (len > 0U && fread(buf, 1U, len, fp) != len) {
        free(buf);
        (void)fclose(fp);
        return -EIO;
    }
    (void)fclose(fp);

    const int rc = ioc_load_buffer(buf, len, socket_id, out, stats);
    free(buf);
    return rc;
}
