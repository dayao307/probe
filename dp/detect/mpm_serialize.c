/* author : devin_ai */

#include "mpm_internal.h"

#include <stdlib.h>
#include <string.h>

enum mpm_status mpm_serial_inspect(const uint8_t *bytes, size_t len, struct mpm_serial_info *info)
{
    if (bytes == NULL || info == NULL) {
        return MPM_ERR_ARGUMENT;
    }
    if (len < MPM_SERIAL_HEADER_BYTES || len > MPM_SERIAL_MAX_BYTES) {
        return MPM_ERR_ARGUMENT;
    }
    memset(info, 0, sizeof(*info));
    info->magic = mpm_get_u32(bytes + 0U);
    info->format_version = mpm_get_u16(bytes + 4U);
    info->arch = mpm_get_u16(bytes + 6U);
    info->backend = mpm_get_u16(bytes + 8U);
    info->buffer_count = mpm_get_u16(bytes + 10U);
    info->ver_major = mpm_get_u16(bytes + 12U);
    info->ver_minor = mpm_get_u16(bytes + 14U);
    info->ver_patch = mpm_get_u16(bytes + 16U);
    info->flags = mpm_get_u16(bytes + 18U);
    info->total_patterns = mpm_get_u32(bytes + 20U);
    info->payload_bytes = mpm_get_u32(bytes + 24U);
    info->crc32 = mpm_get_u32(bytes + 28U);
    return MPM_OK;
}

void mpm_bytes_free(uint8_t *bytes) { free(bytes); }

enum mpm_status mpm_group_serialize(const struct mpm_group_db *db, uint8_t **out_bytes,
                                    size_t *out_len)
{
    if (out_bytes != NULL) {
        *out_bytes = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (db == NULL || out_bytes == NULL || out_len == NULL || db->buffer_count == 0U ||
        db->buffer_count > MPM_GROUP_MAX_BUFFERS) {
        return MPM_ERR_ARGUMENT;
    }

#if !defined(MPM_HAVE_LIBHS)
    return MPM_ERR_UNAVAILABLE;
#else
    {
        char *raw[MPM_GROUP_MAX_BUFFERS];
        size_t raw_len[MPM_GROUP_MAX_BUFFERS];
        uint16_t slot_ids[MPM_GROUP_MAX_BUFFERS];
        uint16_t n = 0U;
        uint16_t i;
        size_t table_bytes;
        size_t payload_bytes = 0U;
        size_t total_bytes;
        uint8_t *buf;
        size_t data_off = 0U;
        uint32_t crc;

        memset(raw, 0, sizeof(raw));
        memset(raw_len, 0, sizeof(raw_len));
        memset(slot_ids, 0, sizeof(slot_ids));

        for (i = 0U; i < MPM_GROUP_MAX_BUFFERS; i++) {
            if (!db->slots[i].present) {
                continue;
            }
            if (hs_serialize_database(db->slots[i].db, &raw[n], &raw_len[n]) != HS_SUCCESS ||
                raw[n] == NULL || raw_len[n] == 0U) {
                uint16_t j;
                for (j = 0U; j <= n; j++) {
                    free(raw[j]);
                }
                return MPM_ERR_COMPILE;
            }
            if (raw_len[n] > MPM_SERIAL_MAX_BYTES - payload_bytes) {
                uint16_t j;
                for (j = 0U; j <= n; j++) {
                    free(raw[j]);
                }
                return MPM_ERR_LIMIT;
            }
            slot_ids[n] = i;
            payload_bytes += raw_len[n];
            n++;
        }

        if (n == 0U || n != db->buffer_count) {
            for (i = 0U; i < n; i++) {
                free(raw[i]);
            }
            return MPM_ERR_ARGUMENT;
        }

        table_bytes = (size_t)n * MPM_SERIAL_ENTRY_BYTES;
        if (payload_bytes > UINT32_MAX ||
            MPM_SERIAL_HEADER_BYTES + table_bytes > MPM_SERIAL_MAX_BYTES - payload_bytes) {
            for (i = 0U; i < n; i++) {
                free(raw[i]);
            }
            return MPM_ERR_LIMIT;
        }

        total_bytes = MPM_SERIAL_HEADER_BYTES + table_bytes + payload_bytes;
        buf = calloc(1U, total_bytes);
        if (buf == NULL) {
            for (i = 0U; i < n; i++) {
                free(raw[i]);
            }
            return MPM_ERR_COMPILE;
        }

        /* 写入条目表与序列化数据库载荷 */
        for (i = 0U; i < n; i++) {
            uint8_t *entry = buf + MPM_SERIAL_HEADER_BYTES + (size_t)i * MPM_SERIAL_ENTRY_BYTES;
            const struct mpm_buffer_slot *slot = &db->slots[slot_ids[i]];

            mpm_put_u16(entry + 0U, slot->buffer_id);
            entry[2] = slot->mode;
            entry[3] = 0U;
            mpm_put_u32(entry + 4U, slot->pattern_count);
            mpm_put_u64(entry + 8U, (uint64_t)data_off);
            mpm_put_u64(entry + 16U, (uint64_t)raw_len[i]);
            memcpy(buf + MPM_SERIAL_HEADER_BYTES + table_bytes + data_off, raw[i], raw_len[i]);
            data_off += raw_len[i];
            free(raw[i]);
        }

        /* 校验和覆盖整个条目表与数据库载荷 */
        crc = mpm_crc32(buf + MPM_SERIAL_HEADER_BYTES, table_bytes + payload_bytes);

        mpm_put_u32(buf + 0U, MPM_SERIAL_MAGIC);
        mpm_put_u16(buf + 4U, MPM_SERIAL_FORMAT_VERSION);
        mpm_put_u16(buf + 6U, db->arch);
        mpm_put_u16(buf + 8U, db->backend);
        mpm_put_u16(buf + 10U, n);
        mpm_put_u16(buf + 12U, db->ver_major);
        mpm_put_u16(buf + 14U, db->ver_minor);
        mpm_put_u16(buf + 16U, db->ver_patch);
        mpm_put_u16(buf + 18U, 0U);
        mpm_put_u32(buf + 20U, db->total_patterns);
        mpm_put_u32(buf + 24U, (uint32_t)payload_bytes);
        mpm_put_u32(buf + 28U, crc);

        *out_bytes = buf;
        *out_len = total_bytes;
        return MPM_OK;
    }
#endif
}

enum mpm_status mpm_group_deserialize(const uint8_t *bytes, size_t len,
                                      struct mpm_group_db **out_db, struct mpm_compile_error *err)
{
    struct mpm_serial_info hdr;
    struct mpm_backend_info host;
    size_t table_bytes;
    size_t expected_total;
    uint32_t actual_crc;

    if (out_db != NULL) {
        *out_db = NULL;
    }
    if (out_db == NULL || bytes == NULL) {
        mpm_set_error(err, 0U, -1, "invalid arguments to mpm_group_deserialize");
        return MPM_ERR_ARGUMENT;
    }
    if (len < MPM_SERIAL_HEADER_BYTES || len > MPM_SERIAL_MAX_BYTES) {
        mpm_set_error(err, 0U, -1, "serialized database length out of bounds");
        return MPM_ERR_ARGUMENT;
    }

    (void)mpm_serial_inspect(bytes, len, &hdr);
    if (hdr.magic != MPM_SERIAL_MAGIC) {
        mpm_set_error(err, 0U, -1, "invalid MPM serialization magic");
        return MPM_ERR_ARGUMENT;
    }
    if (hdr.format_version != MPM_SERIAL_FORMAT_VERSION) {
        mpm_set_error(err, 0U, -1, "unsupported MPM serialization format version");
        return MPM_ERR_ARGUMENT;
    }

    mpm_backend_get_info(&host);
    if (!host.available) {
        mpm_set_error(err, 0U, -1, "libhs backend is not available in this build");
        return MPM_ERR_UNAVAILABLE;
    }
    /* 严格拒绝跨架构、跨后端或跨版本的序列化数据库 */
    if (hdr.arch != (uint16_t)host.arch) {
        mpm_set_error(err, 0U, -1,
                      "architecture mismatch: database cannot be shared across arches");
        return MPM_ERR_ARGUMENT;
    }
    if (hdr.backend != (uint16_t)host.backend) {
        mpm_set_error(err, 0U, -1, "backend mismatch between Hyperscan and Vectorscan");
        return MPM_ERR_ARGUMENT;
    }
    if (hdr.ver_major != host.ver_major || hdr.ver_minor != host.ver_minor ||
        hdr.ver_patch != host.ver_patch) {
        mpm_set_error(err, 0U, -1, "libhs version mismatch in serialized database");
        return MPM_ERR_ARGUMENT;
    }
    if (hdr.buffer_count == 0U || hdr.buffer_count > MPM_GROUP_MAX_BUFFERS) {
        mpm_set_error(err, 0U, -1, "invalid buffer_count in serialized header");
        return MPM_ERR_ARGUMENT;
    }
    if (hdr.total_patterns == 0U || hdr.total_patterns > MPM_GROUP_MAX_PATTERNS) {
        mpm_set_error(err, 0U, -1, "invalid total_patterns in serialized header");
        return MPM_ERR_ARGUMENT;
    }

    table_bytes = (size_t)hdr.buffer_count * MPM_SERIAL_ENTRY_BYTES;
    if ((size_t)hdr.payload_bytes > len - MPM_SERIAL_HEADER_BYTES ||
        table_bytes > len - MPM_SERIAL_HEADER_BYTES - (size_t)hdr.payload_bytes) {
        mpm_set_error(err, 0U, -1, "serialized database truncated");
        return MPM_ERR_ARGUMENT;
    }
    expected_total = MPM_SERIAL_HEADER_BYTES + table_bytes + (size_t)hdr.payload_bytes;
    if (expected_total != len) {
        mpm_set_error(err, 0U, -1, "serialized database length mismatch");
        return MPM_ERR_ARGUMENT;
    }

    actual_crc =
        mpm_crc32(bytes + MPM_SERIAL_HEADER_BYTES, table_bytes + (size_t)hdr.payload_bytes);
    if (actual_crc != hdr.crc32) {
        mpm_set_error(err, 0U, -1, "serialized database CRC32 checksum mismatch");
        return MPM_ERR_ARGUMENT;
    }

#if !defined(MPM_HAVE_LIBHS)
    return MPM_ERR_UNAVAILABLE;
#else
    {
        struct mpm_group_db *group = calloc(1U, sizeof(*group));
        const uint8_t *payload = bytes + MPM_SERIAL_HEADER_BYTES + table_bytes;
        uint32_t sum_patterns = 0U;
        uint16_t i;

        if (group == NULL) {
            mpm_set_error(err, 0U, -1, "out of memory allocating mpm_group_db");
            return MPM_ERR_COMPILE;
        }
        group->arch = hdr.arch;
        group->backend = hdr.backend;
        group->ver_major = hdr.ver_major;
        group->ver_minor = hdr.ver_minor;
        group->ver_patch = hdr.ver_patch;

        for (i = 0U; i < hdr.buffer_count; i++) {
            const uint8_t *entry =
                bytes + MPM_SERIAL_HEADER_BYTES + (size_t)i * MPM_SERIAL_ENTRY_BYTES;
            uint16_t buf_id = mpm_get_u16(entry + 0U);
            uint8_t mode = entry[2];
            uint32_t pat_count = mpm_get_u32(entry + 4U);
            uint64_t data_off = mpm_get_u64(entry + 8U);
            uint64_t data_len = mpm_get_u64(entry + 16U);
            hs_database_t *db = NULL;
            size_t db_bytes = 0U;

            if (buf_id >= MPM_GROUP_MAX_BUFFERS || group->slots[buf_id].present) {
                mpm_set_error(err, buf_id, -1,
                              "invalid or duplicate buffer_id in serialized table");
                mpm_group_destroy(group);
                return MPM_ERR_ARGUMENT;
            }
            if (mode > (uint8_t)MPM_MODE_VECTORED || pat_count == 0U ||
                pat_count > MPM_GROUP_MAX_PATTERNS - sum_patterns) {
                mpm_set_error(err, buf_id, -1, "invalid mode or pattern count in serialized table");
                mpm_group_destroy(group);
                return MPM_ERR_ARGUMENT;
            }
            if (data_len == 0U || data_off > (uint64_t)hdr.payload_bytes ||
                data_len > (uint64_t)hdr.payload_bytes - data_off) {
                mpm_set_error(err, buf_id, -1, "serialized database entry range out of bounds");
                mpm_group_destroy(group);
                return MPM_ERR_ARGUMENT;
            }

            if (hs_deserialize_database((const char *)(payload + data_off), (size_t)data_len,
                                        &db) != HS_SUCCESS) {
                mpm_set_error(err, buf_id, -1, "libhs failed to deserialize buffer database");
                mpm_group_destroy(group);
                return MPM_ERR_COMPILE;
            }
            if (hs_database_size(db, &db_bytes) != HS_SUCCESS) {
                hs_free_database(db);
                mpm_set_error(err, buf_id, -1, "failed to query deserialized database size");
                mpm_group_destroy(group);
                return MPM_ERR_COMPILE;
            }

            group->slots[buf_id].db = db;
            group->slots[buf_id].db_bytes = db_bytes;
            group->slots[buf_id].pattern_count = pat_count;
            group->slots[buf_id].buffer_id = buf_id;
            group->slots[buf_id].mode = mode;
            group->slots[buf_id].present = true;
            group->buffer_count++;
            sum_patterns += pat_count;
            group->total_db_bytes += db_bytes;
        }

        if (sum_patterns != hdr.total_patterns) {
            mpm_set_error(err, 0U, -1, "total_patterns mismatch in serialized database");
            mpm_group_destroy(group);
            return MPM_ERR_ARGUMENT;
        }
        group->total_patterns = sum_patterns;
        *out_db = group;
        return MPM_OK;
    }
#endif
}
