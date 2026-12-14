#include "rowbinary.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <yyjson.h>

#include "gen/xdr_fields.h"
#include "output_xdr_lookup.h"

#define COMMON_COUNT (DP_XDR_SESSION_FIELD_GEO_DST - DP_XDR_SESSION_FIELD_BASE + 1U)
#define RECORD_TYPE DP_XDR_SESSION_FIELD_RECORD_TYPE
#define FIELD_COUNT_MAX DP_EVENT_MAX_TLVS
#define PREPARED_JSON_MAX (6U * DP_EVENT_MAX_BYTES + 8192U)

static const char base64_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct record_desc {
    const char *name;
    const struct dp_xdr_field_desc *fields;
    const uint8_t *lookup;
    size_t lookup_size;
    size_t count;
};

#define RECORD(id, upper)                                                                          \
    {                                                                                              \
        .name = #id, .fields = dp_xdr_##id##_fields, .lookup = id##_lookup,                        \
        .lookup_size = sizeof(id##_lookup), .count = DP_XDR_##upper##_FIELD_COUNT                  \
    }
static const struct record_desc records[] = {
    RECORD(session, SESSION), RECORD(alert, ALERT), RECORD(file, FILE),     RECORD(http, HTTP),
    RECORD(dns, DNS),         RECORD(tls, TLS),     RECORD(quic, QUIC),     RECORD(mail, MAIL),
    RECORD(ftp, FTP),         RECORD(smb, SMB),     RECORD(remote, REMOTE), RECORD(db, DB),
    RECORD(auth, AUTH),       RECORD(dhcp, DHCP),   RECORD(basic, BASIC),
};

static bool same_string(const struct dp_event_tlv *tlv, const char *str)
{
    return tlv->length == strlen(str) && memcmp(tlv->value, str, tlv->length) == 0;
}

static const struct record_desc *select_record(uint16_t type, const struct dp_event_tlv *fields,
                                               size_t count)
{
    switch (type) {
    case DP_EVENT_SESSION:
        return &records[0];
    case DP_EVENT_ALERT:
        return &records[1];
    case DP_EVENT_FILE:
        return &records[2];
    case DP_EVENT_STAT:
        return NULL;
    case DP_EVENT_XDR:
        for (size_t i = 0; i < count; i++) {
            if (fields[i].field_id == RECORD_TYPE) {
                for (size_t j = 3U; j < sizeof(records) / sizeof(records[0]); j++) {
                    if (same_string(&fields[i], records[j].name)) {
                        return &records[j];
                    }
                }
                break;
            }
        }
        break;
    }
    return NULL;
}

static size_t field_index(const struct record_desc *record, uint16_t id)
{
    if (id >= DP_XDR_SESSION_FIELD_BASE && id <= DP_XDR_SESSION_FIELD_GEO_DST) {
        return id - DP_XDR_SESSION_FIELD_BASE;
    }
    if (record != NULL && id < record->lookup_size && record->lookup[id] != 0U) {
        return record->lookup[id] - 1U;
    }
    return FIELD_COUNT_MAX;
}

static uint64_t read_le(const uint8_t *bytes, size_t width)
{
    uint64_t n = 0U;
    for (size_t i = 0; i < width; i++) {
        n |= (uint64_t)bytes[i] << (i * 8U);
    }
    return n;
}

static yyjson_mut_val *encode_base64(yyjson_mut_doc *doc, const uint8_t *data, size_t length)
{
    const size_t size = ((length + 2U) / 3U) * 4U;
    char *encoded = malloc(size + 1U);
    if (encoded == NULL) {
        return NULL;
    }
    for (size_t i = 0U, j = 0U; i < length; i += 3U, j += 4U) {
        const uint8_t a = data[i];
        const uint8_t b = i + 1U < length ? data[i + 1U] : 0U;
        const uint8_t c = i + 2U < length ? data[i + 2U] : 0U;
        encoded[j] = base64_chars[a >> 2U];
        encoded[j + 1U] = base64_chars[((a & 3U) << 4U) | (b >> 4U)];
        encoded[j + 2U] = i + 1U < length ? base64_chars[((b & 15U) << 2U) | (c >> 6U)] : '=';
        encoded[j + 3U] = i + 2U < length ? base64_chars[c & 63U] : '=';
    }
    encoded[size] = '\0';
    yyjson_mut_val *value = yyjson_mut_strncpy(doc, encoded, size);
    free(encoded);
    return value;
}

static yyjson_mut_val *encode_list(yyjson_mut_doc *doc, const struct dp_xdr_field_desc *field,
                                   const uint8_t *data, size_t length)
{
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    size_t count = 0U;
    if (array == NULL) {
        return NULL;
    }
    while (length != 0U) {
        if (++count > field->max_len || length < 2U) {
            return NULL;
        }
        uint16_t n = (uint16_t)read_le(data, 2U);
        data += 2U;
        length -= 2U;
        if (field->type == DP_XDR_TYPE_LIST_U16) {
            if (!yyjson_mut_arr_add_uint(doc, array, n)) {
                return NULL;
            }
        } else {
            if (n > length || !yyjson_mut_arr_add_strn(doc, array, (const char *)data, n)) {
                return NULL;
            }
            data += n;
            length -= n;
        }
    }
    return array;
}

static yyjson_mut_val *encode_field(yyjson_mut_doc *doc, const struct dp_xdr_field_desc *field,
                                    const struct dp_event_tlv *tlv)
{
    const uint8_t *data = tlv->value;
    const size_t length = tlv->length;
    char ip[INET6_ADDRSTRLEN];
    char mac[18];
    size_t width;

    switch (field->type) {
    case DP_XDR_TYPE_BOOL:
        return length == 1U && data[0] <= 1U ? yyjson_mut_bool(doc, data[0] != 0U) : NULL;
    case DP_XDR_TYPE_BYTES:
        return length <= field->max_len ? encode_base64(doc, data, length) : NULL;
    case DP_XDR_TYPE_ENUM:
    case DP_XDR_TYPE_STRING:
        return length <= field->max_len ? yyjson_mut_strn(doc, (const char *)data, length) : NULL;
    case DP_XDR_TYPE_IP:
        if ((length != 4U && length != 16U) ||
            inet_ntop(length == 4U ? AF_INET : AF_INET6, data, ip, sizeof(ip)) == NULL) {
            return NULL;
        }
        return yyjson_mut_strcpy(doc, ip);
    case DP_XDR_TYPE_MAC:
        if (length != 6U) {
            return NULL;
        }
        (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)data[0],
                       (unsigned)data[1], (unsigned)data[2], (unsigned)data[3], (unsigned)data[4],
                       (unsigned)data[5]);
        return yyjson_mut_strcpy(doc, mac);
    case DP_XDR_TYPE_LIST_STRING:
    case DP_XDR_TYPE_LIST_U16:
        return encode_list(doc, field, data, length);
    case DP_XDR_TYPE_F64:
    case DP_XDR_TYPE_I64: {
        if (length != 8U) {
            return NULL;
        }
        uint64_t bits = read_le(data, 8U);
        if (field->type == DP_XDR_TYPE_I64) {
            int64_t n;
            memcpy(&n, &bits, sizeof(n));
            return yyjson_mut_sint(doc, n);
        }
        double n;
        _Static_assert(sizeof(n) == sizeof(bits), "binary64 required");
        memcpy(&n, &bits, sizeof(n));
        return isfinite(n) ? yyjson_mut_real(doc, n) : NULL;
    }
    case DP_XDR_TYPE_TS_NS:
    case DP_XDR_TYPE_U64:
        width = 8U;
        break;
    case DP_XDR_TYPE_U32:
        width = 4U;
        break;
    case DP_XDR_TYPE_U16:
        width = 2U;
        break;
    case DP_XDR_TYPE_U8:
        width = 1U;
        break;
    default:
        return NULL;
    }
    return length == width ? yyjson_mut_uint(doc, read_le(data, width)) : NULL;
}

static bool add_defaults(yyjson_mut_doc *doc, yyjson_mut_val *root,
                         const struct record_desc *record, const bool *seen, uint64_t session_id)
{
    const struct dp_xdr_field_desc *fields = dp_xdr_session_fields;
    size_t type = RECORD_TYPE - DP_XDR_SESSION_FIELD_BASE;
    size_t version = DP_XDR_SESSION_FIELD_SCHEMA_VERSION - DP_XDR_SESSION_FIELD_BASE;
    size_t session = DP_XDR_SESSION_FIELD_SESSION_ID - DP_XDR_SESSION_FIELD_BASE;
    if (record != NULL && !seen[type] &&
        !yyjson_mut_obj_add_str(doc, root, fields[type].name, record->name)) {
        return false;
    }
    if (!seen[version] &&
        !yyjson_mut_obj_add_str(doc, root, fields[version].name, DP_XDR_SCHEMA_VERSION)) {
        return false;
    }
    if (!seen[session] && session_id != 0U) {
        char id[17];
        (void)snprintf(id, sizeof(id), "%016" PRIx64, session_id);
        return yyjson_mut_obj_add_strcpy(doc, root, fields[session].name, id);
    }
    return true;
}

static char *write_json(const struct dp_event_header *header, const struct record_desc *record,
                        const struct dp_event_tlv *tlvs, size_t count,
                        struct dp_output_json *result)
{
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (doc == NULL) {
        return NULL;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    bool seen[FIELD_COUNT_MAX] = {false};
    char *json = NULL;
    if (root == NULL) {
        goto done;
    }
    yyjson_mut_doc_set_root(doc, root);
    for (size_t i = 0; i < count; i++) {
        const size_t index = field_index(record, tlvs[i].field_id);
        if (index == FIELD_COUNT_MAX || seen[index] ||
            (tlvs[i].field_id == RECORD_TYPE &&
             (record == NULL || !same_string(&tlvs[i], record->name)))) {
            goto done;
        }
        const struct dp_xdr_field_desc *field =
            &(record == NULL ? dp_xdr_session_fields : record->fields)[index];
        yyjson_mut_val *value = encode_field(doc, field, &tlvs[i]);
        if (value == NULL || !yyjson_mut_obj_add_val(doc, root, field->name, value)) {
            goto done;
        }
        if (tlvs[i].field_id == DP_XDR_SESSION_FIELD_TS) {
            result->ts_ns = yyjson_mut_get_uint(value);
        }
        seen[index] = true;
    }
    if (add_defaults(doc, root, record, seen, header->session_id)) {
        json = yyjson_mut_write(doc, 0U, &result->length);
    }
done:
    yyjson_mut_doc_free(doc);
    return json;
}

bool dp_output_serialize(const uint8_t *data, size_t length, struct dp_output_json *result)
{
    struct dp_event_header header;
    struct dp_event_tlv tlvs[DP_EVENT_MAX_TLVS];
    size_t count;
    if (result == NULL) {
        return false;
    }
    *result = (struct dp_output_json){0};
    if (dp_event_header_decode(data, length, &header) != DP_EVENT_OK ||
        dp_event_tlvs_decode(data + DP_EVENT_HEADER_SIZE, length - DP_EVENT_HEADER_SIZE, tlvs,
                             DP_EVENT_MAX_TLVS, &count) != DP_EVENT_OK) {
        return false;
    }
    const struct record_desc *record = select_record(header.type, tlvs, count);
    if (record == NULL && header.type != DP_EVENT_STAT) {
        return false;
    }
    result->data = write_json(&header, record, tlvs, count, result);
    if (result->data == NULL) {
        *result = (struct dp_output_json){0};
        return false;
    }
    result->type = header.type;
    result->session_id = header.session_id;
    return true;
}

void dp_output_json_clear(struct dp_output_json *json)
{
    free(json->data);
    *json = (struct dp_output_json){0};
}

_Static_assert(sizeof(records) / sizeof(records[0]) == OUTPUT_ROWBINARY_TABLES, "table count");

const char *output_rowbinary_table(unsigned table)
{
    return table < OUTPUT_ROWBINARY_TABLES ? records[table].name : NULL;
}

static uint8_t *varuint(uint8_t *out, size_t value)
{
    while (value >= 128U) {
        *out++ = (uint8_t)(value | 128U);
        value >>= 7U;
    }
    *out++ = (uint8_t)value;
    return out;
}

static uint8_t *binary_string(uint8_t *out, const void *data, size_t length)
{
    out = varuint(out, length);
    if (data != NULL && length != 0U) {
        memcpy(out, data, length);
    }
    return out + length;
}

static uint8_t *binary_list(uint8_t *out, const uint8_t *data, size_t length)
{
    if (data == NULL) {
        return varuint(out, 0U);
    }
    size_t count = 0U;
    for (size_t offset = 0U; offset < length; count++) {
        if (length - offset < 2U) {
            return NULL;
        }
        const size_t used = 2U + read_le(data + offset, 2U);
        if (used > length - offset) {
            return NULL;
        }
        offset += used;
    }
    out = varuint(out, count);
    while (length != 0U) {
        const size_t item_length = read_le(data, 2U);
        out = binary_string(out, data + 2U, item_length);
        data += 2U + item_length;
        length -= 2U + item_length;
    }
    return out;
}

static uint8_t *binary_field(uint8_t *out, unsigned type, const uint8_t *data, size_t length)
{
    size_t width;
    switch (type) {
    case DP_XDR_TYPE_ENUM:
    case DP_XDR_TYPE_STRING:
    case DP_XDR_TYPE_BYTES:
        return binary_string(out, data, length);
    case DP_XDR_TYPE_LIST_STRING:
        return binary_list(out, data, length);
    case DP_XDR_TYPE_LIST_U16:
        if (length % 2U != 0U) {
            return NULL;
        }
        out = varuint(out, length / 2U);
        width = length;
        break;
    case DP_XDR_TYPE_MAC:
        if (data != NULL) {
            if (length != 6U) {
                return NULL;
            }
            char mac[18];
            (void)snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)data[0],
                           (unsigned)data[1], (unsigned)data[2], (unsigned)data[3],
                           (unsigned)data[4], (unsigned)data[5]);
            return binary_string(out, mac, sizeof(mac) - 1U);
        }
        return varuint(out, 0U);
    case DP_XDR_TYPE_IP:
        if (data != NULL && length == 4U) {
            memset(out, 0, 10U);
            out[10] = 255U;
            out[11] = 255U;
            memcpy(out + 12U, data, 4U);
            return out + 16U;
        }
        width = 16U;
        break;
    case DP_XDR_TYPE_BOOL:
    case DP_XDR_TYPE_U8:
        width = 1U;
        break;
    case DP_XDR_TYPE_U16:
        width = 2U;
        break;
    case DP_XDR_TYPE_U32:
        width = 4U;
        break;
    case DP_XDR_TYPE_TS_NS:
    case DP_XDR_TYPE_F64:
    case DP_XDR_TYPE_I64:
    case DP_XDR_TYPE_U64:
        width = 8U;
        break;
    default:
        return NULL;
    }
    if (data != NULL) {
        if (length != width) {
            return NULL;
        }
        memcpy(out, data, width);
    } else {
        memset(out, 0, width);
    }
    return out + width;
}

size_t output_rowbinary(const uint8_t *data, size_t length, uint8_t *row, unsigned *table)
{
    struct dp_event_header header;
    struct dp_event_tlv tlvs[DP_EVENT_MAX_TLVS];
    size_t count;
    if (dp_event_header_decode(data, length, &header) != DP_EVENT_OK ||
        dp_event_tlvs_decode(data + DP_EVENT_HEADER_SIZE, length - DP_EVENT_HEADER_SIZE, tlvs,
                             DP_EVENT_MAX_TLVS, &count) != DP_EVENT_OK) {
        return 0U;
    }
    const struct record_desc *record = select_record(header.type, tlvs, count);
    if (record == NULL) {
        return 0U;
    }
    const struct dp_event_tlv *values[FIELD_COUNT_MAX] = {0};
    for (size_t i = 0U; i < count; i++) {
        const size_t index = field_index(record, tlvs[i].field_id);
        if (index >= record->count) {
            return 0U;
        }
        values[index] = &tlvs[i];
    }
    uint8_t *out = row;
    for (size_t i = 0U; i < record->count; i++) {
        const struct dp_xdr_field_desc *field = &record->fields[i];
        if (values[i] == NULL && i == RECORD_TYPE - DP_XDR_SESSION_FIELD_BASE) {
            out = binary_string(out, record->name, strlen(record->name));
        } else if (values[i] == NULL &&
                   i == DP_XDR_SESSION_FIELD_SCHEMA_VERSION - DP_XDR_SESSION_FIELD_BASE) {
            out = binary_string(out, DP_XDR_SCHEMA_VERSION, sizeof(DP_XDR_SCHEMA_VERSION) - 1U);
        } else if (values[i] == NULL && header.session_id != 0U &&
                   i == DP_XDR_SESSION_FIELD_SESSION_ID - DP_XDR_SESSION_FIELD_BASE) {
            char id[17];
            (void)snprintf(id, sizeof(id), "%016" PRIx64, header.session_id);
            out = binary_string(out, id, sizeof(id) - 1U);
        } else {
            out = binary_field(out, field->type, values[i] == NULL ? NULL : values[i]->value,
                               values[i] == NULL ? 0U : values[i]->length);
            if (out == NULL) {
                return 0U;
            }
        }
    }
    *table = (unsigned)(record - records);
    return (size_t)(out - row);
}

static uint8_t *prepared_string(uint8_t *out, size_t room, yyjson_val *value)
{
    const size_t length = yyjson_get_len(value);
    return yyjson_is_str(value) && room >= 10U && length <= room - 10U
               ? binary_string(out, yyjson_get_str(value), length)
               : NULL;
}

static uint8_t *prepared_bytes(uint8_t *out, size_t room, yyjson_val *value)
{
    const char *text = yyjson_get_str(value);
    const size_t length = yyjson_get_len(value);
    if (text == NULL || length % 4U != 0U || room < 10U) {
        return NULL;
    }
    size_t size = length / 4U * 3U;
    if (length != 0U && text[length - 1U] == '=') {
        size -= text[length - 2U] == '=' ? 2U : 1U;
    }
    if (size > room - 10U) {
        return NULL;
    }
    out = varuint(out, size);
    uint32_t bits = 0U;
    size_t chars = (size * 8U + 5U) / 6U;
    unsigned pending = 0U;
    for (size_t i = 0U; i < chars; i++) {
        const char *digit = text[i] == '\0' ? NULL : strchr(base64_chars, text[i]);
        if (digit == NULL) {
            return NULL;
        }
        bits = (bits << 6U) | (uint32_t)(digit - base64_chars);
        pending += 6U;
        if (pending >= 8U) {
            pending -= 8U;
            *out++ = (uint8_t)(bits >> pending);
        }
    }
    return (bits & ((1U << pending) - 1U)) == 0U ? out : NULL;
}

static uint8_t *prepared_list(uint8_t *out, const uint8_t *end,
                              const struct dp_xdr_field_desc *field, yyjson_val *value)
{
    size_t count = yyjson_arr_size(value);
    if (!yyjson_is_arr(value) || count > field->max_len || (size_t)(end - out) < 10U) {
        return NULL;
    }
    out = varuint(out, count);
    size_t i, n;
    yyjson_val *item;
    yyjson_arr_foreach(value, i, n, item)
    {
        size_t room = (size_t)(end - out);
        if (field->type == DP_XDR_TYPE_LIST_STRING) {
            out = prepared_string(out, room, item);
            if (out == NULL) {
                return NULL;
            }
        } else {
            uint64_t number = yyjson_get_uint(item);
            if (room < 2U || !yyjson_is_uint(item) || number > UINT16_MAX) {
                return NULL;
            }
            *out++ = (uint8_t)number;
            *out++ = (uint8_t)(number >> 8U);
        }
    }
    return out;
}

static uint8_t *prepared_numeric(uint8_t *out, unsigned type, yyjson_val *value)
{
    uint64_t bits;
    unsigned width = 8U;
    switch (type) {
    case DP_XDR_TYPE_BOOL:
        if (!yyjson_is_bool(value)) {
            return NULL;
        }
        *out++ = (uint8_t)yyjson_get_bool(value);
        return out;
    case DP_XDR_TYPE_F64: {
        const double number = yyjson_get_num(value);
        if (!yyjson_is_num(value) || !isfinite(number)) {
            return NULL;
        }
        memcpy(&bits, &number, sizeof(bits));
        break;
    }
    case DP_XDR_TYPE_I64:
        if (!yyjson_is_int(value) ||
            (yyjson_is_uint(value) && yyjson_get_uint(value) > INT64_MAX)) {
            return NULL;
        }
        bits = (uint64_t)yyjson_get_sint(value);
        break;
    case DP_XDR_TYPE_U8:
    case DP_XDR_TYPE_U16:
    case DP_XDR_TYPE_U32:
    case DP_XDR_TYPE_TS_NS:
    case DP_XDR_TYPE_U64:
        if (!yyjson_is_uint(value)) {
            return NULL;
        }
        bits = yyjson_get_uint(value);
        width = type == DP_XDR_TYPE_U8    ? 1U
                : type == DP_XDR_TYPE_U16 ? 2U
                : type == DP_XDR_TYPE_U32 ? 4U
                                          : 8U;
        if (width < 8U && (bits >> (8U * width)) != 0U) {
            return NULL;
        }
        break;
    default:
        return NULL;
    }
    for (unsigned i = 0U; i < width; i++) {
        *out++ = (uint8_t)(bits >> (8U * i));
    }
    return out;
}

static uint8_t *prepared_field(uint8_t *out, const uint8_t *end,
                               const struct dp_xdr_field_desc *field, yyjson_val *value)
{
    const size_t room = (size_t)(end - out);
    if (room < 16U) {
        return NULL;
    }
    if (value == NULL) {
        return binary_field(out, field->type, NULL, 0U);
    }
    switch (field->type) {
    case DP_XDR_TYPE_STRING:
    case DP_XDR_TYPE_ENUM:
    case DP_XDR_TYPE_MAC:
        return prepared_string(out, room, value);
    case DP_XDR_TYPE_BYTES:
        return prepared_bytes(out, room, value);
    case DP_XDR_TYPE_LIST_STRING:
    case DP_XDR_TYPE_LIST_U16:
        return prepared_list(out, end, field, value);
    case DP_XDR_TYPE_IP: {
        const char *text = yyjson_get_str(value);
        uint8_t addr[16];
        if (text == NULL || yyjson_get_len(value) != strlen(text)) {
            return NULL;
        }
        if (inet_pton(AF_INET, text, addr) == 1) {
            return binary_field(out, field->type, addr, 4U);
        }
        return inet_pton(AF_INET6, text, addr) == 1 ? binary_field(out, field->type, addr, 16U)
                                                    : NULL;
    }
    default:
        return prepared_numeric(out, field->type, value);
    }
}

size_t output_rowbinary_prepared(const char *data, size_t length, uint16_t type, uint8_t *row,
                                 unsigned *table)
{
    if (data == NULL || length == 0U || length > PREPARED_JSON_MAX) {
        return 0U;
    }
    yyjson_doc *doc = yyjson_read(data, length, 0U);
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *kind = yyjson_obj_get(root, "record_type");
    const char *name = yyjson_get_str(kind);
    size_t size = 0U;
    if (name != NULL && yyjson_get_len(kind) <= UINT16_MAX) {
        const struct dp_event_tlv tlv = {RECORD_TYPE, (uint16_t)yyjson_get_len(kind),
                                         (const uint8_t *)name};
        const struct record_desc *record = select_record(type, &tlv, 1U);
        if (record != NULL && same_string(&tlv, record->name)) {
            uint8_t *out = row;
            for (size_t i = 0U; i < record->count && out != NULL; i++) {
                const struct dp_xdr_field_desc *field = &record->fields[i];
                out = prepared_field(out, row + OUTPUT_ROWBINARY_MAX, field,
                                     yyjson_obj_get(root, field->name));
            }
            if (out != NULL) {
                *table = (unsigned)(record - records);
                size = (size_t)(out - row);
            }
        }
    }
    yyjson_doc_free(doc);
    return size;
}
