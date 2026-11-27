#include "output.h"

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

struct record_desc {
    const char *name;
    const struct dp_xdr_field_desc *fields;
    const uint8_t *lookup;
    size_t lookup_size;
};

#define RECORD(id)                                                                                 \
    {                                                                                              \
        .name = #id, .fields = dp_xdr_##id##_fields, .lookup = id##_lookup,                        \
        .lookup_size = sizeof(id##_lookup)                                                         \
    }
static const struct record_desc records[] = {
    RECORD(session), RECORD(alert), RECORD(file), RECORD(http), RECORD(dns),
    RECORD(tls),     RECORD(quic),  RECORD(mail), RECORD(ftp),  RECORD(smb),
    RECORD(remote),  RECORD(db),    RECORD(auth), RECORD(dhcp), RECORD(basic),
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
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const size_t size = ((length + 2U) / 3U) * 4U;
    char *encoded = malloc(size + 1U);
    if (encoded == NULL) {
        return NULL;
    }
    for (size_t i = 0U, j = 0U; i < length; i += 3U, j += 4U) {
        const uint8_t a = data[i];
        const uint8_t b = i + 1U < length ? data[i + 1U] : 0U;
        const uint8_t c = i + 2U < length ? data[i + 2U] : 0U;
        encoded[j] = chars[a >> 2U];
        encoded[j + 1U] = chars[((a & 3U) << 4U) | (b >> 4U)];
        encoded[j + 2U] = i + 1U < length ? chars[((b & 15U) << 2U) | (c >> 6U)] : '=';
        encoded[j + 3U] = i + 2U < length ? chars[c & 63U] : '=';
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
