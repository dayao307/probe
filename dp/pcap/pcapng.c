/* PCAPNG 块编码与校验（按 IETF pcapng 草案自行实现，小端主机字节序）。
 * PCAPNG block encoding and validation, written from the IETF pcapng draft. */
#include <string.h>

#include "dp_pcap.h"

#define OPT_ENDOFOPT 0U
#define OPT_SHB_USERAPPL 4U
#define OPT_IF_NAME 2U
#define OPT_IF_TSRESOL 9U
#define NAME_MAX_BYTES 64U

static void put16(uint8_t *out, uint16_t value) { memcpy(out, &value, sizeof(value)); }

static void put32(uint8_t *out, uint32_t value) { memcpy(out, &value, sizeof(value)); }

static uint32_t get32(const uint8_t *in)
{
    uint32_t value;

    memcpy(&value, in, sizeof(value));
    return value;
}

static size_t pad4(size_t length) { return (length + 3U) & ~(size_t)3U; }

static size_t bounded_strlen(const char *text)
{
    size_t length = 0U;

    if (text == NULL) {
        return 0U;
    }
    while (length < NAME_MAX_BYTES && text[length] != '\0') {
        length++;
    }
    return length;
}

/* 写入一个选项，返回占用字节。 / Write one option, return bytes used. */
static size_t put_option(uint8_t *out, uint16_t code, const void *value, size_t length)
{
    size_t padded = pad4(length);

    put16(out, code);
    put16(out + 2, (uint16_t)length);
    if (length > 0U) {
        memcpy(out + 4, value, length);
    }
    if (padded > length) {
        memset(out + 4 + length, 0, padded - length);
    }
    return 4U + padded;
}

size_t dp_pcapng_shb(uint8_t *out, size_t capacity, const char *application)
{
    size_t app_len = bounded_strlen(application);
    size_t total = 28U + (app_len > 0U ? 4U + pad4(app_len) : 0U) + 4U;
    size_t pos = 24U;
    uint64_t section_length = UINT64_MAX;

    if (out == NULL || capacity < total) {
        return 0U;
    }
    put32(out, DP_PCAPNG_SHB_TYPE);
    put32(out + 4, (uint32_t)total);
    put32(out + 8, DP_PCAPNG_BYTE_ORDER_MAGIC);
    put16(out + 12, 1U);
    put16(out + 14, 0U);
    memcpy(out + 16, &section_length, sizeof(section_length));
    if (app_len > 0U) {
        pos += put_option(out + pos, OPT_SHB_USERAPPL, application, app_len);
    }
    pos += put_option(out + pos, OPT_ENDOFOPT, NULL, 0U);
    put32(out + pos, (uint32_t)total);
    return total;
}

size_t dp_pcapng_idb(uint8_t *out, size_t capacity, uint32_t snaplen, const char *name)
{
    size_t name_len = bounded_strlen(name);
    size_t total = 16U + (name_len > 0U ? 4U + pad4(name_len) : 0U) + 8U + 4U + 4U;
    size_t pos = 16U;
    uint8_t tsresol = 9U; /* 10^-9 秒 / nanoseconds */

    if (out == NULL || capacity < total) {
        return 0U;
    }
    put32(out, DP_PCAPNG_IDB_TYPE);
    put32(out + 4, (uint32_t)total);
    put16(out + 8, DP_PCAPNG_LINKTYPE_ETHERNET);
    put16(out + 10, 0U);
    put32(out + 12, snaplen);
    if (name_len > 0U) {
        pos += put_option(out + pos, OPT_IF_NAME, name, name_len);
    }
    pos += put_option(out + pos, OPT_IF_TSRESOL, &tsresol, 1U);
    pos += put_option(out + pos, OPT_ENDOFOPT, NULL, 0U);
    put32(out + pos, (uint32_t)total);
    return total;
}

size_t dp_pcapng_epb(uint8_t *out, size_t capacity, uint32_t interface_id, uint64_t ts_ns,
                     const uint8_t *data, uint32_t caplen, uint32_t orig_len)
{
    size_t total;
    size_t padded;

    if (out == NULL || caplen > DP_PCAP_MAX_SNAPLEN || caplen > orig_len) {
        return 0U;
    }
    padded = pad4(caplen);
    total = DP_PCAPNG_EPB_OVERHEAD + padded;
    if (capacity < total) {
        return 0U;
    }
    put32(out, DP_PCAPNG_EPB_TYPE);
    put32(out + 4, (uint32_t)total);
    put32(out + 8, interface_id);
    put32(out + 12, (uint32_t)(ts_ns >> 32));
    put32(out + 16, (uint32_t)ts_ns);
    put32(out + 20, caplen);
    put32(out + 24, orig_len);
    /* data 为空表示报文已就位（写线程零拷贝组装）。 / NULL data means bytes are in place. */
    if (data != NULL && caplen > 0U) {
        memmove(out + 28, data, caplen);
    }
    if (padded > caplen) {
        memset(out + 28 + caplen, 0, padded - caplen);
    }
    put32(out + total - 4U, (uint32_t)total);
    return total;
}

bool dp_pcapng_validate(const uint8_t *data, size_t length, struct dp_pcapng_summary *summary)
{
    struct dp_pcapng_summary result = {0};
    size_t pos = 0U;
    size_t max_blocks = length / 12U + 1U;
    bool in_section = false;

    if (data == NULL) {
        return false;
    }
    for (size_t block = 0U; block < max_blocks && pos < length; block++) {
        uint32_t type;
        uint32_t total;

        if (length - pos < 12U) {
            return false;
        }
        type = get32(data + pos);
        total = get32(data + pos + 4);
        if (total < 12U || (total % 4U) != 0U || total > length - pos ||
            get32(data + pos + total - 4U) != total) {
            return false;
        }
        if (type == DP_PCAPNG_SHB_TYPE) {
            if (total < 28U || get32(data + pos + 8) != DP_PCAPNG_BYTE_ORDER_MAGIC) {
                return false;
            }
            in_section = true;
            result.sections++;
            result.interfaces = 0U;
        } else if (!in_section) {
            return false;
        } else if (type == DP_PCAPNG_IDB_TYPE) {
            if (total < 20U) {
                return false;
            }
            result.interfaces++;
        } else if (type == DP_PCAPNG_EPB_TYPE) {
            uint32_t caplen;

            if (total < DP_PCAPNG_EPB_OVERHEAD || get32(data + pos + 8) >= result.interfaces) {
                return false;
            }
            caplen = get32(data + pos + 20);
            if (caplen > total - DP_PCAPNG_EPB_OVERHEAD || caplen > get32(data + pos + 24)) {
                return false;
            }
            result.packets++;
            result.bytes += caplen;
        }
        pos += total;
    }
    if (pos != length || result.sections == 0U) {
        return false;
    }
    if (summary != NULL) {
        *summary = result;
    }
    return true;
}
