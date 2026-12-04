/* 文件魔数识别。 / File magic identification. author : devin_ai */

#include "file_restore.h"

#include <string.h>

static bool prefix(const uint8_t *p, size_t n, const char *sig, size_t count)
{
    return n >= count && memcmp(p, sig, count) == 0;
}

static uint32_t le(const uint8_t *p, unsigned bytes)
{
    uint32_t v = 0U;
    for (unsigned i = 0U; i < bytes; ++i) {
        v |= (uint32_t)p[i] << (i * 8U);
    }
    return v;
}

static bool part(const uint8_t *p, size_t n, const char *name)
{
    const size_t len = strlen(name);
    return n == len && memcmp(p, name, len) == 0;
}

static bool ooxml_directory(const uint8_t *p, size_t n, size_t pos, size_t end)
{
    bool types = false, document = false;
    for (unsigned i = 0U; i < 256U && pos < end; ++i) {
        if (end - pos < 46U || !prefix(p + pos, n - pos, "PK\x01\x02", 4U)) {
            return false;
        }
        const uint8_t *entry = p + pos;
        const uint32_t name_len = le(entry + 28U, 2U);
        const uint32_t tail = name_len + le(entry + 30U, 2U) + le(entry + 32U, 2U);
        if (tail > end - pos - 46U) {
            return false;
        }
        const uint8_t *name = entry + 46U;
        types |= part(name, name_len, "[Content_Types].xml");
        document |= part(name, name_len, "word/document.xml") ||
                    part(name, name_len, "xl/workbook.xml") ||
                    part(name, name_len, "ppt/presentation.xml");
        if (types && document) {
            return true;
        }
        pos += 46U + tail;
    }
    return false;
}

static bool ooxml(const uint8_t *p, size_t n)
{
    for (size_t tail = 22U; tail <= n && tail <= 65557U; ++tail) {
        const uint8_t *end = p + n - tail;
        if (prefix(end, tail, "PK\x05\x06", 4U) && le(end + 20U, 2U) == tail - 22U &&
            le(end + 4U, 4U) == 0U) {
            const uint32_t offset = le(end + 16U, 4U), len = le(end + 12U, 4U);
            return offset <= n - tail && len == n - tail - offset &&
                   ooxml_directory(p, n, offset, n - tail);
        }
    }
    return false;
}

enum file_magic file_restore_magic(const uint8_t *p, size_t n)
{
    if (p == NULL) {
        return FILE_UNKNOWN;
    }
    if (prefix(p, n, "MZ", 2U) && n >= 64U) {
        const uint32_t at =
            p[60] | (uint32_t)p[61] << 8U | (uint32_t)p[62] << 16U | (uint32_t)p[63] << 24U;
        if (at >= 64U && at <= n && prefix(p + at, n - at, "PE\0\0", 4U)) {
            return FILE_PE;
        }
    }
    if (prefix(p, n,
               "\x7f"
               "ELF",
               4U)) {
        return FILE_ELF;
    }
    if (prefix(p, n, "%PDF-", 5U)) {
        return FILE_PDF;
    }
    if (prefix(p, n, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8U)) {
        return FILE_OFFICE_OLE;
    }
    if (prefix(p, n, "PK\x03\x04", 4U) || prefix(p, n, "PK\x05\x06", 4U)) {
        return ooxml(p, n) ? FILE_OFFICE_OOXML : FILE_ZIP;
    }
    if (prefix(p, n, "\x1f\x8b\x08", 3U)) {
        return FILE_GZIP;
    }
    if (prefix(p, n, "7z\xbc\xaf\x27\x1c", 6U)) {
        return FILE_7ZIP;
    }
    if (prefix(p, n, "Rar!\x1a\x07\x00", 7U) || prefix(p, n, "Rar!\x1a\x07\x01\x00", 8U)) {
        return FILE_RAR;
    }
    if (prefix(p, n, "#!", 2U)) {
        return FILE_SCRIPT;
    }
    if (prefix(p, n, "\x89PNG\r\n\x1a\n", 8U)) {
        return FILE_PNG;
    }
    if (prefix(p, n, "\xff\xd8\xff", 3U)) {
        return FILE_JPEG;
    }
    return FILE_UNKNOWN;
}

const char *file_restore_magic_name(enum file_magic magic)
{
    static const char *const names[] = {"unknown", "pe",   "elf",         "pdf", "office-ole",
                                        "zip",     "gzip", "7zip",        "rar", "script",
                                        "png",     "jpeg", "office-ooxml"};
    return (unsigned)magic < FILE_MAGIC_COUNT ? names[magic] : names[FILE_UNKNOWN];
}
