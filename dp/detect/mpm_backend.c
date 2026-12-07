/* author : devin_ai */

#include "mpm_internal.h"

#include <stdio.h>
#include <string.h>

static void parse_hs_version(const char *ver, uint16_t *major, uint16_t *minor, uint16_t *patch)
{
    uint32_t parts[3] = {0U, 0U, 0U};
    size_t part = 0U;
    size_t i = 0U;

    *major = 0U;
    *minor = 0U;
    *patch = 0U;
    if (ver == NULL) {
        return;
    }
    /* 解析形如 "5.4.0 2021-01-13" 的前三段主/次/补丁版本号 */
    while (ver[i] != '\0' && i < 64U && part < 3U) {
        if (ver[i] >= '0' && ver[i] <= '9') {
            uint32_t digit = (uint32_t)(ver[i] - '0');
            if (parts[part] <= (UINT16_MAX - digit) / 10U) {
                parts[part] = parts[part] * 10U + digit;
            }
        } else if (ver[i] == '.') {
            part++;
        } else {
            break;
        }
        i++;
    }
    *major = (uint16_t)parts[0];
    *minor = (uint16_t)parts[1];
    *patch = (uint16_t)parts[2];
}

void mpm_backend_get_info(struct mpm_backend_info *info)
{
    if (info == NULL) {
        return;
    }
    memset(info, 0, sizeof(*info));

#if defined(__x86_64__) || defined(_M_X64)
    info->arch = MPM_ARCH_X86_64;
    info->arch_name = "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    info->arch = MPM_ARCH_AARCH64;
    info->arch_name = "aarch64";
#else
    info->arch = MPM_ARCH_UNKNOWN;
    info->arch_name = "unknown";
#endif

#if defined(MPM_HAVE_LIBHS)
    info->available = true;
    info->hs_version = hs_version();
    parse_hs_version(info->hs_version, &info->ver_major, &info->ver_minor, &info->ver_patch);
#if defined(MPM_USE_VECTORSCAN)
    info->backend = MPM_BACKEND_VECTORSCAN;
    info->backend_name = "vectorscan";
#elif defined(MPM_USE_HYPERSCAN)
    info->backend = MPM_BACKEND_HYPERSCAN;
    info->backend_name = "hyperscan";
#else
    /* 未经 Meson 指定（如 cgo 构建）：ARM 必为 Vectorscan，x86 按 5.4.11 版本线推断 */
#if defined(__aarch64__)
    info->backend = MPM_BACKEND_VECTORSCAN;
#else
    info->backend = (info->ver_major > 5U || (info->ver_major == 5U && info->ver_minor > 4U) ||
                     (info->ver_major == 5U && info->ver_minor == 4U && info->ver_patch >= 11U))
                        ? MPM_BACKEND_VECTORSCAN
                        : MPM_BACKEND_HYPERSCAN;
#endif
    info->backend_name = info->backend == MPM_BACKEND_VECTORSCAN ? "vectorscan" : "hyperscan";
#endif
#else
    info->available = false;
    info->backend = MPM_BACKEND_NONE;
    info->backend_name = "none";
    info->hs_version = "unavailable";
    (void)parse_hs_version;
#endif
}

void mpm_set_error(struct mpm_compile_error *err, uint16_t buffer_id, int32_t pattern_index,
                   const char *msg)
{
    if (err == NULL) {
        return;
    }
    err->buffer_id = buffer_id;
    err->pattern_index = pattern_index;
    if (msg == NULL) {
        err->message[0] = '\0';
        return;
    }
    (void)snprintf(err->message, sizeof(err->message), "%s", msg);
}

uint32_t mpm_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    size_t i;

    if (data == NULL) {
        return 0U;
    }
    for (i = 0U; i < len; i++) {
        uint32_t byte = data[i];
        uint32_t bit;

        crc ^= byte;
        for (bit = 0U; bit < 8U; bit++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}
