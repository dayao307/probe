/* 流式摘要计算，仅在消费线程中执行。author : devin_ai */

#include "file_internal.h"

#include <openssl/evp.h>

static bool digest(EVP_MD_CTX *ctx, const EVP_MD *method, const uint8_t *data, uint32_t len,
                   unsigned expected, char *hex)
{
    uint8_t raw[EVP_MAX_MD_SIZE];
    unsigned n = 0U;
    if (EVP_DigestInit_ex(ctx, method, NULL) != 1) {
        return false;
    }
    for (uint32_t at = 0U; at < len;) {
        const uint32_t step = len - at < 65536U ? len - at : 65536U;
        if (EVP_DigestUpdate(ctx, data + at, step) != 1) {
            return false;
        }
        at += step;
    }
    if (EVP_DigestFinal_ex(ctx, raw, &n) != 1 || n != expected) {
        return false;
    }
    static const char alphabet[] = "0123456789abcdef";
    for (unsigned i = 0U; i < n; ++i) {
        hex[2U * i] = alphabet[raw[i] >> 4U];
        hex[2U * i + 1U] = alphabet[raw[i] & 15U];
    }
    hex[2U * n] = '\0';
    return true;
}

bool file_hash(const uint8_t *data, uint32_t len, struct file_result *result)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const bool ok = ctx != NULL && digest(ctx, EVP_md5(), data, len, 16U, result->md5) &&
                    digest(ctx, EVP_sha1(), data, len, 20U, result->sha1) &&
                    digest(ctx, EVP_sha256(), data, len, 32U, result->sha256);
    EVP_MD_CTX_free(ctx);
    return ok;
}
