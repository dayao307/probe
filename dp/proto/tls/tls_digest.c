#define OPENSSL_API_COMPAT 0x10100000L
#include <openssl/md5.h>
#include <openssl/sha.h>

#include "tls_internal.h"

void tls_md5_hex(const uint8_t *data, size_t len, char out[33])
{
    MD5_CTX ctx;
    uint8_t digest[MD5_DIGEST_LENGTH];
    MD5_Init(&ctx);
    MD5_Update(&ctx, data, len);
    MD5_Final(digest, &ctx);
    tls_hexstr(out, digest, sizeof(digest));
}

void tls_sha1_hex(const uint8_t *data, size_t len, char out[41])
{
    SHA_CTX ctx;
    uint8_t digest[SHA_DIGEST_LENGTH];
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, data, len);
    SHA1_Final(digest, &ctx);
    tls_hexstr(out, digest, sizeof(digest));
}

void tls_sha256_hex(const uint8_t *data, size_t len, char out[65])
{
    SHA256_CTX ctx;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data, len);
    SHA256_Final(digest, &ctx);
    tls_hexstr(out, digest, sizeof(digest));
}
