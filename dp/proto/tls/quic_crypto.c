/* author : devin_ai */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/aes.h>
#include <openssl/modes.h>
#include <openssl/sha.h>
#include <stdlib.h>

#include "quic_internal.h"

/* Worker 独占解密工作区 / Worker-owned decryption workspace. */
struct quic_worker {
    GCM128_CONTEXT *gcm;
    AES_KEY aes;
    uint8_t plain[QUIC_DATAGRAM_MAX];
};

static void aes_block(const unsigned char in[16], unsigned char out[16], const void *key)
{
    AES_encrypt(in, out, key);
}

struct quic_worker *quic_worker_create(void)
{
    struct quic_worker *worker = malloc(sizeof(*worker));
    if (worker) {
        const uint8_t zero[16] = {0};
        (void)AES_set_encrypt_key(zero, 128, &worker->aes);
        worker->gcm = CRYPTO_gcm128_new(&worker->aes, aes_block);
        if (!worker->gcm) {
            free(worker);
            return NULL;
        }
    }
    return worker;
}

void quic_worker_destroy(struct quic_worker *worker)
{
    if (worker) {
        CRYPTO_gcm128_release(worker->gcm);
        free(worker);
    }
}

static void hmac256(const uint8_t *key, size_t key_len, struct tls_bytes in,
                    uint8_t out[SHA256_DIGEST_LENGTH])
{
    uint8_t pad[SHA256_CBLOCK];
    SHA256_CTX ctx;
    memset(pad, 0x36, sizeof(pad));
    for (size_t i = 0; i < key_len; ++i) {
        pad[i] ^= key[i];
    }
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, pad, sizeof(pad));
    SHA256_Update(&ctx, in.p, in.n);
    SHA256_Final(out, &ctx);
    for (size_t i = 0; i < sizeof(pad); ++i) {
        pad[i] ^= 0x36 ^ 0x5c;
    }
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, pad, sizeof(pad));
    SHA256_Update(&ctx, out, SHA256_DIGEST_LENGTH);
    SHA256_Final(out, &ctx);
}

static void expand_label(const uint8_t secret[32], const char *label, uint8_t *out, uint8_t len)
{
    static const char prefix[] = "tls13 ";
    const size_t n = sizeof(prefix) - 1 + strlen(label);
    uint8_t info[3 + 15 + 2] = {0, len, (uint8_t)n};
    uint8_t block[SHA256_DIGEST_LENGTH];
    memcpy(info + 3, prefix, sizeof(prefix) - 1);
    memcpy(info + 3 + sizeof(prefix) - 1, label, strlen(label));
    info[3 + n + 1] = 1;
    hmac256(secret, SHA256_DIGEST_LENGTH, (struct tls_bytes){info, 3 + n + 2}, block);
    memcpy(out, block, len);
}

void quic_initial_keys(struct tls_bytes dcid, struct quic_keys keys[2])
{
    static const uint8_t salt[] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                   0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
    uint8_t initial[32], secret[32];
    hmac256(salt, sizeof(salt), dcid, initial);
    for (unsigned i = 0; i < 2; ++i) {
        expand_label(initial, i == PKT_DIR_C2S ? "client in" : "server in", secret, sizeof(secret));
        expand_label(secret, "quic key", keys[i].key, sizeof(keys[i].key));
        expand_label(secret, "quic iv", keys[i].iv, sizeof(keys[i].iv));
        expand_label(secret, "quic hp", keys[i].hp, sizeof(keys[i].hp));
    }
}

static uint64_t packet_number(uint32_t truncated, size_t width, uint64_t expected)
{
    const uint64_t window = UINT64_C(1) << (width * 8);
    const uint64_t half = window / 2;
    uint64_t candidate = (expected & ~(window - 1)) | truncated;
    if (candidate + half <= expected && candidate <= QUIC_PN_MAX - window) {
        return candidate + window;
    }
    if (candidate > expected + half && candidate >= window) {
        return candidate - window;
    }
    return candidate;
}

bool quic_open(struct quic_worker *worker, const struct quic_keys *keys, struct tls_bytes packet,
               size_t pn_offset, uint64_t expected, uint64_t *pn, struct tls_bytes *plain)
{
    if (!pn_offset || pn_offset > packet.n || packet.n - pn_offset < 4 + QUIC_TAG_LEN ||
        packet.n > sizeof(worker->plain)) {
        return false;
    }
    uint8_t mask[16], pn_bytes[4], nonce[12];
    (void)AES_set_encrypt_key(keys->hp, 128, &worker->aes);
    AES_encrypt(packet.p + pn_offset + 4, mask, &worker->aes);
    uint8_t first = packet.p[0] ^ (mask[0] & 0x0fU);
    size_t width = (first & 3U) + 1U;
    for (size_t i = 0; i < width; ++i) {
        pn_bytes[i] = packet.p[pn_offset + i] ^ mask[i + 1];
    }
    *pn = packet_number(tls_be(pn_bytes, width), width, expected);
    if (*pn > QUIC_PN_MAX) {
        return false;
    }
    memcpy(nonce, keys->iv, sizeof(nonce));
    for (size_t i = 0; i < 8; ++i) {
        nonce[sizeof(nonce) - 1 - i] ^= (uint8_t)(*pn >> (8 * i));
    }

    (void)AES_set_encrypt_key(keys->key, 128, &worker->aes);
    CRYPTO_gcm128_init(worker->gcm, &worker->aes, aes_block);
    CRYPTO_gcm128_setiv(worker->gcm, nonce, sizeof(nonce));
    const size_t header = pn_offset + width;
    const size_t n = packet.n - header - QUIC_TAG_LEN;
    if (CRYPTO_gcm128_aad(worker->gcm, &first, 1) ||
        CRYPTO_gcm128_aad(worker->gcm, packet.p + 1, pn_offset - 1) ||
        CRYPTO_gcm128_aad(worker->gcm, pn_bytes, width) ||
        CRYPTO_gcm128_decrypt(worker->gcm, packet.p + header, worker->plain, n) ||
        CRYPTO_gcm128_finish(worker->gcm, packet.p + header + n, QUIC_TAG_LEN) || (first & 0x0cU)) {
        return false;
    }
    *plain = (struct tls_bytes){worker->plain, n};
    return true;
}
