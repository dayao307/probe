/* 扫描进程内部协议。author : devin_ai */
#ifndef PROBE_YARA_INTERNAL_H
#define PROBE_YARA_INTERNAL_H

#include "yara_pool.h"

#define YARA_MAX_QUEUE 1024U
#define YARA_MAX_TIMEOUT 60U
#define YARA_MAX_URL 2048U
#define YARA_MAX_REPLY 4096U

struct yara_request {
    uint32_t size;
    char sha256[65];
};

struct yara_reply {
    uint8_t scanned, sandbox, final;
    char rule[YARA_RULE_NAME + 1U];
};

static inline bool yara_sha_valid(const char sha[65])
{
    for (size_t i = 0; i < 64U; ++i) {
        if (!((sha[i] >= '0' && sha[i] <= '9') || (sha[i] >= 'a' && sha[i] <= 'f'))) {
            return false;
        }
    }
    return sha[64] == '\0';
}

struct yara_http;
struct yara_http *yara_http_create(const char *url, unsigned timeout);
void yara_http_destroy(struct yara_http *);
enum yara_verdict yara_http_scan(const struct yara_http *, const struct yara_request *, int fd);
enum yara_verdict yara_http_parse(const char *, size_t);

#endif
