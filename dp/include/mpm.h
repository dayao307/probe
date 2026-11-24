#ifndef PROBE_MPM_H
#define PROBE_MPM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MPM_MAX_PATTERNS 256U
#define MPM_MAX_PATTERN_BYTES 4096U
#define MPM_MAX_VECTORS 32U
#define MPM_MAX_SCAN_BYTES (1024U * 1024U)

#define MPM_PATTERN_CASELESS (1U << 0)

enum mpm_mode {
    MPM_MODE_BLOCK = 0,
    MPM_MODE_STREAM,
    MPM_MODE_VECTORED,
};

enum mpm_status {
    MPM_OK = 0,
    MPM_ERR_ARGUMENT,
    MPM_ERR_LIMIT,
    MPM_ERR_UNAVAILABLE,
    MPM_ERR_COMPILE,
    MPM_ERR_SCAN,
};

struct mpm_pattern {
    const char *expression;
    uint32_t id;
    uint32_t flags;
};

struct mpm_ctx {
    void *database;
    void *scratch;
    void *stream;
    enum mpm_mode mode;
    bool ready;
};

bool mpm_available(void);
void mpm_ctx_init(struct mpm_ctx *ctx);
enum mpm_status mpm_compile(struct mpm_ctx *ctx, const struct mpm_pattern *patterns,
                            size_t pattern_count, enum mpm_mode mode);
void mpm_destroy(struct mpm_ctx *ctx);
enum mpm_status mpm_scan_block(struct mpm_ctx *ctx, const uint8_t *data, size_t length,
                               uint32_t *match_count);
enum mpm_status mpm_stream_open(struct mpm_ctx *ctx);
enum mpm_status mpm_scan_stream(struct mpm_ctx *ctx, const uint8_t *data, size_t length,
                                uint32_t *match_count);
enum mpm_status mpm_stream_close(struct mpm_ctx *ctx, uint32_t *match_count);
enum mpm_status mpm_scan_vectored(struct mpm_ctx *ctx, const uint8_t *const *vectors,
                                  const size_t *lengths, size_t vector_count,
                                  uint32_t *match_count);

#endif
