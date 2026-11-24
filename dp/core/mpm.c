#include "mpm.h"

#include <string.h>

static bool valid_pattern(const struct mpm_pattern *pattern)
{
    size_t length = 0U;

    if (pattern == NULL || pattern->expression == NULL ||
        (pattern->flags & ~MPM_PATTERN_CASELESS) != 0U) {
        return false;
    }
    while (length <= MPM_MAX_PATTERN_BYTES && pattern->expression[length] != '\0') {
        length++;
    }
    return length > 0U && length <= MPM_MAX_PATTERN_BYTES;
}

#if defined(MPM_HAVE_LIBHS)
#include <hs/hs.h>

static int count_match(unsigned int id, unsigned long long from, unsigned long long to,
                       unsigned int flags, void *context)
{
    uint32_t *count = context;

    (void)id;
    (void)from;
    (void)to;
    (void)flags;
    if (*count < UINT32_MAX) {
        (*count)++;
    }
    return 0;
}

static hs_database_t *database_from(struct mpm_ctx *ctx) { return (hs_database_t *)ctx->database; }

static hs_scratch_t *scratch_from(struct mpm_ctx *ctx) { return (hs_scratch_t *)ctx->scratch; }

static enum mpm_status scan_result(hs_error_t result)
{
    return result == HS_SUCCESS ? MPM_OK : MPM_ERR_SCAN;
}
#endif

bool mpm_available(void)
{
#if defined(MPM_HAVE_LIBHS)
    return true;
#else
    return false;
#endif
}

void mpm_ctx_init(struct mpm_ctx *ctx)
{
    if (ctx != NULL) {
        memset(ctx, 0, sizeof(*ctx));
    }
}

enum mpm_status mpm_compile(struct mpm_ctx *ctx, const struct mpm_pattern *patterns,
                            size_t pattern_count, enum mpm_mode mode)
{
    if (ctx == NULL || patterns == NULL || pattern_count == 0U ||
        pattern_count > MPM_MAX_PATTERNS || mode < MPM_MODE_BLOCK || mode > MPM_MODE_VECTORED) {
        return MPM_ERR_ARGUMENT;
    }
    {
        size_t i;

        for (i = 0U; i < pattern_count; i++) {
            if (!valid_pattern(&patterns[i])) {
                return MPM_ERR_ARGUMENT;
            }
        }
    }
#if defined(MPM_HAVE_LIBHS)
    {
        const char *expressions[MPM_MAX_PATTERNS];
        unsigned int flags[MPM_MAX_PATTERNS];
        unsigned int ids[MPM_MAX_PATTERNS];
        unsigned int hs_mode;
        hs_database_t *database = NULL;
        hs_scratch_t *scratch = NULL;
        hs_compile_error_t *compile_error = NULL;
        size_t i;

        if (ctx->ready) {
            mpm_destroy(ctx);
        }
        for (i = 0U; i < pattern_count; i++) {
            expressions[i] = patterns[i].expression;
            flags[i] = (patterns[i].flags & MPM_PATTERN_CASELESS) != 0U ? HS_FLAG_CASELESS : 0U;
            ids[i] = patterns[i].id;
        }
        if (mode == MPM_MODE_BLOCK) {
            hs_mode = HS_MODE_BLOCK;
        } else if (mode == MPM_MODE_STREAM) {
            hs_mode = HS_MODE_STREAM;
        } else {
            hs_mode = HS_MODE_VECTORED;
        }
        if (hs_compile_multi(expressions, flags, ids, (unsigned int)pattern_count, hs_mode, NULL,
                             &database, &compile_error) != HS_SUCCESS) {
            if (compile_error != NULL) {
                hs_free_compile_error(compile_error);
            }
            return MPM_ERR_COMPILE;
        }
        if (compile_error != NULL) {
            hs_free_compile_error(compile_error);
        }
        if (hs_alloc_scratch(database, &scratch) != HS_SUCCESS) {
            hs_free_database(database);
            return MPM_ERR_COMPILE;
        }
        memset(ctx, 0, sizeof(*ctx));
        ctx->database = database;
        ctx->scratch = scratch;
        ctx->mode = mode;
        ctx->ready = true;
        return MPM_OK;
    }
#else
    (void)mode;
    return MPM_ERR_UNAVAILABLE;
#endif
}

void mpm_destroy(struct mpm_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
#if defined(MPM_HAVE_LIBHS)
    if (ctx->stream != NULL && ctx->scratch != NULL) {
        (void)hs_close_stream((hs_stream_t *)ctx->stream, scratch_from(ctx), NULL, NULL);
    }
    if (ctx->scratch != NULL) {
        hs_free_scratch(scratch_from(ctx));
    }
    if (ctx->database != NULL) {
        hs_free_database(database_from(ctx));
    }
#endif
    memset(ctx, 0, sizeof(*ctx));
}

enum mpm_status mpm_scan_block(struct mpm_ctx *ctx, const uint8_t *data, size_t length,
                               uint32_t *match_count)
{
    if (ctx == NULL || match_count == NULL || (data == NULL && length != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    *match_count = 0U;
    if (length > MPM_MAX_SCAN_BYTES) {
        return MPM_ERR_LIMIT;
    }
#if defined(MPM_HAVE_LIBHS)
    if (!ctx->ready || ctx->mode != MPM_MODE_BLOCK) {
        return MPM_ERR_ARGUMENT;
    }
    if (length == 0U) {
        data = (const uint8_t *)"";
    }
    return scan_result(hs_scan(database_from(ctx), (const char *)data, (unsigned int)length, 0U,
                               scratch_from(ctx), count_match, match_count));
#else
    (void)data;
    return MPM_ERR_UNAVAILABLE;
#endif
}

enum mpm_status mpm_stream_open(struct mpm_ctx *ctx)
{
    if (ctx == NULL) {
        return MPM_ERR_ARGUMENT;
    }
#if defined(MPM_HAVE_LIBHS)
    if (!ctx->ready || ctx->mode != MPM_MODE_STREAM || ctx->stream != NULL) {
        return MPM_ERR_ARGUMENT;
    }
    return hs_open_stream(database_from(ctx), 0U, (hs_stream_t **)&ctx->stream) == HS_SUCCESS
               ? MPM_OK
               : MPM_ERR_SCAN;
#else
    return MPM_ERR_UNAVAILABLE;
#endif
}

enum mpm_status mpm_scan_stream(struct mpm_ctx *ctx, const uint8_t *data, size_t length,
                                uint32_t *match_count)
{
    if (ctx == NULL || match_count == NULL || (data == NULL && length != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    *match_count = 0U;
    if (length > MPM_MAX_SCAN_BYTES) {
        return MPM_ERR_LIMIT;
    }
#if defined(MPM_HAVE_LIBHS)
    if (!ctx->ready || ctx->mode != MPM_MODE_STREAM || ctx->stream == NULL) {
        return MPM_ERR_ARGUMENT;
    }
    if (length == 0U) {
        data = (const uint8_t *)"";
    }
    return scan_result(hs_scan_stream((hs_stream_t *)ctx->stream, (const char *)data,
                                      (unsigned int)length, 0U, scratch_from(ctx), count_match,
                                      match_count));
#else
    (void)data;
    return MPM_ERR_UNAVAILABLE;
#endif
}

enum mpm_status mpm_stream_close(struct mpm_ctx *ctx, uint32_t *match_count)
{
    if (ctx == NULL || match_count == NULL) {
        return MPM_ERR_ARGUMENT;
    }
    *match_count = 0U;
#if defined(MPM_HAVE_LIBHS)
    hs_stream_t *stream;
    hs_error_t result;

    if (!ctx->ready || ctx->mode != MPM_MODE_STREAM || ctx->stream == NULL) {
        return MPM_ERR_ARGUMENT;
    }
    stream = (hs_stream_t *)ctx->stream;
    result = hs_close_stream(stream, scratch_from(ctx), count_match, match_count);
    ctx->stream = NULL;
    return scan_result(result);
#else
    return MPM_ERR_UNAVAILABLE;
#endif
}

enum mpm_status mpm_scan_vectored(struct mpm_ctx *ctx, const uint8_t *const *vectors,
                                  const size_t *lengths, size_t vector_count, uint32_t *match_count)
{
    if (ctx == NULL || match_count == NULL || (vectors == NULL && vector_count != 0U) ||
        (lengths == NULL && vector_count != 0U)) {
        return MPM_ERR_ARGUMENT;
    }
    *match_count = 0U;
    if (vector_count > MPM_MAX_VECTORS) {
        return MPM_ERR_LIMIT;
    }
#if defined(MPM_HAVE_LIBHS)
    {
        const char *data_vector[MPM_MAX_VECTORS];
        unsigned int length_vector[MPM_MAX_VECTORS];
        size_t total_length = 0U;
        size_t i;

        if (!ctx->ready || ctx->mode != MPM_MODE_VECTORED) {
            return MPM_ERR_ARGUMENT;
        }
        for (i = 0U; i < vector_count; i++) {
            if ((vectors[i] == NULL && lengths[i] != 0U) ||
                lengths[i] > MPM_MAX_SCAN_BYTES - total_length) {
                return vectors[i] == NULL && lengths[i] != 0U ? MPM_ERR_ARGUMENT : MPM_ERR_LIMIT;
            }
            total_length += lengths[i];
            data_vector[i] = lengths[i] == 0U ? "" : (const char *)vectors[i];
            length_vector[i] = (unsigned int)lengths[i];
        }
        return scan_result(hs_scan_vector(database_from(ctx), data_vector, length_vector,
                                          (unsigned int)vector_count, 0U, scratch_from(ctx),
                                          count_match, match_count));
    }
#else
    (void)vectors;
    (void)lengths;
    return MPM_ERR_UNAVAILABLE;
#endif
}
