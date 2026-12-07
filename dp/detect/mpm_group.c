/* author : devin_ai */

#include "mpm_internal.h"

#include <stdlib.h>
#include <string.h>

static bool mode_valid(enum mpm_mode mode)
{
    return mode == MPM_MODE_BLOCK || mode == MPM_MODE_STREAM || mode == MPM_MODE_VECTORED;
}

static bool pattern_spec_valid(const struct mpm_pattern_spec *spec)
{
    if (spec == NULL || spec->bytes == NULL || spec->length == 0U ||
        spec->length > MPM_GROUP_MAX_PATTERN_LEN) {
        return false;
    }
    if (spec->buffer_id >= MPM_GROUP_MAX_BUFFERS) {
        return false;
    }
    if ((spec->flags & ~MPM_PAT_F_VALID_MASK) != 0U) {
        return false;
    }
    /* 正则表达式不允许包含内部 NUL 字节 */
    if ((spec->flags & MPM_PAT_F_REGEX) != 0U && memchr(spec->bytes, '\0', spec->length) != NULL) {
        return false;
    }
    return true;
}

#if defined(MPM_HAVE_LIBHS)
static unsigned int to_hs_flags(uint16_t flags, bool literal_api)
{
    unsigned int out = 0U;

    if ((flags & MPM_PAT_F_CASELESS) != 0U) {
        out |= HS_FLAG_CASELESS;
    }
    if ((flags & MPM_PAT_F_SINGLEMATCH) != 0U) {
        out |= HS_FLAG_SINGLEMATCH;
    }
    if ((flags & MPM_PAT_F_SOM_LEFTMOST) != 0U) {
        out |= HS_FLAG_SOM_LEFTMOST;
    }
    if (!literal_api) {
        if ((flags & MPM_PAT_F_DOTALL) != 0U) {
            out |= HS_FLAG_DOTALL;
        }
        if ((flags & MPM_PAT_F_MULTILINE) != 0U) {
            out |= HS_FLAG_MULTILINE;
        }
    }
    return out;
}

static unsigned int to_hs_mode(enum mpm_mode mode, bool has_som)
{
    unsigned int hs_mode;

    if (mode == MPM_MODE_STREAM) {
        hs_mode = HS_MODE_STREAM;
        if (has_som) {
            hs_mode |= HS_MODE_SOM_HORIZON_MEDIUM;
        }
    } else if (mode == MPM_MODE_VECTORED) {
        hs_mode = HS_MODE_VECTORED;
    } else {
        hs_mode = HS_MODE_BLOCK;
    }
    return hs_mode;
}

/* 将任意二进制字面量编码为正则 \xHH 形式，用于与正则模式混合编译 */
static char *escape_literal_to_regex(const uint8_t *bytes, uint32_t length)
{
    static const char hex[] = "0123456789abcdef";
    size_t alloc_len;
    char *out;
    size_t pos = 0U;
    uint32_t i;

    if (length > MPM_GROUP_MAX_PATTERN_LEN) {
        return NULL;
    }
    alloc_len = (size_t)length * 4U + 1U;
    out = malloc(alloc_len);
    if (out == NULL) {
        return NULL;
    }
    for (i = 0U; i < length; i++) {
        uint8_t b = bytes[i];
        if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
            b == '_' || b == '-' || b == '/' || b == ':' || b == '=') {
            out[pos++] = (char)b;
        } else {
            out[pos++] = '\\';
            out[pos++] = 'x';
            out[pos++] = hex[(b >> 4U) & 0x0FU];
            out[pos++] = hex[b & 0x0FU];
        }
    }
    out[pos] = '\0';
    return out;
}

static enum mpm_status compile_single_buffer(uint16_t buffer_id,
                                             const struct mpm_pattern_spec *const *items,
                                             size_t item_count, enum mpm_mode mode,
                                             struct mpm_buffer_slot *slot,
                                             struct mpm_compile_error *err)
{
    bool has_regex = false;
    bool has_som = false;
    size_t i;
    hs_database_t *db = NULL;
    hs_compile_error_t *hs_err = NULL;
    hs_error_t rc;
    size_t db_bytes = 0U;
    size_t literal_bytes = 0U;

    for (i = 0U; i < item_count; i++) {
        if ((items[i]->flags & MPM_PAT_F_REGEX) != 0U) {
            has_regex = true;
        } else {
            literal_bytes += (size_t)items[i]->length + 1U;
        }
        if ((items[i]->flags & MPM_PAT_F_SOM_LEFTMOST) != 0U) {
            has_som = true;
        }
    }

    if (!has_regex) {
        /* 旧版 libhs 用 C 字符串检查长度，实际编译仍以显式长度为准。 */
        const char **exprs = calloc(item_count, sizeof(*exprs));
        unsigned int *flags = calloc(item_count, sizeof(*flags));
        unsigned int *ids = calloc(item_count, sizeof(*ids));
        size_t *lens = calloc(item_count, sizeof(*lens));
        char *literals = malloc(literal_bytes);

        if (exprs == NULL || flags == NULL || ids == NULL || lens == NULL || literals == NULL) {
            free(exprs);
            free(flags);
            free(ids);
            free(lens);
            free(literals);
            mpm_set_error(err, buffer_id, -1, "out of memory preparing literal compile arrays");
            return MPM_ERR_COMPILE;
        }
        char *literal = literals;
        for (i = 0U; i < item_count; i++) {
            lens[i] = items[i]->length;
            memcpy(literal, items[i]->bytes, lens[i]);
            literal[lens[i]] = '\0';
            exprs[i] = literal;
            literal += lens[i] + 1U;
            flags[i] = to_hs_flags(items[i]->flags, true);
            ids[i] = items[i]->id;
        }
        rc = hs_compile_lit_multi(exprs, flags, ids, lens, (unsigned int)item_count,
                                  to_hs_mode(mode, has_som), NULL, &db, &hs_err);
        free(exprs);
        free(flags);
        free(ids);
        free(lens);
        free(literals);
    } else {
        /* 混合正则路径：字面量转义为 \xHH，正则复制为 NUL 终止串后统一编译 */
        char **owned = calloc(item_count, sizeof(*owned));
        const char **exprs = calloc(item_count, sizeof(*exprs));
        unsigned int *flags = calloc(item_count, sizeof(*flags));
        unsigned int *ids = calloc(item_count, sizeof(*ids));
        bool alloc_ok = (owned != NULL && exprs != NULL && flags != NULL && ids != NULL);

        if (alloc_ok) {
            for (i = 0U; i < item_count; i++) {
                if ((items[i]->flags & MPM_PAT_F_REGEX) != 0U) {
                    owned[i] = malloc((size_t)items[i]->length + 1U);
                    if (owned[i] == NULL) {
                        alloc_ok = false;
                        break;
                    }
                    memcpy(owned[i], items[i]->bytes, items[i]->length);
                    owned[i][items[i]->length] = '\0';
                } else {
                    owned[i] = escape_literal_to_regex(items[i]->bytes, items[i]->length);
                    if (owned[i] == NULL) {
                        alloc_ok = false;
                        break;
                    }
                }
                exprs[i] = owned[i];
                flags[i] = to_hs_flags(items[i]->flags, false);
                ids[i] = items[i]->id;
            }
        }
        if (!alloc_ok) {
            if (owned != NULL) {
                for (i = 0U; i < item_count; i++) {
                    free(owned[i]);
                }
            }
            free(owned);
            free(exprs);
            free(flags);
            free(ids);
            mpm_set_error(err, buffer_id, -1, "out of memory preparing regex compile arrays");
            return MPM_ERR_COMPILE;
        }
        rc = hs_compile_multi(exprs, flags, ids, (unsigned int)item_count,
                              to_hs_mode(mode, has_som), NULL, &db, &hs_err);
        for (i = 0U; i < item_count; i++) {
            free(owned[i]);
        }
        free(owned);
        free(exprs);
        free(flags);
        free(ids);
    }

    if (rc != HS_SUCCESS) {
        mpm_set_error(err, buffer_id, hs_err != NULL ? hs_err->expression : -1,
                      hs_err != NULL && hs_err->message != NULL ? hs_err->message
                                                                : "libhs compile failed");
        if (hs_err != NULL) {
            hs_free_compile_error(hs_err);
        }
        return MPM_ERR_COMPILE;
    }
    if (hs_err != NULL) {
        hs_free_compile_error(hs_err);
    }
    if (hs_database_size(db, &db_bytes) != HS_SUCCESS) {
        hs_free_database(db);
        mpm_set_error(err, buffer_id, -1, "failed to query compiled database size");
        return MPM_ERR_COMPILE;
    }

    slot->db = db;
    slot->db_bytes = db_bytes;
    slot->pattern_count = (uint32_t)item_count;
    slot->buffer_id = buffer_id;
    slot->mode = (uint8_t)mode;
    slot->present = true;
    return MPM_OK;
}
#endif

enum mpm_status mpm_group_compile_ex(const struct mpm_pattern_spec *patterns, size_t count,
                                     const uint8_t *buffer_modes, size_t buffer_modes_len,
                                     enum mpm_mode default_mode, struct mpm_group_db **out_db,
                                     struct mpm_compile_error *err)
{
    size_t counts[MPM_GROUP_MAX_BUFFERS];
    size_t i;

    if (out_db != NULL) {
        *out_db = NULL;
    }
    if (out_db == NULL || patterns == NULL || count == 0U || !mode_valid(default_mode)) {
        mpm_set_error(err, 0U, -1, "invalid arguments to mpm_group_compile_ex");
        return MPM_ERR_ARGUMENT;
    }
    if (buffer_modes == NULL && buffer_modes_len != 0U) {
        mpm_set_error(err, 0U, -1, "buffer_modes is NULL with non-zero length");
        return MPM_ERR_ARGUMENT;
    }
    if (count > MPM_GROUP_MAX_PATTERNS) {
        mpm_set_error(err, 0U, -1, "pattern count exceeds MPM_GROUP_MAX_PATTERNS");
        return MPM_ERR_LIMIT;
    }

    memset(counts, 0, sizeof(counts));
    for (i = 0U; i < count; i++) {
        if (!pattern_spec_valid(&patterns[i])) {
            mpm_set_error(err, patterns[i].buffer_id, (int32_t)i, "invalid pattern specification");
            return MPM_ERR_ARGUMENT;
        }
        counts[patterns[i].buffer_id]++;
    }
    for (i = 0U; i < buffer_modes_len && i < MPM_GROUP_MAX_BUFFERS; i++) {
        if (!mode_valid((enum mpm_mode)buffer_modes[i])) {
            mpm_set_error(err, (uint16_t)i, -1, "invalid per-buffer scan mode");
            return MPM_ERR_ARGUMENT;
        }
    }

#if !defined(MPM_HAVE_LIBHS)
    mpm_set_error(err, 0U, -1, "libhs backend is not available in this build");
    return MPM_ERR_UNAVAILABLE;
#else
    {
        struct mpm_backend_info binfo;
        struct mpm_group_db *group = calloc(1U, sizeof(*group));
        const struct mpm_pattern_spec **bucket = NULL;
        uint16_t buf_id;

        if (group == NULL) {
            mpm_set_error(err, 0U, -1, "out of memory allocating mpm_group_db");
            return MPM_ERR_COMPILE;
        }
        mpm_backend_get_info(&binfo);
        group->arch = (uint16_t)binfo.arch;
        group->backend = (uint16_t)binfo.backend;
        group->ver_major = binfo.ver_major;
        group->ver_minor = binfo.ver_minor;
        group->ver_patch = binfo.ver_patch;

        bucket = calloc(count, sizeof(*bucket));
        if (bucket == NULL) {
            free(group);
            mpm_set_error(err, 0U, -1, "out of memory allocating grouping bucket");
            return MPM_ERR_COMPILE;
        }

        /* 逐个非空逻辑缓冲区收集模式并独立编译 */
        for (buf_id = 0U; buf_id < MPM_GROUP_MAX_BUFFERS; buf_id++) {
            size_t n = 0U;
            enum mpm_mode buf_mode;
            enum mpm_status st;

            if (counts[buf_id] == 0U) {
                continue;
            }
            for (i = 0U; i < count; i++) {
                if (patterns[i].buffer_id == buf_id) {
                    bucket[n++] = &patterns[i];
                }
            }
            buf_mode = (buffer_modes != NULL && buf_id < buffer_modes_len)
                           ? (enum mpm_mode)buffer_modes[buf_id]
                           : default_mode;
            st = compile_single_buffer(buf_id, bucket, n, buf_mode, &group->slots[buf_id], err);
            if (st != MPM_OK) {
                free(bucket);
                mpm_group_destroy(group);
                return st;
            }
            group->buffer_count++;
            group->total_patterns += group->slots[buf_id].pattern_count;
            group->total_db_bytes += group->slots[buf_id].db_bytes;
        }

        free(bucket);
        *out_db = group;
        return MPM_OK;
    }
#endif
}

enum mpm_status mpm_group_compile(const struct mpm_pattern_spec *patterns, size_t count,
                                  enum mpm_mode mode, struct mpm_group_db **out_db,
                                  struct mpm_compile_error *err)
{
    return mpm_group_compile_ex(patterns, count, NULL, 0U, mode, out_db, err);
}

/* 从单条 T40 规则提取 fast_pattern（优先显式 fast_pattern，否则最长非取反 content） */
bool mpm_rule_fast_pattern(const struct rule *r, struct mpm_pattern_spec *out)
{
    uint8_t i;
    int best_idx = -1;
    uint16_t best_len = 0U;
    bool best_explicit = false;
    uint16_t fp_offset = 0U;
    uint16_t fp_len = 0U;
    bool nocase = false;
    uint16_t start_off;
    uint16_t slice_len;

    if (r == NULL || out == NULL || r->has_unsupported) {
        return false;
    }

    for (i = 0U; i < r->option_count && i < RULE_MAX_OPTIONS; i++) {
        const struct rule_option *opt = &r->options[i];
        if (opt->kind == RULE_KW_FAST_PATTERN && opt->target < r->option_count) {
            const struct rule_option *c = &r->options[opt->target];
            if (c->kind == RULE_KW_CONTENT && !c->data.content.negated &&
                c->data.content.bytes.length > 0U) {
                best_idx = (int)opt->target;
                best_explicit = true;
                fp_offset = opt->data.fast_pattern.offset;
                fp_len = opt->data.fast_pattern.length;
                break;
            }
        }
    }

    if (!best_explicit) {
        for (i = 0U; i < r->option_count && i < RULE_MAX_OPTIONS; i++) {
            const struct rule_option *opt = &r->options[i];
            if (opt->kind == RULE_KW_CONTENT && !opt->data.content.negated &&
                opt->data.content.bytes.length > best_len) {
                best_idx = (int)i;
                best_len = opt->data.content.bytes.length;
            }
        }
    }

    if (best_idx < 0) {
        return false;
    }

    for (i = 0U; i < r->option_count && i < RULE_MAX_OPTIONS; i++) {
        const struct rule_option *opt = &r->options[i];
        if (opt->kind == RULE_KW_NOCASE && opt->target == (uint8_t)best_idx) {
            nocase = true;
            break;
        }
    }

    {
        const struct rule_option *c = &r->options[best_idx];
        uint16_t clen = c->data.content.bytes.length;
        uint16_t coff = c->data.content.bytes.offset;

        if (best_explicit && (fp_offset > 0U || fp_len > 0U)) {
            if (fp_offset >= clen) {
                return false;
            }
            start_off = (uint16_t)(coff + fp_offset);
            slice_len = (fp_len > 0U && fp_len <= (uint16_t)(clen - fp_offset))
                            ? fp_len
                            : (uint16_t)(clen - fp_offset);
        } else {
            start_off = coff;
            slice_len = clen;
        }
        if (slice_len == 0U || (uint16_t)c->data.content.buffer >= MPM_GROUP_MAX_BUFFERS) {
            return false;
        }

        out->bytes = r->bytes + start_off;
        out->length = slice_len;
        out->id = r->sid;
        out->buffer_id = (uint16_t)c->data.content.buffer;
        out->flags = (uint16_t)(MPM_PAT_F_SOM_LEFTMOST | (nocase ? MPM_PAT_F_CASELESS : 0U));
        return true;
    }
}

enum mpm_status mpm_group_compile_rules(const struct rule *const *rules, size_t rule_count,
                                        enum mpm_mode mode, struct mpm_group_db **out_db,
                                        struct mpm_compile_error *err)
{
    struct mpm_pattern_spec *specs;
    size_t extracted = 0U;
    size_t i;
    enum mpm_status st;

    if (out_db != NULL) {
        *out_db = NULL;
    }
    if (out_db == NULL || rules == NULL || rule_count == 0U || !mode_valid(mode)) {
        mpm_set_error(err, 0U, -1, "invalid arguments to mpm_group_compile_rules");
        return MPM_ERR_ARGUMENT;
    }
    if (rule_count > MPM_GROUP_MAX_PATTERNS) {
        mpm_set_error(err, 0U, -1, "rule_count exceeds MPM_GROUP_MAX_PATTERNS");
        return MPM_ERR_LIMIT;
    }

    specs = calloc(rule_count, sizeof(*specs));
    if (specs == NULL) {
        mpm_set_error(err, 0U, -1, "out of memory allocating rule pattern specs");
        return MPM_ERR_COMPILE;
    }
    for (i = 0U; i < rule_count; i++) {
        if (mpm_rule_fast_pattern(rules[i], &specs[extracted])) {
            extracted++;
        }
    }
    if (extracted == 0U) {
        free(specs);
        mpm_set_error(err, 0U, -1, "no compilable fast_pattern found in rules");
        return MPM_ERR_ARGUMENT;
    }

    st = mpm_group_compile(specs, extracted, mode, out_db, err);
    free(specs);
    return st;
}

void mpm_group_destroy(struct mpm_group_db *db)
{
    uint16_t i;

    if (db == NULL) {
        return;
    }
#if defined(MPM_HAVE_LIBHS)
    for (i = 0U; i < MPM_GROUP_MAX_BUFFERS; i++) {
        if (db->slots[i].db != NULL) {
            hs_free_database(db->slots[i].db);
            db->slots[i].db = NULL;
        }
    }
#else
    (void)i;
#endif
    free(db);
}

uint16_t mpm_group_buffer_count(const struct mpm_group_db *db)
{
    return db != NULL ? db->buffer_count : 0U;
}

bool mpm_group_has_buffer(const struct mpm_group_db *db, uint16_t buffer_id)
{
    if (db == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS) {
        return false;
    }
    return db->slots[buffer_id].present;
}

uint32_t mpm_group_total_patterns(const struct mpm_group_db *db)
{
    return db != NULL ? db->total_patterns : 0U;
}

size_t mpm_group_total_db_bytes(const struct mpm_group_db *db)
{
    return db != NULL ? db->total_db_bytes : 0U;
}

uint32_t mpm_group_buffer_pattern_count(const struct mpm_group_db *db, uint16_t buffer_id)
{
    if (db == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS || !db->slots[buffer_id].present) {
        return 0U;
    }
    return db->slots[buffer_id].pattern_count;
}

size_t mpm_group_buffer_db_bytes(const struct mpm_group_db *db, uint16_t buffer_id)
{
    if (db == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS || !db->slots[buffer_id].present) {
        return 0U;
    }
    return db->slots[buffer_id].db_bytes;
}

enum mpm_mode mpm_group_buffer_mode(const struct mpm_group_db *db, uint16_t buffer_id)
{
    if (db == NULL || buffer_id >= MPM_GROUP_MAX_BUFFERS || !db->slots[buffer_id].present) {
        return MPM_MODE_BLOCK;
    }
    return (enum mpm_mode)db->slots[buffer_id].mode;
}
