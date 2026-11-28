#include "file_sink.h"
#include "xdr_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <yyjson.h>
#include <zlib.h>
#ifdef DP_XDR_HAVE_ZSTD
#include <zstd.h>
#endif

#include "gen/xdr_fields.h"

#define XDR_WRITE_BUF_BYTES (256U * 1024U)
#define XDR_COMPRESS_CHUNK (256U * 1024U)
#define XDR_PATH_MAX 1024U
#define XDR_NAME_MAX 256U
#define XDR_SHA256_BYTES 32U
#define XDR_SHA256_HEX_LEN 64U

struct owned_template_field {
    char *source;
    char *alias;
};

struct owned_template {
    struct owned_template_field *fields;
    size_t count;
    char delimiter;
    bool active;
};

struct open_file {
    int fd;
    uint64_t seq;
    uint64_t open_ts_ns;
    uint64_t last_ts_ns;
    uint64_t record_count;
    uint64_t first_out_seq;
    uint64_t last_out_seq;
    uint64_t raw_bytes;
    char final_name[XDR_NAME_MAX];
    char tmp_path[XDR_PATH_MAX];
    char final_path[XDR_PATH_MAX];
    uint8_t *buf;
    size_t buf_used;
    size_t buf_cap;
    EVP_MD_CTX *sha;
};

struct compress_job {
    enum dp_xdr_kind kind;
    char raw_path[XDR_PATH_MAX];
    char tmp_path[XDR_PATH_MAX];
    char final_path[XDR_PATH_MAX];
    char final_name[XDR_NAME_MAX];
    uint64_t record_count;
    uint64_t first_out_seq;
    uint64_t last_out_seq;
    uint64_t start_ts_ns;
    uint64_t end_ts_ns;
};

struct dp_xdr_file_sink {
    char dir[512];
    char device_id[129];
    enum dp_xdr_file_format format;
    enum dp_xdr_compression compression;
    int compression_level;
    uint32_t rotate_sec;
    uint64_t max_file_bytes;
    uint64_t max_dir_bytes;
    bool disable_sync;
    uint64_t (*now_ns_fn)(void *arg);
    void *clock_arg;

    struct owned_template templates[DP_XDR_KIND_COUNT];
    struct open_file files[DP_XDR_KIND_COUNT];
    uint64_t next_seq[DP_XDR_KIND_COUNT];

    /* 压缩线程队列（有界环形缓冲）。 / Bounded ring queue for compression thread. */
    bool dir_mu_init;
    bool q_sync_init;
    bool comp_started;
    pthread_t comp_thread;
    pthread_mutex_t q_mu;
    pthread_cond_t q_not_empty;
    pthread_cond_t q_idle;
    struct compress_job *q_items;
    uint32_t q_cap;
    uint32_t q_head;
    uint32_t q_tail;
    uint32_t q_count;
    bool q_busy;
    bool q_stop;

    /* 热路径原子计数（避免逐条加锁）。 / Lock-free hot-path counters. */
    _Atomic uint64_t records_written;
    _Atomic uint64_t bytes_written;

    /* 共享目录配额与冷路径统计锁。 / Shared directory quota and cold-path statistics mutex. */
    pthread_mutex_t dir_mu;
    struct dp_xdr_file_sink_stats stats;
};

static char *dup_cstr(const char *s)
{
    if (s == NULL) {
        return NULL;
    }
    size_t n = strlen(s);
    char *copy = malloc(n + 1U);
    if (copy != NULL) {
        memcpy(copy, s, n + 1U);
    }
    return copy;
}

static uint64_t sink_now_ns(const struct dp_xdr_file_sink *sink)
{
    if (sink->now_ns_fn != NULL) {
        return sink->now_ns_fn(sink->clock_arg);
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static bool valid_device_id(const char *id)
{
    if (id == NULL || id[0] == '\0') {
        return false;
    }
    size_t len = strnlen(id, 129U);
    if (len == 0U || len > 128U) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!isalnum(c) && c != '-' && c != '_' && c != '.') {
            return false;
        }
    }
    return strstr(id, "..") == NULL;
}

static const char *format_ext(enum dp_xdr_file_format fmt)
{
    return fmt == DP_XDR_FORMAT_CSV ? "csv" : "jsonl";
}

static const char *format_name(enum dp_xdr_file_format fmt)
{
    return fmt == DP_XDR_FORMAT_CSV ? "csv" : "jsonl";
}

static const char *comp_ext(enum dp_xdr_compression comp)
{
    switch (comp) {
    case DP_XDR_COMP_GZIP:
        return ".gz";
    case DP_XDR_COMP_ZSTD:
        return ".zst";
    case DP_XDR_COMP_NONE:
    default:
        return "";
    }
}

static const char *comp_name(enum dp_xdr_compression comp)
{
    switch (comp) {
    case DP_XDR_COMP_GZIP:
        return "gzip";
    case DP_XDR_COMP_ZSTD:
        return "zstd";
    case DP_XDR_COMP_NONE:
    default:
        return "none";
    }
}

static bool write_all_counted(int fd, const uint8_t *data, size_t len, size_t *written_out)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (written_out != NULL) {
                *written_out = off;
            }
            return false;
        }
        if (n == 0) {
            if (written_out != NULL) {
                *written_out = off;
            }
            return false;
        }
        off += (size_t)n;
    }
    if (written_out != NULL) {
        *written_out = off;
    }
    return true;
}

static bool write_all(int fd, const uint8_t *data, size_t len)
{
    return write_all_counted(fd, data, len, NULL);
}

static void sha256_to_hex(const uint8_t digest[XDR_SHA256_BYTES], char hex[XDR_SHA256_HEX_LEN + 1U])
{
    static const char lut[] = "0123456789abcdef";
    for (size_t i = 0U; i < XDR_SHA256_BYTES; i++) {
        hex[2U * i] = lut[digest[i] >> 4U];
        hex[2U * i + 1U] = lut[digest[i] & 0x0FU];
    }
    hex[XDR_SHA256_HEX_LEN] = '\0';
}

static bool format_utc_stamp(uint64_t ts_ns, char out[15])
{
    time_t sec = (time_t)(ts_ns / UINT64_C(1000000000));
    struct tm tm_utc;
    if (gmtime_r(&sec, &tm_utc) == NULL) {
        return false;
    }
    int n = snprintf(out, 15U, "%04d%02d%02d%02d%02d%02d", tm_utc.tm_year + 1900, tm_utc.tm_mon + 1,
                     tm_utc.tm_mday, tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return n == 14;
}

static bool ensure_dir_exists(const char *dir)
{
    struct stat st;
    if (stat(dir, &st) == 0) {
        return S_ISDIR(st.st_mode);
    }
    if (mkdir(dir, 0750) == 0) {
        return true;
    }
    return errno == EEXIST && stat(dir, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool has_suffix(const char *name, const char *suffix)
{
    size_t nlen = strlen(name);
    size_t slen = strlen(suffix);
    return nlen >= slen && memcmp(name + nlen - slen, suffix, slen) == 0;
}

static bool is_completed_data_file(const char *name)
{
    if (name[0] == '.') {
        return false;
    }
    return has_suffix(name, ".jsonl") || has_suffix(name, ".csv") ||
           has_suffix(name, ".jsonl.gz") || has_suffix(name, ".csv.gz") ||
           has_suffix(name, ".jsonl.zst") || has_suffix(name, ".csv.zst");
}

struct dir_entry {
    char name[XDR_NAME_MAX];
    uint64_t data_size;
    uint64_t ok_size;
    int64_t mtime_ns;
};

static int cmp_dir_entry(const void *a, const void *b)
{
    const struct dir_entry *ea = a;
    const struct dir_entry *eb = b;
    if (ea->mtime_ns < eb->mtime_ns) {
        return -1;
    }
    if (ea->mtime_ns > eb->mtime_ns) {
        return 1;
    }
    return strcmp(ea->name, eb->name);
}

static uint64_t scan_dir_bytes(const char *dir)
{
    DIR *dp = opendir(dir);
    if (dp == NULL) {
        return 0U;
    }
    uint64_t total = 0U;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (!is_completed_data_file(de->d_name) && !has_suffix(de->d_name, ".ok")) {
            continue;
        }
        char path[XDR_PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            continue;
        }
        struct stat st;
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            total += (uint64_t)st.st_size;
        }
    }
    closedir(dp);
    return total;
}

/* 超出目录容量上限时按最旧文件淘汰（先删 .ok 再删数据文件）。
 * Evict oldest completed files when directory exceeds max_dir_bytes (.ok first, then data file). */
static void enforce_dir_quota_locked(struct dp_xdr_file_sink *sink, const char *keep_name)
{
    if (sink->max_dir_bytes == 0U || sink->stats.dir_bytes <= sink->max_dir_bytes) {
        return;
    }
    DIR *dp = opendir(sink->dir);
    if (dp == NULL) {
        return;
    }
    struct dir_entry *entries = NULL;
    size_t count = 0U;
    size_t cap = 0U;
    uint64_t total = 0U;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!is_completed_data_file(de->d_name)) {
            continue;
        }
        if (strlen(de->d_name) >= XDR_NAME_MAX) {
            continue;
        }
        char data_path[XDR_PATH_MAX];
        int dn = snprintf(data_path, sizeof(data_path), "%s/%s", sink->dir, de->d_name);
        if (dn <= 0 || (size_t)dn >= sizeof(data_path)) {
            continue;
        }
        struct stat st;
        if (stat(data_path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        uint64_t ok_size = 0U;
        char ok_path[XDR_PATH_MAX];
        int on = snprintf(ok_path, sizeof(ok_path), "%s/%s.ok", sink->dir, de->d_name);
        if (on > 0 && (size_t)on < sizeof(ok_path)) {
            struct stat ost;
            if (stat(ok_path, &ost) == 0 && S_ISREG(ost.st_mode)) {
                ok_size = (uint64_t)ost.st_size;
            }
        }
        if (count == cap) {
            size_t next_cap = cap == 0U ? 32U : cap * 2U;
            struct dir_entry *grown = realloc(entries, next_cap * sizeof(*entries));
            if (grown == NULL) {
                break;
            }
            entries = grown;
            cap = next_cap;
        }
        struct dir_entry *e = &entries[count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->name, sizeof(e->name), "%s", de->d_name);
        e->data_size = (uint64_t)st.st_size;
        e->ok_size = ok_size;
        e->mtime_ns =
            (int64_t)st.st_mtim.tv_sec * INT64_C(1000000000) + (int64_t)st.st_mtim.tv_nsec;
        total += e->data_size + e->ok_size;
    }
    closedir(dp);

    if (count > 1U) {
        qsort(entries, count, sizeof(*entries), cmp_dir_entry);
    }

    for (size_t i = 0U; i < count && total > sink->max_dir_bytes; i++) {
        if (keep_name != NULL && strcmp(entries[i].name, keep_name) == 0) {
            continue;
        }
        char ok_path[XDR_PATH_MAX];
        char data_path[XDR_PATH_MAX];
        int on = snprintf(ok_path, sizeof(ok_path), "%s/%s.ok", sink->dir, entries[i].name);
        int dn = snprintf(data_path, sizeof(data_path), "%s/%s", sink->dir, entries[i].name);
        if (on > 0 && (size_t)on < sizeof(ok_path) && entries[i].ok_size > 0U) {
            if (unlink(ok_path) == 0) {
                total -= entries[i].ok_size;
                sink->stats.evicted_bytes += entries[i].ok_size;
            }
        }
        if (dn > 0 && (size_t)dn < sizeof(data_path)) {
            if (unlink(data_path) == 0) {
                total -= entries[i].data_size;
                sink->stats.evicted_bytes += entries[i].data_size;
                sink->stats.evicted_files++;
            }
        }
    }
    sink->stats.dir_bytes = total;
    free(entries);
}

static bool write_ok_manifest(const struct dp_xdr_file_sink *sink, enum dp_xdr_kind kind,
                              const char *final_name, uint64_t record_count, uint64_t first_out_seq,
                              uint64_t last_out_seq, uint64_t file_size,
                              const char sha_hex[XDR_SHA256_HEX_LEN + 1U], uint64_t start_ts_ns,
                              uint64_t end_ts_ns, uint64_t *ok_size_out)
{
    char tmp_ok[XDR_PATH_MAX];
    char final_ok[XDR_PATH_MAX];
    int tn = snprintf(tmp_ok, sizeof(tmp_ok), "%s/.%s.ok.tmp", sink->dir, final_name);
    int fn = snprintf(final_ok, sizeof(final_ok), "%s/%s.ok", sink->dir, final_name);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_ok) || fn <= 0 || (size_t)fn >= sizeof(final_ok)) {
        return false;
    }

    const char *kind_str = dp_xdr_kind_name(kind);
    if (kind_str == NULL) {
        return false;
    }

    char payload[1024];
    int n = snprintf(payload, sizeof(payload),
                     "{\"file\":\"%s\",\"device_id\":\"%s\",\"record_type\":\"%s\","
                     "\"format\":\"%s\",\"compression\":\"%s\",\"schema_version\":\"%s\","
                     "\"record_count\":%" PRIu64 ",\"first_out_seq\":%" PRIu64 ","
                     "\"last_out_seq\":%" PRIu64 ",\"file_size\":%" PRIu64 ","
                     "\"sha256\":\"%s\",\"start_ts_ns\":%" PRIu64 ",\"end_ts_ns\":%" PRIu64 "}\n",
                     final_name, sink->device_id, kind_str, format_name(sink->format),
                     comp_name(sink->compression), DP_XDR_SCHEMA_VERSION, record_count,
                     first_out_seq, last_out_seq, file_size, sha_hex, start_ts_ns, end_ts_ns);
    if (n <= 0 || (size_t)n >= sizeof(payload)) {
        return false;
    }

    int fd = open(tmp_ok, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    if (fd < 0) {
        return false;
    }
    bool ok = write_all(fd, (const uint8_t *)payload, (size_t)n);
    if (ok && !sink->disable_sync) {
        ok = fdatasync(fd) == 0;
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok || rename(tmp_ok, final_ok) != 0) {
        (void)unlink(tmp_ok);
        return false;
    }
    if (ok_size_out != NULL) {
        *ok_size_out = (uint64_t)n;
    }
    return true;
}

static bool compress_gzip(int in_fd, int out_fd, int level, EVP_MD_CTX *sha, uint64_t *out_bytes)
{
    uint8_t *in_buf = malloc(XDR_COMPRESS_CHUNK);
    uint8_t *out_buf = malloc(XDR_COMPRESS_CHUNK);
    if (in_buf == NULL || out_buf == NULL) {
        free(in_buf);
        free(out_buf);
        return false;
    }

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int zlevel = level == 0 ? Z_DEFAULT_COMPRESSION : level;
    if (deflateInit2(&zs, zlevel, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        free(in_buf);
        free(out_buf);
        return false;
    }

    bool ok = true;
    uint64_t written = 0U;
    int flush = Z_NO_FLUSH;
    while (ok && flush != Z_FINISH) {
        ssize_t nread = read(in_fd, in_buf, XDR_COMPRESS_CHUNK);
        if (nread < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        flush = nread == 0 ? Z_FINISH : Z_NO_FLUSH;
        zs.next_in = in_buf;
        zs.avail_in = (uInt)nread;
        do {
            zs.next_out = out_buf;
            zs.avail_out = XDR_COMPRESS_CHUNK;
            int ret = deflate(&zs, flush);
            if (ret == Z_STREAM_ERROR) {
                ok = false;
                break;
            }
            size_t have = XDR_COMPRESS_CHUNK - zs.avail_out;
            if (have > 0U) {
                if (!write_all(out_fd, out_buf, have) ||
                    EVP_DigestUpdate(sha, out_buf, have) != 1) {
                    ok = false;
                    break;
                }
                written += have;
            }
        } while (zs.avail_out == 0U);
    }
    deflateEnd(&zs);
    free(in_buf);
    free(out_buf);
    if (ok && out_bytes != NULL) {
        *out_bytes = written;
    }
    return ok;
}

#ifdef DP_XDR_HAVE_ZSTD
static bool compress_zstd(int in_fd, int out_fd, int level, EVP_MD_CTX *sha, uint64_t *out_bytes)
{
    uint8_t *in_buf = malloc(XDR_COMPRESS_CHUNK);
    uint8_t *out_buf = malloc(XDR_COMPRESS_CHUNK);
    ZSTD_CCtx *cctx = ZSTD_createCCtx();
    if (in_buf == NULL || out_buf == NULL || cctx == NULL) {
        ZSTD_freeCCtx(cctx);
        free(in_buf);
        free(out_buf);
        return false;
    }

    int zlevel = level == 0 ? 3 : level;
    (void)ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, zlevel);

    bool ok = true;
    uint64_t written = 0U;
    bool eof = false;
    while (ok && !eof) {
        ssize_t nread = read(in_fd, in_buf, XDR_COMPRESS_CHUNK);
        if (nread < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        eof = (nread == 0);
        ZSTD_inBuffer input = {in_buf, (size_t)nread, 0U};
        ZSTD_EndDirective mode = eof ? ZSTD_e_end : ZSTD_e_continue;
        bool finished = false;
        while (!finished) {
            ZSTD_outBuffer output = {out_buf, XDR_COMPRESS_CHUNK, 0U};
            size_t remaining = ZSTD_compressStream2(cctx, &output, &input, mode);
            if (ZSTD_isError(remaining)) {
                ok = false;
                break;
            }
            if (output.pos > 0U) {
                if (!write_all(out_fd, out_buf, output.pos) ||
                    EVP_DigestUpdate(sha, out_buf, output.pos) != 1) {
                    ok = false;
                    break;
                }
                written += output.pos;
            }
            finished = eof ? (remaining == 0U) : (input.pos == input.size);
        }
    }

    ZSTD_freeCCtx(cctx);
    free(in_buf);
    free(out_buf);
    if (ok && out_bytes != NULL) {
        *out_bytes = written;
    }
    return ok;
}
#endif

static void run_compress_job(struct dp_xdr_file_sink *sink, const struct compress_job *job)
{
    int in_fd = open(job->raw_path, O_RDONLY);
    int out_fd = open(job->tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    EVP_MD_CTX *sha = EVP_MD_CTX_new();
    bool ok =
        in_fd >= 0 && out_fd >= 0 && sha != NULL && EVP_DigestInit_ex(sha, EVP_sha256(), NULL) == 1;
    uint64_t final_size = 0U;
    if (ok) {
        if (sink->compression == DP_XDR_COMP_GZIP) {
            ok = compress_gzip(in_fd, out_fd, sink->compression_level, sha, &final_size);
        }
#ifdef DP_XDR_HAVE_ZSTD
        else if (sink->compression == DP_XDR_COMP_ZSTD) {
            ok = compress_zstd(in_fd, out_fd, sink->compression_level, sha, &final_size);
        }
#endif
        else {
            ok = false;
        }
    }
    if (ok && !sink->disable_sync) {
        ok = fdatasync(out_fd) == 0;
    }
    if (in_fd >= 0) {
        (void)close(in_fd);
    }
    if (out_fd >= 0 && close(out_fd) != 0) {
        ok = false;
    }

    uint8_t digest[XDR_SHA256_BYTES] = {0};
    unsigned int dlen = 0U;
    if (ok) {
        ok = EVP_DigestFinal_ex(sha, digest, &dlen) == 1 && dlen == XDR_SHA256_BYTES;
    }
    EVP_MD_CTX_free(sha);

    uint64_t ok_size = 0U;
    if (ok && rename(job->tmp_path, job->final_path) == 0) {
        char sha_hex[XDR_SHA256_HEX_LEN + 1U];
        sha256_to_hex(digest, sha_hex);
        ok = write_ok_manifest(sink, job->kind, job->final_name, job->record_count,
                               job->first_out_seq, job->last_out_seq, final_size, sha_hex,
                               job->start_ts_ns, job->end_ts_ns, &ok_size);
        if (!ok) {
            (void)unlink(job->final_path);
        }
    } else {
        ok = false;
        (void)unlink(job->tmp_path);
    }
    if (ok) {
        (void)unlink(job->raw_path);
    }

    pthread_mutex_lock(&sink->dir_mu);
    if (ok) {
        sink->stats.compress_completed++;
        sink->stats.files_completed++;
        sink->stats.dir_bytes += final_size + ok_size;
        enforce_dir_quota_locked(sink, job->final_name);
    } else {
        sink->stats.compress_errors++;
    }
    pthread_mutex_unlock(&sink->dir_mu);
}

static void *compress_worker(void *arg)
{
    struct dp_xdr_file_sink *sink = arg;
    for (;;) {
        pthread_mutex_lock(&sink->q_mu);
        while (sink->q_count == 0U && !sink->q_stop) {
            pthread_cond_wait(&sink->q_not_empty, &sink->q_mu);
        }
        if (sink->q_count == 0U && sink->q_stop) {
            pthread_mutex_unlock(&sink->q_mu);
            break;
        }
        struct compress_job job = sink->q_items[sink->q_head];
        sink->q_head = (sink->q_head + 1U) % sink->q_cap;
        sink->q_count--;
        sink->q_busy = true;
        pthread_mutex_unlock(&sink->q_mu);

        run_compress_job(sink, &job);

        pthread_mutex_lock(&sink->q_mu);
        sink->q_busy = false;
        if (sink->q_count == 0U) {
            pthread_cond_broadcast(&sink->q_idle);
        }
        pthread_mutex_unlock(&sink->q_mu);
    }
    return NULL;
}

static bool file_flush_buf(struct open_file *f)
{
    if (f->buf_used == 0U) {
        return true;
    }
    size_t written = 0U;
    bool ok = write_all_counted(f->fd, f->buf, f->buf_used, &written);
    if (written > 0U) {
        if (f->sha != NULL && EVP_DigestUpdate(f->sha, f->buf, written) != 1) {
            ok = false;
        }
        f->raw_bytes += written;
        if (written < f->buf_used) {
            memmove(f->buf, f->buf + written, f->buf_used - written);
            f->buf_used -= written;
        } else {
            f->buf_used = 0U;
        }
    }
    return ok;
}

static bool file_append(struct open_file *f, const uint8_t *data, size_t len)
{
    if (len == 0U) {
        return true;
    }
    if (f->buf_used + len > f->buf_cap) {
        if (!file_flush_buf(f)) {
            return false;
        }
        if (len >= f->buf_cap) {
            if (!write_all(f->fd, data, len)) {
                return false;
            }
            if (f->sha != NULL && EVP_DigestUpdate(f->sha, data, len) != 1) {
                return false;
            }
            f->raw_bytes += len;
            return true;
        }
    }
    memcpy(f->buf + f->buf_used, data, len);
    f->buf_used += len;
    return true;
}

static bool csv_append_cell(struct open_file *f, const char *text, size_t len, char delim)
{
    bool needs_quote = false;
    for (size_t i = 0U; i < len; i++) {
        char c = text[i];
        if (c == delim || c == '"' || c == '\n' || c == '\r') {
            needs_quote = true;
            break;
        }
    }
    if (!needs_quote) {
        return file_append(f, (const uint8_t *)text, len);
    }
    const uint8_t quote = '"';
    if (!file_append(f, &quote, 1U)) {
        return false;
    }
    size_t seg_start = 0U;
    for (size_t i = 0U; i < len; i++) {
        if (text[i] == '"') {
            if (i > seg_start &&
                !file_append(f, (const uint8_t *)(text + seg_start), i - seg_start)) {
                return false;
            }
            static const uint8_t dbl[2] = {'"', '"'};
            if (!file_append(f, dbl, 2U)) {
                return false;
            }
            seg_start = i + 1U;
        }
    }
    if (len > seg_start && !file_append(f, (const uint8_t *)(text + seg_start), len - seg_start)) {
        return false;
    }
    return file_append(f, &quote, 1U);
}

static bool write_csv_header(struct open_file *f, const struct owned_template *tpl)
{
    char ver_line[128];
    int vn = snprintf(ver_line, sizeof(ver_line), "#schema_version=%s\n", DP_XDR_SCHEMA_VERSION);
    if (vn <= 0 || (size_t)vn >= sizeof(ver_line) ||
        !file_append(f, (const uint8_t *)ver_line, (size_t)vn)) {
        return false;
    }
    const uint8_t delim = (uint8_t)tpl->delimiter;
    for (size_t i = 0U; i < tpl->count; i++) {
        if (i > 0U && !file_append(f, &delim, 1U)) {
            return false;
        }
        const char *col = tpl->fields[i].alias;
        if (!csv_append_cell(f, col, strlen(col), tpl->delimiter)) {
            return false;
        }
    }
    const uint8_t nl = '\n';
    return file_append(f, &nl, 1U);
}

static bool open_kind_file(struct dp_xdr_file_sink *sink, enum dp_xdr_kind kind, uint64_t now_ns)
{
    struct open_file *f = &sink->files[kind];
    if (f->fd >= 0) {
        return true;
    }
    const char *kind_str = dp_xdr_kind_name(kind);
    if (kind_str == NULL) {
        return false;
    }
    char stamp[15];
    if (!format_utc_stamp(now_ns, stamp)) {
        return false;
    }
    /* 先格式化到局部缓冲再拷入 f（f 属于 sink），避免 GCC 12 -Werror=restrict 报重叠。 */
    char dir[sizeof(sink->dir)];
    char device[sizeof(sink->device_id)];
    char name[sizeof(f->final_name)];
    char path[sizeof(f->final_path)];
    _Static_assert(sizeof(f->final_path) == sizeof(f->tmp_path), "path buffers");
    memcpy(dir, sink->dir, sizeof(dir));
    memcpy(device, sink->device_id, sizeof(device));
    char ok_probe[XDR_PATH_MAX];
    bool found_slot = false;
    uint64_t seq = 0U;
    for (unsigned attempt = 0U; attempt < 100000U; attempt++) {
        seq = ++sink->next_seq[kind];
        int nn = snprintf(name, sizeof(name), "%s_%s_%s_%06" PRIu64 ".%s%s", device, kind_str,
                          stamp, seq, format_ext(sink->format), comp_ext(sink->compression));
        if (nn <= 0 || (size_t)nn >= sizeof(name)) {
            return false;
        }
        int fn = snprintf(path, sizeof(path), "%s/%s", dir, name);
        int on = snprintf(ok_probe, sizeof(ok_probe), "%s/%s.ok", dir, name);
        if (fn <= 0 || (size_t)fn >= sizeof(path) || on <= 0 || (size_t)on >= sizeof(ok_probe)) {
            return false;
        }
        if (access(path, F_OK) != 0 && access(ok_probe, F_OK) != 0) {
            memcpy(f->final_name, name, sizeof(name));
            memcpy(f->final_path, path, sizeof(path));
            found_slot = true;
            break;
        }
    }
    if (!found_slot) {
        return false;
    }
    int fn = (int)strlen(f->final_path);
    int tn;
    if (sink->compression == DP_XDR_COMP_NONE) {
        tn = snprintf(path, sizeof(path), "%s/.%s.tmp", dir, name);
    } else {
        tn = snprintf(path, sizeof(path), "%s/.%s.raw.tmp", dir, name);
    }
    memcpy(f->tmp_path, path, sizeof(path));
    if (fn <= 0 || (size_t)fn >= sizeof(f->final_path) || tn <= 0 ||
        (size_t)tn >= sizeof(f->tmp_path)) {
        return false;
    }

    int fd = open(f->tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    if (fd < 0) {
        return false;
    }
    if (f->buf == NULL) {
        f->buf = malloc(XDR_WRITE_BUF_BYTES);
        if (f->buf == NULL) {
            (void)close(fd);
            (void)unlink(f->tmp_path);
            return false;
        }
        f->buf_cap = XDR_WRITE_BUF_BYTES;
    }
    f->buf_used = 0U;
    f->fd = fd;
    f->seq = seq;
    f->open_ts_ns = now_ns;
    f->last_ts_ns = now_ns;
    f->record_count = 0U;
    f->first_out_seq = 0U;
    f->last_out_seq = 0U;
    f->raw_bytes = 0U;

    if (sink->compression == DP_XDR_COMP_NONE) {
        if (f->sha == NULL) {
            f->sha = EVP_MD_CTX_new();
        }
        if (f->sha == NULL || EVP_DigestInit_ex(f->sha, EVP_sha256(), NULL) != 1) {
            (void)close(f->fd);
            f->fd = -1;
            (void)unlink(f->tmp_path);
            return false;
        }
    }

    if (sink->format == DP_XDR_FORMAT_CSV) {
        if (!write_csv_header(f, &sink->templates[kind])) {
            (void)close(f->fd);
            f->fd = -1;
            (void)unlink(f->tmp_path);
            return false;
        }
    }
    return true;
}

static bool rotate_kind_file(struct dp_xdr_file_sink *sink, enum dp_xdr_kind kind)
{
    struct open_file *f = &sink->files[kind];
    if (f->fd < 0) {
        return true;
    }
    bool ok = file_flush_buf(f);
    if (ok && !sink->disable_sync) {
        ok = fdatasync(f->fd) == 0;
    }
    if (close(f->fd) != 0) {
        ok = false;
    }
    f->fd = -1;

    if (f->record_count == 0U || !ok) {
        (void)unlink(f->tmp_path);
        if (!ok) {
            pthread_mutex_lock(&sink->dir_mu);
            sink->stats.write_errors++;
            pthread_mutex_unlock(&sink->dir_mu);
        }
        return ok;
    }

    pthread_mutex_lock(&sink->dir_mu);
    sink->stats.files_rotated++;
    pthread_mutex_unlock(&sink->dir_mu);

    if (sink->compression == DP_XDR_COMP_NONE) {
        uint8_t digest[XDR_SHA256_BYTES] = {0};
        unsigned int dlen = 0U;
        ok = f->sha != NULL && EVP_DigestFinal_ex(f->sha, digest, &dlen) == 1 &&
             dlen == XDR_SHA256_BYTES && rename(f->tmp_path, f->final_path) == 0;
        uint64_t ok_size = 0U;
        if (ok) {
            char sha_hex[XDR_SHA256_HEX_LEN + 1U];
            sha256_to_hex(digest, sha_hex);
            ok = write_ok_manifest(sink, kind, f->final_name, f->record_count, f->first_out_seq,
                                   f->last_out_seq, f->raw_bytes, sha_hex, f->open_ts_ns,
                                   f->last_ts_ns, &ok_size);
        } else {
            (void)unlink(f->tmp_path);
        }
        pthread_mutex_lock(&sink->dir_mu);
        if (ok) {
            sink->stats.files_completed++;
            sink->stats.dir_bytes += f->raw_bytes + ok_size;
            enforce_dir_quota_locked(sink, f->final_name);
        } else {
            sink->stats.write_errors++;
        }
        pthread_mutex_unlock(&sink->dir_mu);
        return ok;
    }

    struct compress_job job;
    memset(&job, 0, sizeof(job));
    job.kind = kind;
    snprintf(job.raw_path, sizeof(job.raw_path), "%s", f->tmp_path);
    snprintf(job.tmp_path, sizeof(job.tmp_path), "%s/.%s.tmp", sink->dir, f->final_name);
    snprintf(job.final_path, sizeof(job.final_path), "%s", f->final_path);
    snprintf(job.final_name, sizeof(job.final_name), "%s", f->final_name);
    job.record_count = f->record_count;
    job.first_out_seq = f->first_out_seq;
    job.last_out_seq = f->last_out_seq;
    job.start_ts_ns = f->open_ts_ns;
    job.end_ts_ns = f->last_ts_ns;

    pthread_mutex_lock(&sink->q_mu);
    if (sink->q_count == sink->q_cap) {
        pthread_mutex_unlock(&sink->q_mu);
        (void)unlink(job.raw_path);
        pthread_mutex_lock(&sink->dir_mu);
        sink->stats.compress_queue_full++;
        sink->stats.compress_errors++;
        pthread_mutex_unlock(&sink->dir_mu);
        return false;
    }
    sink->q_items[sink->q_tail] = job;
    sink->q_tail = (sink->q_tail + 1U) % sink->q_cap;
    sink->q_count++;
    pthread_cond_signal(&sink->q_not_empty);
    pthread_mutex_unlock(&sink->q_mu);

    pthread_mutex_lock(&sink->dir_mu);
    sink->stats.compress_enqueued++;
    pthread_mutex_unlock(&sink->dir_mu);
    return true;
}

/* 快速扫描 JSON 中的 "out_seq":<uint64>，避免无模板 JSONL 场景重复建 DOM。
 * Fast scan for "out_seq":<uint64> to avoid full DOM parse on JSONL fast path. */
static uint64_t scan_out_seq(const char *json, size_t len)
{
    static const char key[] = "\"out_seq\":";
    const size_t klen = sizeof(key) - 1U;
    if (json == NULL || len <= klen) {
        return 0U;
    }
    for (size_t i = 0U; i + klen < len; i++) {
        if (json[i] == '"' && memcmp(json + i, key, klen) == 0) {
            size_t p = i + klen;
            while (p < len && (json[p] == ' ' || json[p] == '\t')) {
                p++;
            }
            if (p >= len || !isdigit((unsigned char)json[p])) {
                return 0U;
            }
            uint64_t val = 0U;
            while (p < len && isdigit((unsigned char)json[p])) {
                uint64_t d = (uint64_t)(json[p] - '0');
                if (val > (UINT64_MAX - d) / 10U) {
                    return 0U;
                }
                val = val * 10U + d;
                p++;
            }
            return val;
        }
    }
    return 0U;
}

static bool write_json_templated(struct open_file *f, const struct owned_template *tpl,
                                 const char *json, size_t length)
{
    yyjson_doc *doc = yyjson_read(json, length, 0U);
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (root == NULL || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return false;
    }
    yyjson_mut_doc *mdoc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *mroot = yyjson_mut_obj(mdoc);
    bool ok = mdoc != NULL && mroot != NULL;
    for (size_t i = 0U; ok && i < tpl->count; i++) {
        yyjson_val *val = yyjson_obj_get(root, tpl->fields[i].source);
        if (val == NULL) {
            continue;
        }
        yyjson_mut_val *copy = yyjson_val_mut_copy(mdoc, val);
        ok = copy != NULL && yyjson_mut_obj_add_val(mdoc, mroot, tpl->fields[i].alias, copy);
    }
    size_t out_len = 0U;
    char *out = NULL;
    if (ok) {
        yyjson_mut_doc_set_root(mdoc, mroot);
        out = yyjson_mut_write(mdoc, 0U, &out_len);
        ok = out != NULL && file_append(f, (const uint8_t *)out, out_len);
        if (ok) {
            const uint8_t nl = '\n';
            ok = file_append(f, &nl, 1U);
        }
    }
    free(out);
    yyjson_mut_doc_free(mdoc);
    yyjson_doc_free(doc);
    return ok;
}

static bool write_csv_record(struct open_file *f, const struct owned_template *tpl,
                             const char *json, size_t length)
{
    yyjson_doc *doc = yyjson_read(json, length, 0U);
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (root == NULL || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return false;
    }
    const uint8_t delim = (uint8_t)tpl->delimiter;
    bool ok = true;
    for (size_t i = 0U; ok && i < tpl->count; i++) {
        if (i > 0U && !file_append(f, &delim, 1U)) {
            ok = false;
            break;
        }
        yyjson_val *val = yyjson_obj_get(root, tpl->fields[i].source);
        if (val == NULL || yyjson_is_null(val)) {
            continue;
        }
        if (yyjson_is_str(val)) {
            ok = csv_append_cell(f, yyjson_get_str(val), yyjson_get_len(val), tpl->delimiter);
        } else if (yyjson_is_bool(val)) {
            const char *s = yyjson_get_bool(val) ? "true" : "false";
            ok = file_append(f, (const uint8_t *)s, strlen(s));
        } else if (yyjson_is_uint(val)) {
            char num[32];
            int n = snprintf(num, sizeof(num), "%" PRIu64, yyjson_get_uint(val));
            ok = n > 0 && file_append(f, (const uint8_t *)num, (size_t)n);
        } else if (yyjson_is_sint(val)) {
            char num[32];
            int n = snprintf(num, sizeof(num), "%" PRId64, yyjson_get_sint(val));
            ok = n > 0 && file_append(f, (const uint8_t *)num, (size_t)n);
        } else if (yyjson_is_real(val)) {
            char num[64];
            int n = snprintf(num, sizeof(num), "%.17g", yyjson_get_real(val));
            ok = n > 0 && file_append(f, (const uint8_t *)num, (size_t)n);
        } else {
            size_t jlen = 0U;
            char *jstr = yyjson_val_write(val, 0U, &jlen);
            ok = jstr != NULL && csv_append_cell(f, jstr, jlen, tpl->delimiter);
            free(jstr);
        }
    }
    if (ok) {
        const uint8_t nl = '\n';
        ok = file_append(f, &nl, 1U);
    }
    yyjson_doc_free(doc);
    return ok;
}

static void free_owned_template(struct owned_template *tpl)
{
    if (tpl->fields != NULL) {
        for (size_t i = 0U; i < tpl->count; i++) {
            free(tpl->fields[i].source);
            free(tpl->fields[i].alias);
        }
        free(tpl->fields);
        tpl->fields = NULL;
    }
    tpl->count = 0U;
    tpl->active = false;
}

static bool init_template(struct owned_template *dst, enum dp_xdr_kind kind,
                          enum dp_xdr_file_format fmt, const struct dp_xdr_template *src)
{
    dst->delimiter = ',';
    dst->active = false;
    if (src != NULL) {
        if (src->field_count == 0U || src->field_count > DP_XDR_TEMPLATE_MAX_FIELDS ||
            src->fields == NULL) {
            return false;
        }
        if (src->csv_delimiter != '\0') {
            if (src->csv_delimiter == '"' || src->csv_delimiter == '\r' ||
                src->csv_delimiter == '\n') {
                return false;
            }
            dst->delimiter = src->csv_delimiter;
        }
        dst->fields = calloc(src->field_count, sizeof(*dst->fields));
        if (dst->fields == NULL) {
            return false;
        }
        dst->count = src->field_count;
        for (size_t i = 0U; i < src->field_count; i++) {
            const char *s = src->fields[i].source;
            if (s == NULL || s[0] == '\0') {
                free_owned_template(dst);
                return false;
            }
            const char *a = (src->fields[i].alias != NULL && src->fields[i].alias[0] != '\0')
                                ? src->fields[i].alias
                                : s;
            dst->fields[i].source = dup_cstr(s);
            dst->fields[i].alias = dup_cstr(a);
            if (dst->fields[i].source == NULL || dst->fields[i].alias == NULL) {
                free_owned_template(dst);
                return false;
            }
        }
        dst->active = true;
        return true;
    }

    if (fmt != DP_XDR_FORMAT_CSV) {
        return true;
    }

    /* CSV 无自定义模板时，默认使用 T12 字典中默认输出的字段列表。
     * Default CSV columns come from T12 default-output fields when no template is provided. */
    size_t nfields = 0U;
    const struct dp_xdr_field_desc *descs = xdr_kind_fields(kind, &nfields);
    if (descs == NULL || nfields == 0U) {
        return false;
    }
    size_t selected = 0U;
    for (size_t i = 0U; i < nfields; i++) {
        if ((descs[i].flags & DP_XDR_FIELD_DEFAULT_OUTPUT) != 0U) {
            selected++;
        }
    }
    if (selected == 0U) {
        return false;
    }
    dst->fields = calloc(selected, sizeof(*dst->fields));
    if (dst->fields == NULL) {
        return false;
    }
    size_t idx = 0U;
    for (size_t i = 0U; i < nfields; i++) {
        if ((descs[i].flags & DP_XDR_FIELD_DEFAULT_OUTPUT) == 0U) {
            continue;
        }
        dst->fields[idx].source = dup_cstr(descs[i].name);
        dst->fields[idx].alias = dup_cstr(descs[i].name);
        if (dst->fields[idx].source == NULL || dst->fields[idx].alias == NULL) {
            dst->count = idx + 1U;
            free_owned_template(dst);
            return false;
        }
        idx++;
    }
    dst->count = selected;
    dst->active = true;
    return true;
}

struct dp_xdr_file_sink *dp_xdr_file_sink_create(const struct dp_xdr_file_sink_config *cfg)
{
    if (cfg == NULL || !valid_device_id(cfg->device_id)) {
        return NULL;
    }
    if (cfg->format != DP_XDR_FORMAT_JSONL && cfg->format != DP_XDR_FORMAT_CSV) {
        return NULL;
    }
    if (cfg->compression != DP_XDR_COMP_NONE && cfg->compression != DP_XDR_COMP_GZIP &&
        cfg->compression != DP_XDR_COMP_ZSTD) {
        return NULL;
    }
#ifndef DP_XDR_HAVE_ZSTD
    if (cfg->compression == DP_XDR_COMP_ZSTD) {
        return NULL;
    }
#endif
    if (cfg->compression == DP_XDR_COMP_GZIP &&
        (cfg->compression_level < 0 || cfg->compression_level > 9)) {
        return NULL;
    }
    if (cfg->compression == DP_XDR_COMP_ZSTD &&
        (cfg->compression_level < 0 || cfg->compression_level > 19)) {
        return NULL;
    }

    const char *dir = (cfg->dir != NULL && cfg->dir[0] != '\0') ? cfg->dir : DP_XDR_DEFAULT_DIR;
    if (strlen(dir) >= 512U || !ensure_dir_exists(dir)) {
        return NULL;
    }

    struct dp_xdr_file_sink *sink = calloc(1U, sizeof(*sink));
    if (sink == NULL) {
        return NULL;
    }
    for (unsigned k = 0U; k < DP_XDR_KIND_COUNT; k++) {
        sink->files[k].fd = -1;
    }
    snprintf(sink->dir, sizeof(sink->dir), "%s", dir);
    snprintf(sink->device_id, sizeof(sink->device_id), "%s", cfg->device_id);
    sink->format = cfg->format;
    sink->compression = cfg->compression;
    sink->compression_level = cfg->compression_level;
    sink->rotate_sec = cfg->rotate_sec == 0U ? DP_XDR_DEFAULT_ROTATE_SEC : cfg->rotate_sec;
    sink->max_file_bytes =
        cfg->max_file_bytes == 0U ? DP_XDR_DEFAULT_MAX_FILE_BYTES : cfg->max_file_bytes;
    sink->max_dir_bytes = cfg->max_dir_bytes;
    sink->disable_sync = cfg->disable_sync;
    sink->now_ns_fn = cfg->now_ns_fn;
    sink->clock_arg = cfg->clock_arg;

    if (pthread_mutex_init(&sink->dir_mu, NULL) != 0) {
        dp_xdr_file_sink_destroy(sink);
        return NULL;
    }
    sink->dir_mu_init = true;

    if (pthread_mutex_init(&sink->q_mu, NULL) != 0 ||
        pthread_cond_init(&sink->q_not_empty, NULL) != 0 ||
        pthread_cond_init(&sink->q_idle, NULL) != 0) {
        dp_xdr_file_sink_destroy(sink);
        return NULL;
    }
    sink->q_sync_init = true;

    for (unsigned k = 0U; k < DP_XDR_KIND_COUNT; k++) {
        sink->files[k].fd = -1;
        if (!init_template(&sink->templates[k], (enum dp_xdr_kind)k, cfg->format,
                           cfg->templates[k])) {
            dp_xdr_file_sink_destroy(sink);
            return NULL;
        }
    }

    sink->stats.dir_bytes = scan_dir_bytes(sink->dir);

    if (sink->compression != DP_XDR_COMP_NONE) {
        sink->q_cap =
            cfg->compress_queue_cap == 0U ? DP_XDR_DEFAULT_COMPRESS_QUEUE : cfg->compress_queue_cap;
        sink->q_items = calloc(sink->q_cap, sizeof(*sink->q_items));
        if (sink->q_items == NULL ||
            pthread_create(&sink->comp_thread, NULL, compress_worker, sink) != 0) {
            dp_xdr_file_sink_destroy(sink);
            return NULL;
        }
        sink->comp_started = true;
    }

    return sink;
}

bool dp_xdr_file_sink_write_seq(struct dp_xdr_file_sink *sink, enum dp_xdr_kind kind,
                                uint64_t out_seq, const char *json, size_t length)
{
    if (sink == NULL || (unsigned)kind >= DP_XDR_KIND_COUNT || json == NULL || length == 0U) {
        return false;
    }
    uint64_t now_ns = sink_now_ns(sink);
    struct open_file *f = &sink->files[kind];

    if (f->fd >= 0 && f->record_count > 0U && now_ns >= f->open_ts_ns &&
        (now_ns - f->open_ts_ns) >= (uint64_t)sink->rotate_sec * UINT64_C(1000000000)) {
        if (!rotate_kind_file(sink, kind)) {
            return false;
        }
    }
    if (!open_kind_file(sink, kind, now_ns)) {
        pthread_mutex_lock(&sink->dir_mu);
        sink->stats.write_errors++;
        pthread_mutex_unlock(&sink->dir_mu);
        return false;
    }

    uint64_t before_bytes = f->raw_bytes + f->buf_used;
    bool ok;
    if (sink->format == DP_XDR_FORMAT_JSONL) {
        if (sink->templates[kind].active) {
            ok = write_json_templated(f, &sink->templates[kind], json, length);
        } else {
            const uint8_t nl = '\n';
            ok = file_append(f, (const uint8_t *)json, length) && file_append(f, &nl, 1U);
        }
    } else {
        ok = write_csv_record(f, &sink->templates[kind], json, length);
    }

    if (!ok) {
        pthread_mutex_lock(&sink->dir_mu);
        sink->stats.write_errors++;
        pthread_mutex_unlock(&sink->dir_mu);
        return false;
    }

    uint64_t after_bytes = f->raw_bytes + f->buf_used;
    if (f->record_count == 0U) {
        f->first_out_seq = out_seq;
    }
    f->last_out_seq = out_seq;
    f->record_count++;
    f->last_ts_ns = now_ns;

    atomic_fetch_add_explicit(&sink->records_written, 1U, memory_order_relaxed);
    atomic_fetch_add_explicit(&sink->bytes_written, after_bytes - before_bytes,
                              memory_order_relaxed);

    if (after_bytes >= sink->max_file_bytes) {
        if (!rotate_kind_file(sink, kind)) {
            return false;
        }
    }
    return true;
}

bool dp_xdr_file_sink_write(void *arg, enum dp_xdr_kind kind, const char *json, size_t length)
{
    struct dp_xdr_file_sink *sink = arg;
    uint64_t seq = scan_out_seq(json, length);
    return dp_xdr_file_sink_write_seq(sink, kind, seq, json, length);
}

void dp_xdr_file_sink_tick(struct dp_xdr_file_sink *sink)
{
    if (sink == NULL) {
        return;
    }
    uint64_t now_ns = sink_now_ns(sink);
    uint64_t limit_ns = (uint64_t)sink->rotate_sec * UINT64_C(1000000000);
    for (unsigned k = 0U; k < DP_XDR_KIND_COUNT; k++) {
        struct open_file *f = &sink->files[k];
        if (f->fd >= 0 && f->record_count > 0U && now_ns >= f->open_ts_ns &&
            (now_ns - f->open_ts_ns) >= limit_ns) {
            (void)rotate_kind_file(sink, (enum dp_xdr_kind)k);
        }
    }
}

bool dp_xdr_file_sink_flush(struct dp_xdr_file_sink *sink)
{
    if (sink == NULL) {
        return false;
    }
    pthread_mutex_lock(&sink->dir_mu);
    uint64_t comp_err_before = sink->stats.compress_errors;
    pthread_mutex_unlock(&sink->dir_mu);

    bool ok = true;
    for (unsigned k = 0U; k < DP_XDR_KIND_COUNT; k++) {
        if (sink->files[k].fd >= 0) {
            if (!rotate_kind_file(sink, (enum dp_xdr_kind)k)) {
                ok = false;
            }
        }
    }
    if (sink->comp_started) {
        pthread_mutex_lock(&sink->q_mu);
        while (sink->q_count > 0U || sink->q_busy) {
            pthread_cond_wait(&sink->q_idle, &sink->q_mu);
        }
        pthread_mutex_unlock(&sink->q_mu);

        pthread_mutex_lock(&sink->dir_mu);
        if (sink->stats.compress_errors > comp_err_before) {
            ok = false;
        }
        pthread_mutex_unlock(&sink->dir_mu);
    }
    return ok;
}

void dp_xdr_file_sink_stats(struct dp_xdr_file_sink *sink, struct dp_xdr_file_sink_stats *out)
{
    if (sink == NULL || out == NULL) {
        return;
    }
    pthread_mutex_lock(&sink->dir_mu);
    *out = sink->stats;
    pthread_mutex_unlock(&sink->dir_mu);
    out->records_written = atomic_load_explicit(&sink->records_written, memory_order_relaxed);
    out->bytes_written = atomic_load_explicit(&sink->bytes_written, memory_order_relaxed);
}

void dp_xdr_file_sink_destroy(struct dp_xdr_file_sink *sink)
{
    if (sink == NULL) {
        return;
    }
    for (unsigned k = 0U; k < DP_XDR_KIND_COUNT; k++) {
        if (sink->files[k].fd >= 0) {
            (void)rotate_kind_file(sink, (enum dp_xdr_kind)k);
        }
    }
    if (sink->comp_started) {
        pthread_mutex_lock(&sink->q_mu);
        sink->q_stop = true;
        pthread_cond_broadcast(&sink->q_not_empty);
        pthread_mutex_unlock(&sink->q_mu);
        (void)pthread_join(sink->comp_thread, NULL);
        sink->comp_started = false;
    }
    for (unsigned k = 0U; k < DP_XDR_KIND_COUNT; k++) {
        free(sink->files[k].buf);
        EVP_MD_CTX_free(sink->files[k].sha);
        free_owned_template(&sink->templates[k]);
    }
    free(sink->q_items);
    if (sink->q_sync_init) {
        pthread_cond_destroy(&sink->q_idle);
        pthread_cond_destroy(&sink->q_not_empty);
        pthread_mutex_destroy(&sink->q_mu);
    }
    if (sink->dir_mu_init) {
        pthread_mutex_destroy(&sink->dir_mu);
    }
    free(sink);
}
