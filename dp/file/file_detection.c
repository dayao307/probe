/* 将文件还原结果、YARA 和沙箱结论编码为 T12 事件。author : devin_ai */
#define _POSIX_C_SOURCE 200809L
#include "file_detection.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "gen/xdr_fields.h"

struct file_detection {
    struct file_detection_config cfg;
    struct file_detection_stats stats;
    struct file_restore *restore;
    struct yara_pool *pool;
};

static const char *protocol(enum file_source source)
{
    static const char *const protocols[] = {"http", "mail", "mail", "mail", "ftp", "ftp", "smb"};
    return (unsigned)source < sizeof(protocols) / sizeof(protocols[0]) ? protocols[source] : NULL;
}

static bool record_id(const struct file_detection *d, uint64_t session, const char *type,
                      uint32_t seq, char id[YARA_SOURCE_ID + 1U])
{
    if (seq == 0U) {
        return false;
    }
    const int n = snprintf(id, YARA_SOURCE_ID + 1U, "%s-%s-%016" PRIx64 "-%s-%" PRIu32,
                           d->cfg.identity.device_id, d->cfg.identity.boot_id, session, type, seq);
    return n > 0 && n <= (int)YARA_SOURCE_ID;
}

static uint64_t realtime_ns(void)
{
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_REALTIME, &now);
    return (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec;
}

static void le(uint8_t *buf, uint64_t value, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)value;
        value >>= 8U;
    }
}

static void utf8_text(uint8_t *out, const uint8_t *in, size_t len)
{
    for (size_t i = 0; i < len;) {
        const uint8_t lead = in[i];
        const size_t width = lead < 0x80U                     ? 1U
                             : lead >= 0xc2U && lead <= 0xdfU ? 2U
                             : lead >= 0xe0U && lead <= 0xefU ? 3U
                             : lead >= 0xf0U && lead <= 0xf4U ? 4U
                                                              : 0U;
        bool valid = width != 0U && width <= len - i;
        if (valid && width > 1U) {
            const uint8_t low = lead == 0xe0U ? 0xa0U : lead == 0xf0U ? 0x90U : 0x80U;
            const uint8_t high = lead == 0xedU ? 0x9fU : lead == 0xf4U ? 0x8fU : 0xbfU;
            valid = in[i + 1U] >= low && in[i + 1U] <= high;
            for (size_t j = 2U; valid && j < width; ++j) {
                valid = (in[i + j] & 0xc0U) == 0x80U;
            }
        }
        if (!valid) {
            out[i++] = '?';
        } else {
            memcpy(out + i, in + i, width);
            i += width;
        }
    }
}

static void emit(struct file_detection *d, const struct dp_event_tlv *fields, size_t count,
                 uint64_t session, uint64_t ts, uint16_t type, uint16_t flags)
{
    uint8_t output[4096];
    size_t len = 0U;
    struct dp_event_header h = {.magic = DP_EVENT_MAGIC,
                                .version = DP_EVENT_VERSION,
                                .type = type,
                                .flags = flags,
                                .tsc = ts,
                                .session_id = session};
    if (dp_event_tlvs_encode(output + DP_EVENT_HEADER_SIZE, sizeof(output) - DP_EVENT_HEADER_SIZE,
                             fields, count, &len) != DP_EVENT_OK) {
        ++d->stats.dropped;
        return;
    }
    h.length = (uint32_t)(len + DP_EVENT_HEADER_SIZE);
    if (dp_event_header_encode(output, &h) != DP_EVENT_OK ||
        !d->cfg.emit(d->cfg.arg, output, h.length)) {
        ++d->stats.dropped;
    }
}

#define FIELD(kind, field, ptr, n)                                                                 \
    {                                                                                              \
        DP_XDR_##kind##_FIELD_##field, (uint16_t)(n), (const uint8_t *)(ptr)                       \
    }
#define TEXT(kind, field, str) FIELD(kind, field, str, strlen(str))
#define NUM(kind, field, bytes) FIELD(kind, field, bytes, sizeof(bytes))

static void file_event(struct file_detection *d, const struct yara_job *job, uint32_t seq,
                       uint64_t now, enum yara_verdict verdict, bool alert)
{
    static const char *const verdicts[] = {"unknown", "clean", "suspicious", "malicious"};
    const struct file_result *file = &job->file;
    char id[YARA_SOURCE_ID + 1U];
    if (!record_id(d, file->session_id, "file", seq, id)) {
        ++d->stats.dropped;
        return;
    }
    const char *magic = file_restore_magic_name(file->magic);
    const char *ref = file->stored ? file->sha256 : "";
    const char *direction = file->upload ? "upload" : "download";
    uint8_t txn[4], restored[8], declared[8], ts[8];
    uint8_t name[FILE_RESTORE_NAME], mime[FILE_RESTORE_MIME];
    const uint8_t complete = file->complete, stored = file->stored;
    le(txn, seq, sizeof(txn));
    le(restored, file->size, sizeof(restored));
    le(declared, file->declared_size, sizeof(declared));
    le(ts, now, sizeof(ts));
    utf8_text(name, file->name, file->name_len);
    utf8_text(mime, file->mime, file->mime_len);
    const struct dp_event_tlv fields[] = {
        TEXT(FILE, RECORD_TYPE, "file"),
        NUM(FILE, TXN_SEQ, txn),
        NUM(FILE, TS, ts),
        TEXT(FILE, FILE_ID, id),
        TEXT(FILE, FILE_SRC_RECORD_ID, job->source_record_id),
        TEXT(FILE, FILE_SRC_PROTO, protocol(file->source)),
        FIELD(FILE, FILE_NAME, name, file->name_len),
        NUM(FILE, FILE_STORED_SIZE, restored),
        TEXT(FILE, FILE_MAGIC_TYPE, magic),
        FIELD(FILE, FILE_MIME, mime, file->mime_len),
        TEXT(FILE, FILE_MD5, file->md5),
        TEXT(FILE, FILE_SHA1, file->sha1),
        TEXT(FILE, FILE_SHA256, file->sha256),
        TEXT(FILE, FILE_DIRECTION, direction),
        FIELD(FILE, FILE_COMPLETE, &complete, 1U),
        FIELD(FILE, FILE_STORED, &stored, 1U),
        TEXT(FILE, FILE_STORE_REF, ref),
        TEXT(FILE, FILE_VERDICT, verdicts[verdict]),
        NUM(FILE, FILE_SIZE, declared),
    };
    emit(d, fields, sizeof(fields) / sizeof(fields[0]) - (file->declared_size == UINT64_MAX),
         file->session_id, now, DP_EVENT_FILE, alert ? DP_XDR_EVENT_ALERT_ASSOCIATED : 0U);
}

static uint32_t rule_id(const char *rule)
{
    uint32_t id = UINT32_C(2166136261);
    for (size_t i = 0; i < YARA_RULE_NAME && rule[i] != '\0'; ++i) {
        id = (id ^ (uint8_t)rule[i]) * UINT32_C(16777619);
    }
    return id;
}

static void alert_event(struct file_detection *d, const struct file_result *file, const char *rule,
                        uint32_t seq, uint64_t now)
{
    const bool yara = rule[0] != '\0';
    const char *name = yara ? rule : "sandbox_malicious";
    const char *category = yara ? "yara" : "sandbox";
    char id[YARA_SOURCE_ID + 1U];
    if (d->cfg.alert_seq != NULL) {
        seq = d->cfg.alert_seq(d->cfg.arg, file);
    }
    if (!record_id(d, file->session_id, "alert", seq, id)) {
        ++d->stats.dropped;
        return;
    }
    uint8_t txn[4], rule_num[4], ts[8];
    const uint8_t severity = 1U;
    le(txn, seq, sizeof(txn));
    le(rule_num, rule_id(name), sizeof(rule_num));
    le(ts, now, sizeof(ts));
    const struct dp_event_tlv fields[] = {
        TEXT(ALERT, RECORD_TYPE, "alert"),
        NUM(ALERT, TXN_SEQ, txn),
        NUM(ALERT, TS, ts),
        TEXT(ALERT, ALERT_ID, id),
        NUM(ALERT, RULE_ID, rule_num),
        TEXT(ALERT, RULE_NAME, name),
        FIELD(ALERT, SEVERITY, &severity, 1U),
        TEXT(ALERT, CATEGORY, category),
        TEXT(ALERT, ATTACK_RESULT, "unknown"),
        TEXT(ALERT, IOC, file->sha256),
        TEXT(ALERT, IOC_SOURCE, category),
    };
    emit(d, fields, sizeof(fields) / sizeof(fields[0]), file->session_id, now, DP_EVENT_ALERT, 0U);
}

static void scanned(void *arg, const struct yara_job *job, const struct yara_result *scan)
{
    struct file_detection *d = arg;
    const struct file_result *file = &job->file;
    if (file->id == 0U || file->id > UINT32_MAX) {
        ++d->stats.dropped;
        return;
    }
    const uint32_t seq = (uint32_t)file->id;
    const uint64_t now = realtime_ns();
    const bool hit = scan->scanned && scan->rule[0] != '\0';
    const bool alert = hit || scan->sandbox == YARA_MALICIOUS;
    enum yara_verdict verdict = YARA_UNKNOWN;
    if (alert) {
        verdict = YARA_MALICIOUS;
        alert_event(d, file, hit ? scan->rule : "", seq, now);
    } else if (scan->sandbox == YARA_SUSPICIOUS) {
        verdict = YARA_SUSPICIOUS;
    } else if (scan->scanned && (d->cfg.scan.sandbox_url == NULL || scan->sandbox == YARA_CLEAN)) {
        verdict = YARA_CLEAN;
    }
    file_event(d, job, seq, now, verdict, alert);
}

static void restored(void *arg, const struct file_result *file)
{
    struct file_detection *d = arg;
    struct yara_job job = {.file = *file};
    bool linked = d->cfg.origin != NULL && d->cfg.origin(d->cfg.arg, file, job.source_record_id) &&
                  job.source_record_id[0] != '\0' && job.source_record_id[YARA_SOURCE_ID] == '\0';
    if (!linked) {
        job.source_record_id[0] = '\0';
        linked = record_id(d, file->session_id, protocol(file->source), file->txn_seq,
                           job.source_record_id);
    }
    d->stats.unlinked += !linked;
    if (!file->complete || !yara_pool_submit(d->pool, &job)) {
        scanned(d, &job, &(struct yara_result){0});
    }
}

struct file_detection *file_detection_create(const struct file_detection_config *cfg,
                                             const struct file_restore_config *restore)
{
    if (cfg == NULL || restore == NULL || restore->terminal != NULL || cfg->emit == NULL ||
        cfg->identity.device_id[0] == '\0' || cfg->identity.boot_id[0] == '\0' ||
        cfg->identity.device_id[sizeof(cfg->identity.device_id) - 1U] != '\0' ||
        cfg->identity.boot_id[sizeof(cfg->identity.boot_id) - 1U] != '\0') {
        return NULL;
    }
    struct file_detection *d = calloc(1U, sizeof(*d));
    if (d == NULL) {
        return NULL;
    }
    d->cfg = *cfg;
    struct file_restore_config settings = *restore;
    settings.terminal = restored;
    settings.terminal_arg = d;
    d->restore = file_restore_create(&settings);
    if (d->restore != NULL && settings.directory != NULL) {
        struct yara_pool_config scan = cfg->scan;
        scan.repository = settings.directory;
        scan.complete = scanned;
        scan.arg = d;
        d->pool = yara_pool_create(&scan);
    }
    if (d->restore == NULL || (settings.directory != NULL && d->pool == NULL)) {
        file_detection_destroy(d);
        return NULL;
    }
    return d;
}

struct file_restore *file_detection_restore(const struct file_detection *d)
{
    return d == NULL ? NULL : d->restore;
}

size_t file_detection_pump(struct file_detection *d)
{
    return d == NULL ? 0U : yara_pool_pump(d->pool);
}

struct file_detection_stats file_detection_stats(const struct file_detection *d)
{
    struct file_detection_stats stats = {0};
    if (d != NULL) {
        stats = d->stats;
        stats.scan = yara_pool_stats(d->pool);
    }
    return stats;
}

void file_detection_flush(struct file_detection *d)
{
    if (d != NULL) {
        file_restore_finish(d->restore);
    }
}

void file_detection_destroy(struct file_detection *d)
{
    if (d != NULL) {
        yara_pool_destroy(d->pool);
        file_restore_destroy(d->restore);
        free(d);
    }
}
