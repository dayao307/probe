/* 复用协议 PCAP 驱动，将解析器回调替换为 T44 适配层。author : devin_ai */
#define _GNU_SOURCE

#include "file_test_util.h"

#include "../proto/ftp/ftp.h"
#include "../proto/http/http.h"
#include "../proto/smtp/mail.h"

static struct file_restore *restore;

static void result(void *arg, const struct file_result *r)
{
    (void)arg;
    printf("{\"record_type\":\"t44_file\",\"source\":%u,\"size\":%u,\"magic\":\"%s\","
           "\"upload\":%s,\"name_hex\":\"",
           (unsigned)r->source, r->size, file_restore_magic_name(r->magic),
           r->upload ? "true" : "false");
    for (uint16_t i = 0U; i < r->name_len; ++i) {
        printf("%02x", (unsigned)r->name[i]);
    }
    printf("\",\"md5\":\"%s\",\"sha1\":\"%s\",\"sha256\":\"%s\"}\n", r->md5, r->sha1, r->sha256);
}

static bool start(void)
{
    if (restore == NULL) {
        struct file_restore_config cfg = file_test_config();
        cfg.complete = result;
        restore = file_restore_create(&cfg);
    }
    return restore != NULL;
}

static void finish(void)
{
    (void)file_restore_drain(restore, file_test_config().queue_slots, 0U);
    file_restore_destroy(restore);
    restore = NULL;
}

#if defined(FILE_PCAP_HTTP)
bool __real_http_worker_init(struct http_worker *, const struct http_config *);
void __real_http_worker_fini(struct http_worker *);

static uint64_t hook(void *arg, const struct http_file_event *e)
{
    (void)arg;
    return file_restore_http(restore, e);
}

bool __wrap_http_worker_init(struct http_worker *w, const struct http_config *cfg)
{
    struct http_config c = *cfg;
    c.file = hook;
    return smb_test_eal() >= 0 && start() && __real_http_worker_init(w, &c);
}

void __wrap_http_worker_fini(struct http_worker *w)
{
    __real_http_worker_fini(w);
    finish();
    (void)rte_eal_cleanup();
}
#else
int __real_rte_eal_cleanup(void);

int __wrap_rte_eal_cleanup(void)
{
    finish();
    return __real_rte_eal_cleanup();
}

#if defined(FILE_PCAP_MAIL)
struct mail_worker *__real_mail_worker_create(const struct mail_config *);

static uint64_t hook(void *arg, const struct mail_file_event *e)
{
    (void)arg;
    return file_restore_mail(restore, e);
}

struct mail_worker *__wrap_mail_worker_create(const struct mail_config *cfg)
{
    struct mail_config c = *cfg;
    c.file = hook;
    return start() ? __real_mail_worker_create(&c) : NULL;
}
#elif defined(FILE_PCAP_FTP)
struct ftp_worker *__real_ftp_worker_create(const struct ftp_config *, struct ftp_expect_table *);

static void hook(void *arg, const struct ftp_file *e)
{
    (void)arg;
    file_restore_ftp(restore, e);
}

struct ftp_worker *__wrap_ftp_worker_create(const struct ftp_config *cfg,
                                            struct ftp_expect_table *table)
{
    struct ftp_config c = *cfg;
    c.file = hook;
    return start() ? __real_ftp_worker_create(&c, table) : NULL;
}
#else
struct smb_worker *__real_smb_worker_create(const struct smb_config *);

static void hook(void *arg, const struct smb_file_chunk *e)
{
    (void)arg;
    file_restore_smb(restore, e);
}

struct smb_worker *__wrap_smb_worker_create(const struct smb_config *cfg)
{
    struct smb_config c = *cfg;
    c.file = hook;
    return start() ? __real_smb_worker_create(&c) : NULL;
}
#endif
#endif
