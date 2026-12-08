/* 文件还原入口。 / File restoration API. author : devin_ai */
#ifndef PROBE_FILE_RESTORE_H
#define PROBE_FILE_RESTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct file_restore;
struct http_file_event;
struct mail_file_event;
struct ftp_file;
struct smb_file_chunk;

#define FILE_RESTORE_MAX_BYTES (50U * 1024U * 1024U)
#define FILE_RESTORE_NAME 1024U
#define FILE_RESTORE_MIME 256U

enum file_source { FILE_HTTP, FILE_SMTP, FILE_POP3, FILE_IMAP, FILE_FTP, FILE_TFTP, FILE_SMB };
enum file_magic {
    FILE_UNKNOWN,
    FILE_PE,
    FILE_ELF,
    FILE_PDF,
    FILE_OFFICE_OLE,
    FILE_ZIP,
    FILE_GZIP,
    FILE_7ZIP,
    FILE_RAR,
    FILE_SCRIPT,
    FILE_PNG,
    FILE_JPEG,
    FILE_OFFICE_OOXML,
    FILE_MAGIC_COUNT
};

/* 完成通知在消费线程内同步调用；回调不得保留指针。 / Consumer-thread callback. */
struct file_result {
    uint64_t id, session_id;
    uint64_t declared_size; /* UINT64_MAX 表示协议没有声明。 */
    uint64_t smb_session_id, smb_create_message_id;
    uint32_t txn_seq, size;
    enum file_source source;
    enum file_magic magic;
    bool upload, stored, complete;
    uint16_t name_len, mime_len;
    uint8_t name[FILE_RESTORE_NAME];
    uint8_t mime[FILE_RESTORE_MIME];
    char md5[33], sha1[41], sha256[65];
};

/* 所有限额必须为正；目录为独占仓库，NULL 表示只计算摘要。 / Positive limits. */
struct file_restore_config {
    const char *directory;
    uint64_t repository_bytes;
    uint32_t repository_files, max_bytes, active_files, queue_slots;
    uint64_t idle_ns;
    uint32_t magic_mask; /* 0 接收所有类型；否则使用 1U << enum file_magic。 */
    int socket_id;
    void (*complete)(void *arg, const struct file_result *result);
    void *arg;
    void (*terminal)(void *arg, const struct file_result *result);
    void *terminal_arg;
};

/* 除跨核丢弃计数外只由消费线程访问。 / Consumer-owned except shared drop counters. */
struct file_restore_stats {
    uint64_t queue_drops, active_full, size_limit, rejected, expired, incomplete, completed,
        filtered, repository_full, io_error, http_multipart_skipped, ftp_relative_resume_skipped;
};

struct file_restore *file_restore_create(const struct file_restore_config *cfg);
void file_restore_destroy(struct file_restore *restore);
uint32_t file_restore_drain(struct file_restore *restore, uint32_t budget, uint64_t now_ns);
void file_restore_finish(struct file_restore *restore);
void file_restore_read_stats(const struct file_restore *restore, struct file_restore_stats *out);
enum file_magic file_restore_magic(const uint8_t *data, size_t len);
const char *file_restore_magic_name(enum file_magic magic);

/* 解析阶段同步借用源事件；只入队，不进行哈希或写盘。 / Producer callbacks. */
uint64_t file_restore_http(void *arg, const struct http_file_event *event);
uint64_t file_restore_mail(void *arg, const struct mail_file_event *event);
void file_restore_ftp(void *arg, const struct ftp_file *event);
void file_restore_smb(void *arg, const struct smb_file_chunk *event);

#endif
