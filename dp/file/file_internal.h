#ifndef PROBE_FILE_INTERNAL_H
#define PROBE_FILE_INTERNAL_H

#include <rte_common.h>

#include "file_restore.h"
#include "../proto/smb/smb.h"

#define FILE_CHUNK 2048U
#define FILE_INPUT_MAX PROTO_PARSER_MAX_INPUT
#define FILE_MAX_ACTIVE 64U
#define FILE_MAX_QUEUE 16384U
#define FILE_MAX_REPO 100000U
#define FILE_SPANS 128U
#define FILE_HTTP_HOST 256U
#define FILE_HTTP_URI 1024U

enum file_action { FILE_BEGIN, FILE_DATA, FILE_END, FILE_ACK };
enum file_flags {
    FILE_BAD = 1U << 0U,
    FILE_UPLOAD = 1U << 1U,
    FILE_RANGE = 1U << 2U,
    FILE_WRITE = 1U << 3U,
    FILE_KEY = 1U << 4U,
    FILE_SIZE = 1U << 5U
};

struct file_msg {
    uint64_t epoch, id, session, offset, end, total, message, declared;
    uint32_t txn, len;
    uint16_t name_len, host_len, uri_len, mime_len;
    uint8_t source, action, flags;
    struct smb_file_key smb;
    union {
        struct {
            uint8_t name[FILE_RESTORE_NAME], host[FILE_HTTP_HOST], uri[FILE_HTTP_URI],
                mime[FILE_RESTORE_MIME];
        } begin;
        uint8_t data[FILE_CHUNK];
    } payload;
};

struct file_span {
    uint32_t start, end;
};

enum file_slot_kind { FILE_SLOT_FREE, FILE_SLOT_OBJECT, FILE_SLOT_PART, FILE_SLOT_WRITE };

struct file_slot {
    uint8_t *data;
    struct file_msg key;
    uint64_t touched;
    uint64_t result_id;
    uint32_t high, spans, parent, open_parts;
    enum file_slot_kind kind;
    bool bad, ended;
    struct file_span span[FILE_SPANS];
};

struct file_repository {
    int fd;
    uint64_t bytes, max_bytes;
    uint32_t count, max_files;
};

struct file_restore {
    struct rte_ring *ring;
    uint64_t drops, next_id, http_multipart_skipped;
    uint32_t max_bytes;
    struct file_restore_config cfg __rte_cache_aligned;
    struct file_restore_stats stats;
    struct file_repository repo;
    struct file_slot *slots;
    uint8_t *buffers;
    uint64_t epoch;
} __rte_cache_aligned;

uint64_t file_new_id(struct file_restore *r);
bool file_send(struct file_restore *r, struct file_msg *msg);
void file_send_data(struct file_restore *r, struct file_msg *msg, const uint8_t *data,
                    uint32_t len);
bool file_hash(const uint8_t *data, uint32_t len, struct file_result *result);
bool file_repo_open(struct file_repository *repo, const struct file_restore_config *cfg);
enum file_repo_status { FILE_REPO_OFF, FILE_REPO_STORED, FILE_REPO_FULL, FILE_REPO_ERROR };
enum file_repo_status file_repo_put(struct file_repository *repo, const uint8_t *data, uint32_t len,
                                    const char sha256[65]);
#endif
