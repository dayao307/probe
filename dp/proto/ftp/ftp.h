#ifndef PROBE_FTP_H
#define PROBE_FTP_H

#include <stddef.h>

#include "detect_buf.h"
#include "proto_parser.h"

#define FTP_APP_ID 1U
#define FTP_DATA_APP_ID 175U
#define TFTP_APP_ID 96U
#define FTP_PENDING 8U
#define FTP_NAME_MAX 1024U
#define FTP_ARG_MAX 2048U
#define FTP_USER_MAX 256U

enum ftp_kind { FTP_CONTROL, FTP_DATA, TFTP_REQUEST, TFTP_DATA };
enum ftp_state { FTP_COMPLETE, FTP_INCOMPLETE, FTP_GAP, FTP_TIMEOUT };
enum ftp_event { FTP_LOGIN, FTP_TRANSFER, FTP_COMMAND };
enum ftp_mode { FTP_NO_MODE, FTP_ACTIVE, FTP_PASSIVE, FTP_TFTP };
enum ftp_direction { FTP_DOWNLOAD, FTP_UPLOAD };
enum ftp_buffer { FTP_BUF_COMMAND = 0x3501, FTP_BUF_REPLY, FTP_BUF_FILENAME, FTP_BUF_DATA };
enum ftp_file_action { FTP_FILE_BEGIN, FTP_FILE_DATA, FTP_FILE_END };

struct ftp_text {
    uint16_t len;
    bool truncated;
};

struct ftp_record {
    uint64_t session_id, data_session_id, tsc, resp_ms, file_size;
    uint32_t txn_seq;
    uint16_t reply;
    bool has_reply, has_size;
    enum ftp_event event;
    enum ftp_state state;
    enum ftp_mode mode;
    enum ftp_direction direction;
    struct ftp_text user, name, argument;
    uint8_t username[FTP_USER_MAX], filename[FTP_NAME_MAX], arg[FTP_ARG_MAX];
    char command[33];
};

struct ftp_file {
    enum ftp_file_action action;
    enum ftp_state state;
    const struct ftp_record *record;
    const uint8_t *data;
    uint64_t offset;
    uint32_t length;
};

struct ftp_config {
    uint32_t sessions;
    uint64_t tsc_hz, expect_ttl, file_limit;
    uint16_t user_limit, name_limit, arg_limit;
    bool commands;
    bool (*emit)(void *, const struct ftp_record *);
    void (*inspect)(void *, struct dp_flow *, uint8_t, const struct detect_buf *);
    void (*file)(void *, const struct ftp_file *);
    void (*parent)(void *, struct dp_flow *, uint64_t);
    void *arg;
};

struct ftp_stats {
    uint64_t session_full, transaction_full, line_full, expectation_full, expectation_busy,
        expectation_expired, file_limit, event_drop, gaps, control_retry_full;
};

struct ftp_expect_table;
struct ftp_worker;
struct ftp_session;

struct ftp_parser_entry {
    const struct proto_parser *parser;
    bool (*probe)(const uint8_t *, uint32_t, uint8_t);
    struct ftp_session *(*session_init)(struct ftp_worker *, struct dp_flow *, enum ftp_kind,
                                        const struct pkt_meta *, const uint8_t *, uint32_t);
    void (*gap)(struct ftp_session *, uint64_t);
    void (*session_free)(struct ftp_session *, enum ftp_state, uint64_t);
    const uint16_t *buffers;
    size_t buffer_count;
};

extern const struct ftp_parser_entry ftp_parser_registry[2];

void ftp_config_default(struct ftp_config *, uint64_t);
struct ftp_expect_table *ftp_expect_create(uint32_t);
void ftp_expect_destroy(struct ftp_expect_table *);
struct ftp_worker *ftp_worker_create(const struct ftp_config *, struct ftp_expect_table *);
void ftp_worker_destroy(struct ftp_worker *);
const struct ftp_stats *ftp_worker_stats(const struct ftp_worker *);
size_t ftp_session_size(void);

struct ftp_session *ftp_session_init(struct ftp_worker *, struct dp_flow *, enum ftp_kind,
                                     const struct pkt_meta *, const uint8_t *, uint32_t);
void ftp_session_free(struct ftp_session *, enum ftp_state, uint64_t);
void ftp_gap(struct ftp_session *, uint64_t);
enum proto_parse_status ftp_process(struct ftp_session *, const uint8_t *, uint32_t, uint8_t,
                                    uint64_t);
bool ftp_packet_direction(const struct ftp_session *, const struct pkt_flow_key *, uint8_t *);
struct ftp_session *ftp_attach_packet(struct ftp_worker *, struct pkt_meta *, const uint8_t *,
                                      uint32_t);
void ftp_expect_tick(struct ftp_worker *, uint64_t, uint32_t);
size_t ftp_record_event(const struct ftp_record *, uint64_t, uint16_t, uint8_t *, size_t);

#endif
