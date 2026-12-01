#ifndef PROBE_FTP_INT_H
#define PROBE_FTP_INT_H

#include <sys/types.h>

#include <rte_mempool.h>

#include "ftp.h"

#define FTP_LINE_MAX 4096U
#define FTP_EXPECT_WAYS 4U
#define FTP_CONTROL_RETRIES 64U
#define TFTP_BLOCK_DEFAULT 512U
#define TFTP_BLOCK_MAX 65464U
#define TFTP_REQUEST_MAX 512U
#define FTP_NO_REPLY UINT32_MAX
#define SLOT_FREE UINT64_C(0)
#define SLOT_BUSY UINT64_C(1)
#define SLOT_READY UINT64_C(2)
#define SLOT_MASK UINT64_C(3)

enum ftp_verb {
    CMD_OTHER,
    CMD_USER,
    CMD_PASS,
    CMD_ACCT,
    CMD_PORT,
    CMD_PASV,
    CMD_EPSV,
    CMD_RETR,
    CMD_STOR,
    CMD_STOU,
    CMD_APPE,
    CMD_REST,
    CMD_AUTH
};

struct ftp_transfer {
    struct ftp_record record;
    uint64_t offset;
    uint16_t block_size;
};

struct ftp_lease {
    uint32_t slot;
    uint64_t generation;
};

struct ftp_route {
    uint8_t client[16], server[16];
    uint16_t port;
    uint8_t ip, proto;
    bool client_port;
};

struct ftp_slot {
    _Atomic uint64_t state;
    uint64_t deadline, data_end, control_end;
    struct ftp_route route;
    struct ftp_transfer transfer;
    void (*file_end)(void *, const struct ftp_file *);
    void *file_arg;
    uint64_t file_end_offset;
    bool file_capped;
    bool claimed, control_done, data_done;
    enum ftp_state control_state;
} __rte_cache_aligned;

struct ftp_expect_table {
    uint32_t slots;
    struct ftp_slot entries[];
} __rte_cache_aligned;

struct ftp_control_result {
    struct ftp_lease lease;
    uint64_t tsc;
    enum ftp_state state;
    uint16_t reply;
    bool tftp_request;
};

struct ftp_worker {
    struct ftp_config cfg;
    struct ftp_stats stats;
    struct ftp_expect_table *table;
    struct rte_mempool *pool;
    uint32_t next_expire;
    unsigned retry_head, retry_count;
    struct ftp_control_result retry[FTP_CONTROL_RETRIES];
} __rte_cache_aligned;

struct ftp_pending {
    struct ftp_lease lease;
    uint64_t start, offset;
    uint32_t seq;
    uint16_t port;
    enum ftp_verb verb;
    bool attempted;
    struct ftp_text arg;
    uint8_t text[FTP_ARG_MAX];
    char command[33];
};

struct ftp_line {
    uint16_t used;
    uint8_t data[FTP_LINE_MAX];
};

struct ftp_control {
    uint8_t head, count;
    uint16_t skipped, multiline, data_port;
    enum ftp_mode mode;
    bool greeted, login_pending;
    uint64_t restart, login_start;
    uint32_t login_seq;
    struct ftp_text user;
    uint8_t username[FTP_USER_MAX];
    struct ftp_pending pending[FTP_PENDING];
    struct ftp_line line[2];
};

struct ftp_data {
    struct ftp_transfer transfer;
    struct ftp_lease lease;
    uint64_t next_refresh;
    uint16_t next_block, last_block, request_length;
    uint8_t request_bytes[TFTP_REQUEST_MAX];
    bool opened, capped, terminal, negotiated, seen_data, initial_ack;
};

struct ftp_session {
    struct ftp_worker *worker;
    struct dp_flow *flow;
    struct ftp_route peers;
    uint16_t client_port, server_port;
    enum ftp_kind kind;
    bool stopped;
    union {
        struct ftp_control ctl;
        struct ftp_data data;
    } u;
} __rte_cache_aligned;

bool ftp_peers(const struct pkt_flow_key *, uint8_t, struct ftp_route *);
bool ftp_peers_equal(const struct ftp_route *, const struct ftp_route *);
struct ftp_lease ftp_publish(struct ftp_worker *, const struct ftp_route *,
                             const struct ftp_transfer *, uint64_t);
struct ftp_lease ftp_claim(struct ftp_worker *, const struct pkt_flow_key *, const uint8_t *,
                           uint32_t, uint64_t, uint64_t, struct ftp_transfer *, uint8_t *);
void ftp_control_done(struct ftp_session *, struct ftp_lease, enum ftp_state, uint16_t, uint64_t);
bool ftp_lease_live(struct ftp_worker *, struct ftp_lease, uint64_t);
void ftp_data_done(struct ftp_session *, enum ftp_state, uint32_t, uint64_t);
void ftp_data_refresh(struct ftp_session *, uint64_t);
void ftp_emit(struct ftp_worker *, const struct ftp_record *);
void ftp_inspect(struct ftp_session *, uint8_t, uint16_t, const uint8_t *, uint32_t, bool);
struct ftp_text ftp_copy(uint8_t *, uint16_t, const uint8_t *, uint32_t);
bool ftp_word(const uint8_t *, uint32_t, const char *);
uint16_t ftp_number(const uint8_t *, uint32_t);
uint64_t ftp_elapsed(const struct ftp_worker *, uint64_t, uint64_t);
void ftp_file_data(struct ftp_session *, uint8_t, const uint8_t *, uint32_t);
void ftp_file_end(struct ftp_session *, enum ftp_state);

bool ftp_control_probe(const uint8_t *, uint32_t, uint8_t);
enum proto_parse_status ftp_control_parse(struct ftp_session *, const uint8_t *, uint32_t, uint8_t,
                                          uint64_t);
void ftp_control_flush(struct ftp_session *, enum ftp_state, uint64_t);
bool tftp_probe(const uint8_t *, uint32_t, uint8_t);
bool tftp_server_start(const uint8_t *, uint32_t);
bool tftp_first(const struct ftp_transfer *, const uint8_t *, uint32_t);
enum proto_parse_status tftp_claim_data(struct ftp_session *, const uint8_t *, uint32_t, uint64_t,
                                        uint64_t);
enum proto_parse_status tftp_request(struct ftp_session *, const uint8_t *, uint32_t, uint8_t,
                                     uint64_t);
enum proto_parse_status tftp_data(struct ftp_session *, const uint8_t *, uint32_t, uint8_t,
                                  uint64_t);

#endif
