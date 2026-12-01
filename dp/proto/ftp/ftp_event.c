#include "ftp.h"

#include <string.h>

#include "event.h"
#include "gen/xdr_fields.h"

static void hex_id(uint8_t *out, uint64_t id)
{
    const char hex[] = "0123456789abcdef";
    for (unsigned i = 0U; i < 16U; ++i) {
        out[15U - i] = (uint8_t)hex[id & 15U];
        id >>= 4U;
    }
}

static void le(uint8_t *out, uint64_t value, unsigned n)
{
    for (unsigned i = 0U; i < n; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8U;
    }
}

#define FIELD(id, p, n) (tlvs[count++] = (struct dp_event_tlv){DP_XDR_FTP_FIELD_##id, n, p})
#define TEXT(id, s) FIELD(id, (const uint8_t *)(s), (uint16_t)strlen(s))
#define VALUE(id, buf, v)                                                                          \
    do {                                                                                           \
        le(buf, v, sizeof(buf));                                                                   \
        FIELD(id, buf, sizeof(buf));                                                               \
    } while (0)

size_t ftp_record_event(const struct ftp_record *r, uint64_t ts_ns, uint16_t lcore, uint8_t *output,
                        size_t cap)
{
    static const char *const states[] = {"complete", "incomplete", "gap", "timeout"};
    static const char *const events[] = {"login", "transfer", "command"};
    static const char *const modes[] = {"", "active", "passive", "tftp"};
    if (r == NULL || output == NULL || cap < DP_EVENT_HEADER_SIZE ||
        (unsigned)r->state >= sizeof(states) / sizeof(states[0]) ||
        (unsigned)r->event >= sizeof(events) / sizeof(events[0]) ||
        (unsigned)r->mode >= sizeof(modes) / sizeof(modes[0]) ||
        r->user.len > sizeof(r->username) || r->name.len > sizeof(r->filename) ||
        r->argument.len > sizeof(r->arg)) {
        return 0U;
    }
    struct dp_event_tlv tlvs[17];
    size_t count = 0U;
    uint8_t seq[4], reply[2], size[8], resp[8], tag[16], ts[8];
    const uint8_t truncated = 1U;
    TEXT(RECORD_TYPE, "ftp");
    VALUE(TXN_SEQ, seq, r->txn_seq);
    TEXT(TXN_STATE, states[r->state]);
    VALUE(TS, ts, ts_ns);
    TEXT(FTP_EVENT, events[r->event]);
    if (r->user.len != 0U || r->user.truncated) {
        FIELD(FTP_USER, r->username, r->user.len);
        if (r->user.truncated) {
            FIELD(FTP_USER_TRUNCATED, &truncated, 1U);
        }
    }
    if (r->event == FTP_COMMAND) {
        const char *end = memchr(r->command, 0, sizeof(r->command));
        if (end == NULL) {
            return 0U;
        }
        FIELD(FTP_COMMAND, (const uint8_t *)r->command, (uint16_t)(end - r->command));
        if (r->argument.len != 0U || r->argument.truncated) {
            FIELD(FTP_ARG, r->arg, r->argument.len);
        }
        if (r->argument.truncated) {
            FIELD(FTP_ARG_TRUNCATED, &truncated, 1U);
        }
    }
    if (r->has_reply) {
        VALUE(FTP_REPLY_CODE, reply, r->reply);
        VALUE(RESP_TIME_MS, resp, r->resp_ms);
    }
    if (r->event == FTP_TRANSFER) {
        if (r->name.len != 0U || r->name.truncated) {
            FIELD(FTP_FILE_NAME, r->filename, r->name.len);
        }
        if (r->name.truncated) {
            FIELD(FTP_FILE_NAME_TRUNCATED, &truncated, 1U);
        }
        if (r->has_size) {
            VALUE(FTP_FILE_SIZE, size, r->file_size);
        }
        TEXT(FTP_TRANSFER_DIR, r->direction == FTP_DOWNLOAD ? "download" : "upload");
        if (r->mode != FTP_NO_MODE) {
            TEXT(FTP_MODE, modes[r->mode]);
        }
        if (r->data_session_id != 0U) {
            hex_id(tag, r->data_session_id);
            FIELD(FTP_DATA_SESSION_ID, tag, sizeof(tag));
        }
    }
    size_t written;
    if (dp_event_tlvs_encode(output + DP_EVENT_HEADER_SIZE, cap - DP_EVENT_HEADER_SIZE, tlvs, count,
                             &written) != DP_EVENT_OK) {
        return 0U;
    }
    const struct dp_event_header header = {.magic = DP_EVENT_MAGIC,
                                           .version = DP_EVENT_VERSION,
                                           .type = DP_EVENT_XDR,
                                           .length = DP_EVENT_HEADER_SIZE + written,
                                           .lcore_id = lcore,
                                           .tsc = r->tsc,
                                           .session_id = r->session_id};
    return dp_event_header_encode(output, &header) == DP_EVENT_OK ? header.length : 0U;
}
