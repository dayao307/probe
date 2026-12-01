#include "ftp_test.h"

#include <stdlib.h>

struct fixture {
    struct ftp_worker *worker;
    uint64_t offset;
    bool open;
};

static struct fixture fx;

static bool record(void *arg, const struct ftp_record *r)
{
    (void)arg;
    uint8_t event[4096];
    if (ftp_record_event(r, r->tsc, 0U, event, sizeof(event)) == 0U) {
        abort();
    }
    return true;
}

static void inspect(void *arg, struct dp_flow *flow, uint8_t dir, const struct detect_buf *buffer)
{
    (void)arg;
    (void)flow;
    if (dir > 1U || !detect_buf_valid(buffer)) {
        abort();
    }
}

static void file(void *arg, const struct ftp_file *evt)
{
    struct fixture *f = arg;
    if ((evt->action == FTP_FILE_BEGIN && f->open) ||
        (evt->action != FTP_FILE_BEGIN && (!f->open || evt->offset != f->offset))) {
        abort();
    }
    f->open = evt->action != FTP_FILE_END;
    f->offset = evt->offset + evt->length;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (ftp_test_eal() < 0) {
        abort();
    }
    struct ftp_config config;
    ftp_config_default(&config, 1000U);
    config.sessions = 4U;
    config.commands = true;
    config.emit = record;
    config.inspect = inspect;
    config.file = file;
    config.arg = &fx;
    struct ftp_expect_table *table = ftp_expect_create(8U);
    fx.worker = ftp_worker_create(&config, table);
    if (fx.worker == NULL || table == NULL) {
        abort();
    }
    return 0;
}

static void input(struct ftp_session *s, const char *text, uint8_t dir)
{
    (void)ftp_process(s, (const uint8_t *)text, (uint32_t)strlen(text), dir, 1U);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
    if (len == 0U || len > 65536U) {
        return 0;
    }
    struct dp_flow ctl, child;
    struct pkt_meta m;
    struct ftp_session *s, *ds = NULL;
    dp_flow_init(&ctl, 0U, 1U);
    dp_flow_init(&child, 0U, 2U);
    if ((data[0] & 1U) == 0U) {
        ftp_test_key(&m, 6U, 0U, 40000U, 21U);
        m.flow = &ctl;
        s = ftp_attach_packet(fx.worker, &m, NULL, 0U);
        if ((data[0] & 2U) != 0U) {
            input(s, "USER probe\r\n", 0U);
            input(s, "331 Pass\r\n", 1U);
            input(s, "PASS redacted\r\nEPSV\r\n", 0U);
            input(s, "230 OK\r\n229 (|||40001|)\r\n", 1U);
            input(s, "RETR name.bin\r\n", 0U);
            ftp_test_key(&m, 6U, 0U, 40000U, 40001U);
            ds = ftp_session_init(fx.worker, &child, FTP_DATA, &m, NULL, 0U);
            (void)ftp_process(ds, data + 1U, (uint32_t)(len - 1U), 1U, 1U);
        }
        size_t pos = 1U;
        for (unsigned i = 0U; pos < len && i < 512U; ++i) {
            const uint8_t cmd = data[pos++];
            const size_t n = (cmd >> 2U) + 1U < len - pos ? (cmd >> 2U) + 1U : len - pos;
            (void)ftp_process(s, data + pos, (uint32_t)n, cmd & 1U, 2U + i);
            if (cmd == 0xffU) {
                ftp_gap(s, 2U + i);
            }
            pos += n;
        }
    } else {
        static const uint8_t request[] = "\0\1x\0octet\0blksize\0"
                                         "512";
        const bool seeded = (data[0] & 2U) != 0U;
        const uint8_t *req = seeded ? request : data + 1U;
        const uint32_t size = seeded ? sizeof(request) : (uint32_t)(len - 1U);
        ftp_test_key(&m, 17U, 0U, 40000U, 69U);
        m.flow = &ctl;
        m.timestamp_tsc = 1U;
        s = ftp_attach_packet(fx.worker, &m, req, size);
        ftp_test_key(&m, 17U, 1U, 40000U, 40001U);
        m.timestamp_tsc = 2U;
        static const uint8_t oack[] = "\0\6blksize\0"
                                      "512";
        if (seeded) {
            ds = ftp_session_init(fx.worker, &child, TFTP_DATA, &m, oack, sizeof(oack));
            (void)ftp_process(ds, oack, sizeof(oack), 1U, 2U);
        } else {
            ds =
                ftp_session_init(fx.worker, &child, TFTP_DATA, &m, data + 1U, (uint32_t)(len - 1U));
        }
        size_t pos = 1U;
        for (unsigned i = 0U; len - pos >= 3U && i < 512U; ++i) {
            const uint8_t dir = data[pos] & 1U;
            const uint32_t n = (uint32_t)data[pos + 1U] << 8U | data[pos + 2U];
            pos += 3U;
            if (n > len - pos) {
                break;
            }
            (void)ftp_process(ds, data + pos, n, dir, 3U + i);
            pos += n;
        }
    }
    ftp_session_free(ds, FTP_COMPLETE, 600U);
    ftp_session_free(s, FTP_TIMEOUT, 600U);
    ftp_expect_tick(fx.worker, 31000U, 8U);
    if (fx.open) {
        abort();
    }
    return 0;
}
