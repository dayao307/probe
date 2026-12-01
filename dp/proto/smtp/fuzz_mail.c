/* 邮件解析 libFuzzer 入口：首字节选择协议、方向、切分点与 gap。author : devin_ai */
#define _GNU_SOURCE

#include "mail.h"
#include "mail_test.h"

#include <stdlib.h>

#include "event.h"

static struct mail_worker *worker;
static uint8_t event[DP_EVENT_MAX_BYTES], scratch[DP_EVENT_MAX_BYTES];
static uint64_t fuzz_file_id, fuzz_file_off;
static unsigned fuzz_open_files;

static bool emit(void *arg, const struct mail_record *r)
{
    (void)arg;
    if (mail_record_event(r, r->tsc, 0U, event, sizeof(event), scratch, sizeof(scratch)) == 0U) {
        abort();
    }
    return true;
}

static bool emit_auth(void *arg, const struct mail_auth_record *r)
{
    (void)arg;
    if (mail_auth_event(r, r->tsc, 0U, event, sizeof(event), scratch, sizeof(scratch)) == 0U) {
        abort();
    }
    return true;
}

static void on_inspect(void *arg, const struct dp_flow *flow, uint8_t dir,
                       const struct detect_buf *buf)
{
    (void)arg;
    (void)flow;
    (void)dir;
    if (!detect_buf_valid(buf)) {
        abort();
    }
}

static uint64_t on_file(void *arg, const struct mail_file_event *ev)
{
    (void)arg;
    if (ev->type == MAIL_FILE_BEGIN) {
        if (fuzz_open_files != 0U) {
            abort();
        }
        fuzz_open_files++;
        fuzz_file_id++;
        if (fuzz_file_id == 0U) {
            fuzz_file_id = 1U;
        }
        fuzz_file_off = 0U;
        return fuzz_file_id;
    }
    if (fuzz_open_files == 0U || ev->file_id != fuzz_file_id) {
        abort();
    }
    if (ev->type == MAIL_FILE_DATA) {
        if (ev->offset != fuzz_file_off) {
            abort();
        }
        fuzz_file_off += ev->length;
    } else if (ev->type == MAIL_FILE_END) {
        if (ev->size != fuzz_file_off) {
            abort();
        }
        fuzz_open_files--;
    }
    return 0U;
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (mail_test_eal() < 0) {
        return -1;
    }
    struct mail_config config;
    mail_config_default(&config, 1000U);
    config.sessions = 1U;
    config.emit = emit;
    config.emit_auth = emit_auth;
    config.inspect = on_inspect;
    config.file = on_file;
    worker = mail_worker_create(&config);
    if (worker == NULL) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint16_t apps[] = {MAIL_SMTP_APP_ID, MAIL_POP3_APP_ID, MAIL_IMAP_APP_ID};
    if (size < 2U || size > PROTO_PARSER_MAX_INPUT) {
        return 0;
    }
    const uint8_t control = *data++;
    size--;
    const uint16_t app = apps[(control & 3U) % 3U];
    const uint8_t dir = (control >> 2U) & 1U;
    const uint32_t split = (uint32_t)((control >> 4U) * size / 16U);
    struct dp_flow flow = {0};
    /* 输入按 0xff 字节切换方向，模拟交互式会话。 */
    uint8_t cur = dir;
    uint32_t start = 0U;
    for (uint32_t i = 0U; i <= size; i++) {
        if (i == size || data[i] == 0xffU || i == split) {
            if (i > start) {
                (void)mail_tcp_stream(worker, &flow, app, data + start, i - start, cur, i + 1U);
            }
            if (i < size && data[i] == 0xffU) {
                cur ^= 1U;
                start = i + 1U;
            } else {
                start = i;
            }
            if (i == split && (control & 8U) != 0U) {
                mail_tcp_gap(worker, &flow, cur, 7U, i + 1U);
            }
        }
    }
    mail_flow_close(worker, &flow, size + 2U);
    if (fuzz_open_files != 0U) {
        abort();
    }
    return 0;
}
