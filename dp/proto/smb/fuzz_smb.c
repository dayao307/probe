/* SMB libFuzzer harness：任意切分、缺口与检测/话单回调不变量。author : devin_ai */

#include "smb_test.h"

#include <stdlib.h>

static struct smb_worker *worker;

static bool record(void *arg, const struct smb_record *r)
{
    (void)arg;
    uint8_t event[8192];
    if (r->txn_seq == 0U || smb_record_event(r, r->tsc, 0U, event, sizeof(event)) == 0U) {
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

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (smb_test_eal() < 0) {
        abort();
    }
    struct smb_config config;
    smb_config_default(&config, 1000U);
    config.sessions = 2U;
    config.user_limit = 7U;
    config.share_limit = 33U;
    config.emit = record;
    config.inspect = inspect;
    worker = smb_worker_create(&config);
    if (worker == NULL) {
        abort();
    }
    return 0;
}

/* 输入格式：每段 [ctl][len_hi][len_lo][data...]；ctl bit0 方向，ctl==0xff 触发缺口。 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
    if (len > 65536U) {
        return 0;
    }
    struct dp_flow flow;
    struct pkt_meta m;
    dp_flow_init(&flow, 0U, 1U);
    smb_test_key(&m, 0U, 40000U, 445U);
    m.flow = &flow;
    struct smb_session *s = smb_attach_packet(worker, &m);
    if (s == NULL) {
        abort();
    }
    size_t pos = 0U;
    for (unsigned i = 0U; len - pos >= 3U && i < 1024U; ++i) {
        const uint8_t ctl = data[pos];
        const uint32_t n = (uint32_t)data[pos + 1U] << 8U | data[pos + 2U];
        pos += 3U;
        const uint32_t take = n < len - pos ? n : (uint32_t)(len - pos);
        if (ctl == 0xffU) {
            smb_gap(s, 2U + i);
        }
        (void)smb_process(s, data + pos, take, ctl & 1U, 2U + i);
        pos += take;
    }
    smb_session_free(s, (data[0] & 2U) != 0U ? SMB_TIMEOUT : SMB_COMPLETE, 4096U);
    return 0;
}
