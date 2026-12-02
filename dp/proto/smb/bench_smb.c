/* SMB 解析微基准：Tree Connect 与 Read 往返、文件还原吞吐。author : devin_ai */

#include "smb_test.h"

#include <rte_cycles.h>

#define ROUNDS 200000U

static void file_bytes(void *arg, const struct smb_file_chunk *c)
{
    if (c->phase == SMB_FILE_DATA) {
        *(uint64_t *)arg += c->len;
    }
}

static uint32_t hdr(uint8_t *p, uint16_t cmd, uint32_t flags, uint64_t mid, uint32_t body)
{
    memset(p, 0, 68U);
    p[3] = (uint8_t)(64U + body);
    p[2] = (uint8_t)((64U + body) >> 8U);
    p[1] = (uint8_t)((64U + body) >> 16U);
    memcpy(p + 4U, "\xfeSMB", 4U);
    p[8] = 64U;
    p[16] = (uint8_t)cmd;
    p[20] = (uint8_t)flags;
    for (unsigned i = 0U; i < 8U; ++i) {
        p[28U + i] = (uint8_t)(mid >> (8U * i));
    }
    p[44] = 1U;
    return 68U + body;
}

int main(void)
{
    if (smb_test_eal() < 0) {
        return 1;
    }
    const uint64_t hz = rte_get_tsc_hz();
    struct smb_config cfg;
    smb_config_default(&cfg, hz);
    cfg.sessions = 2U;
    uint64_t bytes = 0U;
    cfg.file = file_bytes;
    cfg.arg = &bytes;
    struct smb_worker *w = smb_worker_create(&cfg);
    struct pkt_meta meta;
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    smb_test_key(&meta, 0U, 40000U, 445U);
    struct smb_session *s = w == NULL ? NULL : smb_session_init(w, &flow, &meta);
    if (s == NULL) {
        return 1;
    }
    static uint8_t req[256], rsp[160], big[1460];
    static const uint8_t path[] = {'\\', 0, '\\', 0, 's', 0, '\\', 0, 'x', 0};
    const uint32_t rsp_len = hdr(rsp, 3U, 1U, 0U, 16U);
    rsp[68] = 16U;
    const uint64_t start = rte_get_tsc_cycles();
    for (unsigned i = 0U; i < ROUNDS; ++i) {
        const uint32_t req_len = hdr(req, 3U, 0U, i, 8U + sizeof(path));
        req[68] = 9U;
        req[72] = 72U;
        req[74] = sizeof(path);
        memcpy(req + 76, path, sizeof(path));
        (void)hdr(rsp, 3U, 1U, i, 16U);
        rsp[68] = 16U;
        (void)smb_process(s, req, req_len, 0U, i);
        (void)smb_process(s, rsp, rsp_len, 1U, i);
    }

    (void)hdr(req, 5U, 0U, ROUNDS, 56U);
    memset(req + 68U, 0, 56U);
    req[68] = 57U;
    (void)smb_process(s, req, 124U, 0U, 0U);
    (void)hdr(rsp, 5U, 1U, ROUNDS, 88U);
    rsp[68] = 89U;
    rsp[132] = 7U;
    (void)smb_process(s, rsp, 156U, 1U, 0U);
    memset(req + 68U, 0, 48U);
    req[68] = 49U;
    req[72] = 0x00U;
    req[73] = 0x04U;
    req[84] = 7U;
    big[68] = 17U;
    big[70] = 80U;
    big[73] = 0x04U;
    const uint64_t next = rte_get_tsc_cycles();
    for (unsigned i = 0U; i < ROUNDS; ++i) {
        const uint32_t req_len = hdr(req, 8U, 0U, ROUNDS + 1U + i, 48U);
        const uint32_t read_len = hdr(big, 8U, 1U, ROUNDS + 1U + i, 16U + 1024U);
        (void)smb_process(s, req, req_len, 0U, i);
        (void)smb_process(s, big, read_len, 1U, i);
    }
    const uint64_t end = rte_get_tsc_cycles();
    printf("SMB context: %zu B; Tree Connect: %.1f ns/packet; Read + file hook: %.1f ns/packet\n",
           smb_session_size(), (double)(next - start) * 1e9 / (2U * ROUNDS) / (double)hz,
           (double)(end - next) * 1e9 / (2U * ROUNDS) / (double)hz);
    smb_session_free(s, SMB_INCOMPLETE, ROUNDS);
    smb_worker_destroy(w);
    (void)rte_eal_cleanup();
    return bytes == 1024ULL * ROUNDS ? 0 : 1;
}
