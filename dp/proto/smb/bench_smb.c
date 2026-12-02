/* SMB 解析微基准：Tree Connect 往返及大 Read 应答跳过路径。author : devin_ai */

#include "smb_test.h"

#include <rte_cycles.h>

#define ROUNDS 200000U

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
    struct smb_worker *w = smb_worker_create(&cfg);
    struct pkt_meta meta;
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    smb_test_key(&meta, 0U, 40000U, 445U);
    struct smb_session *s = w == NULL ? NULL : smb_session_init(w, &flow, &meta);
    if (s == NULL) {
        return 1;
    }
    static uint8_t req[256], rsp[128], big[1460];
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
    const uint64_t next = rte_get_tsc_cycles();
    (void)hdr(big, 8U, 1U, 1U, 0x100000U);
    (void)smb_process(s, big, 68U, 1U, 0U);
    for (unsigned i = 0U; i < ROUNDS; ++i) {
        (void)smb_process(s, big, sizeof(big), 1U, i);
    }
    const uint64_t end = rte_get_tsc_cycles();
    printf("SMB context: %zu B; Tree Connect: %.1f ns/packet; bulk skip: %.1f ns/packet\n",
           smb_session_size(), (double)(next - start) * 1e9 / (2U * ROUNDS) / (double)hz,
           (double)(end - next) * 1e9 / ROUNDS / (double)hz);
    smb_session_free(s, SMB_INCOMPLETE, ROUNDS);
    smb_worker_destroy(w);
    (void)rte_eal_cleanup();
    return 0;
}
