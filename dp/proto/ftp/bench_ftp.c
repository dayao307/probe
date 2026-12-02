#include "ftp_test.h"

#include <rte_cycles.h>

#define ROUNDS 200000U

int main(void)
{
    if (ftp_test_eal() < 0) {
        return 1;
    }
    const uint64_t hz = rte_get_tsc_hz();
    struct ftp_config cfg;
    ftp_config_default(&cfg, hz);
    cfg.sessions = 4U;
    struct ftp_expect_table *table = ftp_expect_create(16U);
    struct ftp_worker *w = ftp_worker_create(&cfg, table);
    if (w == NULL || table == NULL) {
        return 1;
    }
    struct pkt_meta meta;
    struct dp_flow tcp, udp, child;
    dp_flow_init(&tcp, 0U, 1U);
    dp_flow_init(&udp, 0U, 2U);
    dp_flow_init(&child, 0U, 3U);
    ftp_test_key(&meta, 6U, 0U, 40000U, 21U);
    struct ftp_session *ctl = ftp_session_init(w, &tcp, FTP_CONTROL, &meta, NULL, 0U);
    ftp_test_key(&meta, 17U, 0U, 40000U, 69U);
    static const uint8_t req[] = "\0\1x\0octet";
    struct ftp_session *request = ftp_session_init(w, &udp, TFTP_REQUEST, &meta, req, sizeof(req));
    if (ctl == NULL || request == NULL ||
        ftp_process(request, req, sizeof(req), 0U, 1U) != PROTO_PARSE_OK) {
        return 1;
    }
    uint8_t data[516] = {0U, 3U, 0U, 1U};
    ftp_test_key(&meta, 17U, 1U, 40000U, 40001U);
    struct ftp_session *transfer =
        ftp_session_init(w, &child, TFTP_DATA, &meta, data, sizeof(data));
    if (transfer == NULL) {
        return 1;
    }
    const uint64_t start = rte_get_tsc_cycles();
    static const uint8_t cmd[] = "NOOP\r\n", reply[] = "200 OK\r\n";
    for (unsigned i = 0U; i < ROUNDS; ++i) {
        (void)ftp_process(ctl, cmd, sizeof(cmd) - 1U, 0U, i);
        (void)ftp_process(ctl, reply, sizeof(reply) - 1U, 1U, i);
    }
    const uint64_t next = rte_get_tsc_cycles();
    for (unsigned i = 1U; i <= ROUNDS; ++i) {
        data[2] = (uint8_t)(i >> 8U);
        data[3] = (uint8_t)i;
        (void)ftp_process(transfer, data, sizeof(data), 1U, i);
    }
    const uint64_t end = rte_get_tsc_cycles();
    printf("FTP/TFTP context: %zu B; FTP control: %.1f ns/packet; TFTP DATA: %.1f ns/packet\n",
           ftp_session_size(), (double)(next - start) * 1e9 / (2U * ROUNDS) / (double)hz,
           (double)(end - next) * 1e9 / ROUNDS / (double)hz);
    ftp_session_free(transfer, FTP_INCOMPLETE, ROUNDS + 1U);
    ftp_session_free(request, FTP_INCOMPLETE, ROUNDS + 1U);
    ftp_session_free(ctl, FTP_INCOMPLETE, ROUNDS + 1U);
    ftp_worker_destroy(w);
    ftp_expect_destroy(table);
    (void)rte_eal_cleanup();
    return 0;
}
