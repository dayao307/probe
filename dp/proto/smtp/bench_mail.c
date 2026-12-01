/* 邮件解析微基准：完整 SMTP 事务逐包解析耗时。author : devin_ai */
#define _GNU_SOURCE

#include "mail.h"
#include "mail_test.h"

#include <string.h>

#include <rte_cycles.h>

static const char *const packets[][2] = {
    {"MAIL FROM:<alice@example.test>\r\n", "250 OK\r\n"},
    {"RCPT TO:<bob@example.test>\r\n", "250 OK\r\n"},
    {"DATA\r\n", "354 go ahead\r\n"},
    {"From: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: =?UTF-8?B?5rWL6K+V?="
     "\r\nMessage-ID: <1@example.test>\r\n\r\nhello\r\n.\r\n",
     "250 queued\r\n"},
};

int main(void)
{
    if (mail_test_eal() < 0) {
        return 1;
    }
    struct mail_config cfg;
    mail_config_default(&cfg, rte_get_timer_hz());
    cfg.sessions = 1U;
    struct mail_worker *worker = mail_worker_create(&cfg);
    struct dp_flow flow = {0};
    const unsigned rounds = 200000U;
    unsigned sent = 0U;
    const uint64_t start = rte_get_timer_cycles();
    for (unsigned i = 0U; worker != NULL && i < rounds; i++) {
        for (unsigned p = 0U; p < RTE_DIM(packets); p++) {
            for (unsigned d = 0U; d < 2U; d++) {
                (void)mail_tcp_stream(worker, &flow, MAIL_SMTP_APP_ID,
                                      (const uint8_t *)packets[p][d],
                                      (uint32_t)strlen(packets[p][d]), (uint8_t)d, i);
                sent++;
            }
        }
    }
    const uint64_t elapsed = rte_get_timer_cycles() - start;
    bool ok = worker != NULL;
    if (ok) {
        printf("MAIL SMTP: %.2f ns/packet; session=%zu B\n",
               (double)elapsed * 1e9 / ((double)sent * (double)cfg.tsc_hz), mail_session_bytes());
        const struct mail_stats *stats = mail_worker_stats(worker);
        ok = stats->mails == rounds && stats->evicted == 0U && stats->unpaired == 0U;
        mail_flow_close(worker, &flow, rounds);
    }
    mail_worker_destroy(worker, rounds);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
