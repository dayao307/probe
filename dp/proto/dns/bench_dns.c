#define _GNU_SOURCE

#include "dns.h"
#include "test_support.h"

#include <rte_cycles.h>

int main(void)
{
    if (dns_test_eal() < 0) {
        return 1;
    }
    struct dns_config cfg;
    dns_config_default(&cfg, rte_get_timer_hz());
    cfg.udp_sessions = 1U;
    cfg.tcp_sessions = 0U;
    struct dns_worker *worker = dns_worker_create(&cfg);
    struct dp_flow flow = {0};
    const struct dns_parser_entry *entry = dns_parser_lookup(DNS_APP_ID);
    struct dns_session *session = entry->session_init(worker, &flow, DNS_UDP);
    if (session == NULL) {
        dns_worker_destroy(worker, 0U);
        (void)rte_eal_cleanup();
        return 1;
    }
    struct pkt_meta meta = {0};
    struct proto_parse_ctx ctx = {.flow = &flow, .meta = &meta, .session_state = session};
    const unsigned rounds = 1000000U;
    uint64_t start = rte_get_timer_cycles();
    for (unsigned i = 0U; i < rounds; i++) {
        (void)proto_parser_run(entry->parser, &ctx, dns_test_query, sizeof(dns_test_query), 0U);
        (void)proto_parser_run(entry->parser, &ctx, dns_test_response, sizeof(dns_test_response),
                               1U);
    }
    uint64_t elapsed = rte_get_timer_cycles() - start;
    printf("DNS UDP: %.2f ns/packet; session UDP=%zu B TCP=%zu B\n",
           (double)elapsed * 1e9 / (2.0 * rounds * cfg.tsc_hz), dns_session_bytes(DNS_UDP),
           dns_session_bytes(DNS_TCP));
    const struct dns_stats *stats = dns_worker_stats(worker);
    bool ok = stats->messages == 2U * rounds && stats->unpaired == 0U && stats->evicted == 0U;
    dns_worker_destroy(worker, 0U);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
