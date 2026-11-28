#define _GNU_SOURCE

#include "dns.h"
#include "test_support.h"

#include <stdlib.h>

#include "event.h"

static struct dns_worker *worker;
static const struct dns_parser_entry *entry;
static uint8_t event[DP_EVENT_MAX_BYTES], scratch[DP_EVENT_MAX_BYTES];

static bool emit(void *arg, const struct dns_record *record)
{
    (void)arg;
    if (dns_record_event(record, record->tsc, 0U, event, sizeof(event), scratch, sizeof(scratch)) ==
        0U) {
        abort();
    }
    return true;
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (dns_test_eal() < 0) {
        return -1;
    }
    struct dns_config config;
    dns_config_default(&config, 1000U);
    config.udp_sessions = config.tcp_sessions = 1U;
    config.emit = emit;
    worker = dns_worker_create(&config);
    if (worker == NULL) {
        abort();
    }
    entry = dns_parser_lookup(DNS_APP_ID);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2U || size > PROTO_PARSER_MAX_INPUT) {
        return 0;
    }
    uint8_t control = *data++;
    size--;
    uint8_t dir = (control >> 1U) & 1U;
    struct dp_flow flow = {0};
    if ((control & 1U) == 0U) {
        struct dns_session *session = entry->session_init(worker, &flow, DNS_UDP);
        struct pkt_meta meta = {.timestamp_tsc = 1U};
        struct proto_parse_ctx ctx = {.flow = &flow, .meta = &meta, .session_state = session};
        if (dir != 0U) {
            (void)proto_parser_run(entry->parser, &ctx, dns_test_query, sizeof(dns_test_query), 0U);
        }
        (void)proto_parser_run(entry->parser, &ctx, data, size, dir);
    } else {
        uint32_t split = (control >> 3U) % size;
        if (split != 0U) {
            (void)dns_tcp_stream(worker, &flow, data, split, dir, 1U);
        }
        if ((control & 4U) != 0U) {
            dns_tcp_gap(worker, &flow, 2U);
        }
        (void)dns_tcp_stream(worker, &flow, data + split, size - split, dir, 3U);
    }
    dns_flow_close(worker, &flow, 3003U);
    return 0;
}
