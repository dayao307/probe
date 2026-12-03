/* 分段、缺口和话单编码模糊测试。 */
#include "auth_test.h"

#include <stdlib.h>

static struct auth_worker *worker;
static uint32_t previous;

static bool record(void *arg, const struct auth_record *r)
{
    (void)arg;
    uint8_t event[8192];
    if (r->txn_seq <= previous || (r->result != AUTH_UNKNOWN && r->state != AUTH_COMPLETE) ||
        auth_record_event(r, r->tsc, 0U, event, sizeof(event)) == 0U) {
        abort();
    }
    previous = r->txn_seq;
    return true;
}

static void inspect(void *arg, struct dp_flow *f, uint8_t dir, const struct detect_buf *b)
{
    (void)arg;
    (void)f;
    if (dir > 1U || !detect_buf_valid(b)) {
        abort();
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (auth_test_eal() < 0) {
        abort();
    }
    struct auth_config cfg;
    auth_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.emit = record;
    cfg.inspect = inspect;
    worker = auth_worker_create(&cfg);
    if (worker == NULL) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
    if (len > 65536U) {
        return 0;
    }
    previous = 0U;
    const struct auth_entry *entry = &auth_registry[FUZZ_AUTH_PROTO];
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    struct pkt_meta meta = {
        .key = {.l4_proto = FUZZ_AUTH_PROTO == AUTH_RADIUS ||
                                    (FUZZ_AUTH_PROTO == AUTH_KERBEROS && len && (data[0] & 4U))
                                ? 17U
                                : 6U}};
    struct auth_session *s = entry->session_init(worker, FUZZ_AUTH_PROTO, &flow, &meta);
    if (s == NULL) {
        abort();
    }
    for (size_t i = 0U; len - i >= 3U;) {
        const uint8_t ctl = data[i++];
        const size_t want = (size_t)data[i] * 256U + data[i + 1U];
        i += 2U;
        const uint32_t n = (uint32_t)RTE_MIN(want, len - i);
        meta.timestamp_tsc = i;
        if (ctl == 0xffU) {
            entry->gap(s, i);
        } else {
            const uint8_t dir = ctl & 1U;
            (void)entry->probe(data + i, n, dir);
            const uint32_t split = (ctl & 2U) != 0U && n > 1U ? 1U + (ctl >> 2U) % (n - 1U) : n;
            (void)auth_feed(s, &meta, dir, data + i, split);
            if (split < n) {
                (void)auth_feed(s, &meta, dir, data + i + split, n - split);
            }
        }
        i += n;
    }
    entry->session_free(s, AUTH_TIMEOUT, len);
    return 0;
}
