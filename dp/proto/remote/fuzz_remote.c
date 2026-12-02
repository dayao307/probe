/* 四个 libFuzzer 目标共用分段与事件不变量。author : devin_ai */

#include "remote_test.h"
#include <stdlib.h>

static struct remote_worker *worker;
static unsigned emissions;

static bool record(void *arg, const struct remote_record *r)
{
    (void)arg;
    uint8_t event[4096];
    if (++emissions > 2U || r->txn_seq != 1U ||
        remote_record_event(r, r->tsc, 0U, event, sizeof(event)) == 0U) {
        abort();
    }
    return true;
}

static void inspect(void *arg, struct dp_flow *flow, uint8_t dir, const struct detect_buf *b)
{
    (void)arg;
    (void)flow;
    if (dir > 1U || !detect_buf_valid(b)) {
        abort();
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    if (remote_test_eal() < 0) {
        abort();
    }
    struct remote_config cfg;
    remote_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.limits[REMOTE_USER] = 7U;
    cfg.emit = record;
    cfg.inspect = inspect;
    worker = remote_worker_create(&cfg);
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
    emissions = 0U;
    const enum remote_proto type = FUZZ_REMOTE_PROTO;
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    const struct pkt_meta meta = {.key = {.l4_proto = 6U}};
    struct remote_session *s = remote_session_init(worker, type, &flow, &meta);
    if (s == NULL) {
        abort();
    }
    for (size_t i = 0U; len - i >= 3U;) {
        const uint8_t ctl = data[i++];
        const size_t requested = (size_t)data[i] * 256U + data[i + 1U];
        i += 2U;
        const uint32_t n = (uint32_t)RTE_MIN(requested, len - i);
        if (ctl == 0xffU) {
            remote_gap(s, i);
        } else {
            (void)remote_registry[type].probe(data + i, n, ctl & 1U);
            if ((ctl & 2U) != 0U && n > 1U) {
                const uint32_t split = 1U + (ctl >> 2U) % (n - 1U);
                (void)remote_feed(type, &flow, ctl & 1U, data + i, split, i);
                (void)remote_feed(type, &flow, ctl & 1U, data + i + split, n - split, i);
            } else {
                (void)remote_feed(type, &flow, ctl & 1U, data + i, n, i);
            }
        }
        i += n;
    }
    remote_session_free(s, REMOTE_TIMEOUT, len);
    return 0;
}
