/* 三个数据库协议共用分段、缺口、编码不变量。author : devin_ai */
#include "db_test.h"

#include <stdlib.h>

static struct db_worker *worker;
static uint32_t previous;

static bool record(void *arg, const struct db_record *r)
{
    (void)arg;
    uint8_t event[8192];
    if (r->txn_seq <= previous || (r->encrypted && (r->statement || r->sql.len != 0U)) ||
        db_record_event(r, r->tsc, 0U, event, sizeof(event)) == 0U) {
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
    if (db_test_eal() < 0) {
        abort();
    }
    struct db_config cfg;
    db_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.emit = record;
    cfg.inspect = inspect;
    worker = db_worker_create(&cfg);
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
    const struct db_entry *entry = &db_registry[FUZZ_DB_PROTO];
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    struct pkt_meta meta = {.key = {.l4_proto = 6U}};
    struct db_session *s = entry->session_init(worker, FUZZ_DB_PROTO, &flow, &meta);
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
            (void)db_feed(s, &meta, dir, data + i, split);
            if (split < n) {
                (void)db_feed(s, &meta, dir, data + i + split, n - split);
            }
        }
        i += n;
    }
    entry->session_free(s, DB_TIMEOUT, len);
    return 0;
}
