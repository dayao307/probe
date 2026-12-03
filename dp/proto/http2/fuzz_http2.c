/* author : devin_ai */
#include "http2_internal.h"

#include <stdlib.h>

#include "event.h"

static void field(void *ctx, const uint8_t *n, uint32_t nn, const uint8_t *v, uint32_t nv)
{
    uint32_t *sum = ctx;
    *sum += (nn == 0U ? 0U : n[RTE_MIN(nn, HPACK_CAPTURE_CAP) - 1U]) +
            (nv == 0U ? 0U : v[RTE_MIN(nv, HPACK_CAPTURE_CAP) - 1U]);
}

static void emit(void *arg, const struct http2_txn *t)
{
    (void)arg;
    uint8_t out[DP_EVENT_MAX_BYTES];
    uint32_t written;
    if (!http2_encode(t, 0U, out, sizeof(out), &written)) {
        abort();
    }
}

static void detect(void *arg, const struct http_detect_ctx *e)
{
    (void)arg;
    for (unsigned i = 0U; i < e->count; ++i) {
        if (!detect_buf_valid(&e->bufs[i])) {
            abort();
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *p, size_t n)
{
    if (n == 0U || n > 65536U) {
        return 0;
    }
    const uint8_t mode = *p++;
    --n;
    if (mode == 0U) {
        struct hpack h;
        uint32_t sum = 0U;
        hpack_init(&h);
        (void)hpack_decode(&h, p, (uint32_t)n, field, &sum);
        return 0;
    }
    struct http2_session s;
    static struct http_worker worker;
    static bool ready;
    if (!ready) {
        const struct http_config inflate_cfg = {.max_output = 65536U};
        ready = http_worker_init(&worker, &inflate_cfg);
        if (!ready) {
            abort();
        }
    }
    const struct http2_config cfg = {.emit = emit,
                                     .detect = detect,
                                     .header_max = 512U,
                                     .request_body_max = 512U,
                                     .inflate_worker = &worker};
    http2_init(&s, &cfg, 13U);
    if (mode == 1U) {
        static const uint8_t settings[9] = {0U, 0U, 0U, 4U};
        (void)http2_parse(&s, http2_preface, sizeof(http2_preface), PKT_DIR_C2S, 0U);
        (void)http2_parse(&s, settings, sizeof(settings), PKT_DIR_C2S, 1U);
        (void)http2_parse(&s, settings, sizeof(settings), PKT_DIR_S2C, 2U);
    }
    (void)http2_probe(p, (uint32_t)n);
    for (uint32_t i = 0U; n != 0U; ++i) {
        const uint8_t action = *p++;
        --n;
        if (action == 255U) {
            http2_gap(&s, 1U);
            break;
        }
        const uint32_t take = RTE_MIN((uint32_t)n, action >> 1U);
        const enum proto_parse_status rc = http2_parse(&s, p, take, action & 1U, i);
        if (rc == PROTO_PARSE_REJECT || rc == PROTO_PARSE_LIMIT) {
            break;
        }
        p += take;
        n -= take;
    }
    http2_end(&s, HTTP_TXN_INCOMPLETE);
    if (worker.free_count != HTTP_INFLATE_SLOTS) {
        abort();
    }
    return 0;
}
