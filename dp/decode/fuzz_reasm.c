#define _GNU_SOURCE

#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_eal.h>
#include <rte_mempool.h>

#include "decode.h"

#define FUZZ_POOL 127U
#define FUZZ_FRAMES 8U

static struct rte_mempool *g_pool;
static struct dp_decode_reasm_entry g_entries[4];
static struct dp_decode_frag g_frags[4 * 4];
static struct dp_decode_escape g_escapes[4];
static struct dp_decode_worker g_worker;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", sched_getcpu());
    char *eal[] = {"fuzz-decode-reasm", "--lcores",       cores,           "--no-huge", "--no-pci",
                   "--no-shconf",       "--no-telemetry", "--log-level=1", NULL};
    if (rte_eal_init((int)(sizeof(eal) / sizeof(eal[0]) - 1U), eal) < 0) {
        abort();
    }
    g_pool = rte_pktmbuf_pool_create("fuzz_reasm", FUZZ_POOL, 0U, PKT_META_PRIV_SIZE,
                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (g_pool == NULL) {
        abort();
    }
    return 0;
}

/* 输入：[2B 长度][1B 拆段点][帧]...，最多 8 帧；逐帧经重组阶段，结束后必须无 mbuf 泄漏。 /
 * Input: [2B length][1B split][frame]... up to 8 frames; no mbuf may leak afterwards. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct dp_decode_reasm_config config = {.entries = g_entries,
                                            .frags = g_frags,
                                            .entry_count = 4U,
                                            .max_frags = 4U,
                                            .timeout_ms = 1U,
                                            .escapes = g_escapes,
                                            .escape_capacity = 4U};
    if (!dp_decode_worker_init(&g_worker, NULL, 0U, 0U, 0U, false) ||
        !dp_decode_reasm_attach(&g_worker, &config, 1000000U)) {
        abort();
    }
    struct dp_stage_ctx ctx = {.user_data = &g_worker};
    size_t pos = 0U;
    for (unsigned n = 0; n < FUZZ_FRAMES && size - pos >= 3U; ++n) {
        uint16_t length = (uint16_t)(data[pos] << 8 | data[pos + 1U]) % 1500U;
        uint16_t split = data[pos + 2U];
        pos += 3U;
        if (length > size - pos) {
            length = (uint16_t)(size - pos);
        }
        struct rte_mbuf *head = rte_pktmbuf_alloc(g_pool);
        struct rte_mbuf *tail = rte_pktmbuf_alloc(g_pool);
        if (head == NULL || tail == NULL) {
            abort();
        }
        uint16_t first = split < length ? split : length;
        memcpy(rte_pktmbuf_append(head, first), data + pos, first);
        if (first < length) {
            memcpy(rte_pktmbuf_append(tail, (uint16_t)(length - first)), data + pos + first,
                   length - first);
            (void)rte_pktmbuf_chain(head, tail);
        } else {
            rte_pktmbuf_free(tail);
        }
        pos += length;
        struct pkt_meta *meta = pkt_meta_from_mbuf(head);
        memset(meta, 0, sizeof(*meta));
        meta->timestamp_tsc = n * 300U;
        uint8_t next;
        if (dp_decode_stage.process(&ctx, &head, 1U, &next) != 1U) {
            abort();
        }
        if (head != NULL) {
            meta = pkt_meta_from_mbuf(head);
            if (next == DP_NEXT_CONTINUE &&
                (meta->payload_offset > head->pkt_len ||
                 meta->payload_length > head->pkt_len - meta->payload_offset)) {
                abort();
            }
            rte_pktmbuf_free(head);
        } else if (next != DP_NEXT_DROP) {
            abort();
        }
        struct dp_decode_escape event;
        while (dp_decode_escape_pop(&g_worker, &event)) {
            if (event.kind == DP_ESCAPE_NONE || event.kind > DP_ESCAPE_FRAG_LENGTH) {
                abort();
            }
        }
    }
    dp_decode_worker_flush(&g_worker);
    if (rte_mempool_avail_count(g_pool) != FUZZ_POOL) {
        abort();
    }
    return 0;
}
