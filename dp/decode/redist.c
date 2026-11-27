#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "reasm.h"

#include <stdio.h>
#include <string.h>

#include <rte_malloc.h>
#include <rte_ring.h>

int dp_decode_redist_init(struct dp_decode_redist *redist, const char *prefix, uint16_t workers,
                          uint32_t ring_size, int socket_id)
{
    if (redist == NULL || prefix == NULL || workers == 0U ||
        workers > DP_DECODE_REDIST_MAX_WORKERS || ring_size < 2U ||
        (ring_size & (ring_size - 1U)) != 0U) {
        return -1;
    }
    memset(redist, 0, sizeof(*redist));
    redist->rings = rte_zmalloc_socket(
        "decode_redist", (size_t)workers * workers * sizeof(*redist->rings), 0, socket_id);
    if (redist->rings == NULL) {
        return -1;
    }
    redist->workers = workers;
    for (uint16_t from = 0; from < workers; ++from) {
        for (uint16_t to = 0; to < workers; ++to) {
            char name[RTE_RING_NAMESIZE];
            if (from == to) {
                continue;
            }
            int n = snprintf(name, sizeof(name), "%s_%u_%u", prefix, from, to);
            struct rte_ring *ring = NULL;
            if (n > 0 && (size_t)n < sizeof(name)) {
                ring = rte_ring_create(name, ring_size, socket_id, RING_F_SP_ENQ | RING_F_SC_DEQ);
            }
            if (ring == NULL) {
                dp_decode_redist_free(redist);
                return -1;
            }
            redist->rings[(uint32_t)from * workers + to] = ring;
        }
    }
    return 0;
}

void dp_decode_redist_free(struct dp_decode_redist *redist)
{
    if (redist == NULL || redist->rings == NULL) {
        return;
    }
    for (uint32_t i = 0; i < (uint32_t)redist->workers * redist->workers; ++i) {
        struct rte_ring *ring = redist->rings[i];
        void *packet;
        if (ring == NULL) {
            continue;
        }
        while (rte_ring_dequeue(ring, &packet) == 0) {
            rte_pktmbuf_free(packet);
        }
        rte_ring_free(ring);
    }
    rte_free(redist->rings);
    memset(redist, 0, sizeof(*redist));
}

bool dp_decode_worker_redist(struct dp_decode_worker *worker, struct dp_decode_redist *redist,
                             uint16_t index)
{
    if (worker == NULL || redist == NULL || redist->rings == NULL || index >= redist->workers) {
        return false;
    }
    worker->redist = redist;
    worker->index = index;
    worker->poll_from = 0U;
    return true;
}

uint16_t dp_decode_redist_poll(struct dp_decode_worker *worker, struct rte_mbuf **packets,
                               uint16_t max)
{
    if (worker == NULL || worker->redist == NULL || packets == NULL ||
        worker->redist->workers == 0U) {
        return 0U;
    }
    struct dp_decode_redist *r = worker->redist;
    uint16_t n = r->workers;
    uint16_t got = 0U;
    for (uint16_t k = 0; k < n && got < max; ++k) {
        uint16_t from = (uint16_t)((worker->poll_from + k) % n);
        if (from == worker->index) {
            continue;
        }
        got = (uint16_t)(got + rte_ring_dequeue_burst(r->rings[(uint32_t)from * n + worker->index],
                                                      (void **)(packets + got), max - got, NULL));
    }
    worker->poll_from = (uint16_t)((worker->poll_from + 1U) % n);
    worker->counters.redist_received += got;
    return got;
}

void dp_decode_redist_send(struct dp_decode_worker *worker, struct rte_mbuf **packets,
                           uint8_t *next, const uint16_t *dest, uint16_t count, uint32_t pending)
{
    struct dp_decode_redist *r = worker->redist;
    struct rte_mbuf *group[DP_MAX_BURST] = {NULL};
    uint16_t index[DP_MAX_BURST];
    while (pending != 0U) {
        uint16_t first = (uint16_t)__builtin_ctz(pending);
        uint16_t target = dest[first];
        uint16_t grouped = 0U;
        for (uint16_t i = first; i < count; ++i) {
            if ((pending & (1U << i)) != 0U && dest[i] == target) {
                group[grouped] = packets[i];
                index[grouped++] = i;
                pending &= ~(1U << i);
            }
        }
        struct rte_ring *ring = r->rings[(uint32_t)worker->index * r->workers + target];
        uint16_t sent = (uint16_t)rte_ring_enqueue_burst(ring, (void **)group, grouped, NULL);
        for (uint16_t k = 0; k < grouped; ++k) {
            next[index[k]] = DP_NEXT_DROP;
            if (k < sent) {
                packets[index[k]] = NULL;
            }
        }
        worker->counters.redirected += sent;
        worker->counters.redist_full += (uint16_t)(grouped - sent);
    }
}
