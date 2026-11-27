#ifndef PROBE_PCAP_TEST_SUPPORT_H
#define PROBE_PCAP_TEST_SUPPORT_H

/* 测试与基准共用：EAL 初始化、报文构造。 / Shared test helpers: EAL init and packet builder. */
#include <sched.h>
#include <stdio.h>
#include <string.h>

#include <rte_eal.h>
#include <rte_mbuf.h>

#include "dp_pcap.h"

static inline int pcap_test_eal(const char *program, const char *memory)
{
    char lcores[32];
    int cpu = sched_getcpu();
    char *argv[] = {(char *)program, "--lcores",       lcores, "--no-huge",    "--no-pci",
                    "--no-shconf",   "--no-telemetry", "-m",   (char *)memory, NULL};

    if (cpu < 0 || snprintf(lcores, sizeof(lcores), "0@%d", cpu) < 0) {
        return -1;
    }
    return rte_eal_init((int)(RTE_DIM(argv) - 1U), argv);
}

static inline struct rte_mempool *pcap_test_pool(const char *name, unsigned int count)
{
    return rte_pktmbuf_pool_create(name, count, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE,
                                   SOCKET_ID_ANY);
}

static inline void pcap_test_store48(uint8_t *bytes, uint64_t value)
{
    for (unsigned int i = 0U; i < 6U; i++) {
        bytes[i] = (uint8_t)(value >> (8U * i));
    }
}

/* 构造 IPv4/TCP 报文，载荷首字节为 tag。 / Build an IPv4/TCP packet tagged by its payload. */
static inline struct rte_mbuf *pcap_test_packet(struct rte_mempool *pool, struct dp_flow *flow,
                                                uint16_t length, uint64_t tsc, uint32_t tag)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    struct pkt_meta *meta;
    uint8_t *data;

    if (m == NULL) {
        return NULL;
    }
    data = (uint8_t *)rte_pktmbuf_append(m, length);
    if (data == NULL) {
        rte_pktmbuf_free(m);
        return NULL;
    }
    memset(data, (int)(tag & 0xFFU), length);
    if (length >= 4U) {
        memcpy(data, &tag, sizeof(tag));
    }
    meta = rte_mbuf_to_priv(m);
    memset(meta, 0, sizeof(*meta));
    meta->flow = flow;
    meta->timestamp_tsc = tsc;
    meta->key.ip_version = 4U;
    meta->key.l4_proto = 6U;
    meta->key.address.ipv4.src = rte_cpu_to_be_32(0x0A000001U);
    meta->key.address.ipv4.dst = rte_cpu_to_be_32(0xC0000201U);
    meta->key.src_port = rte_cpu_to_be_16(40000U);
    meta->key.dst_port = rte_cpu_to_be_16(80U);
    if (flow != NULL) {
        uint64_t packets = 0U;

        for (unsigned int i = 0U; i < 6U; i++) {
            packets |= (uint64_t)flow->cl0.packets[0][i] << (8U * i);
        }
        pcap_test_store48(flow->cl0.packets[0], packets + 1U);
    }
    return m;
}

#endif
