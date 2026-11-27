#ifndef PROBE_FLOW_TEST_SUPPORT_H
#define PROBE_FLOW_TEST_SUPPORT_H

#include <sched.h>
#include <stdio.h>

#include <rte_eal.h>

#include "flow_table.h"

static inline int flow_test_eal(const char *memory)
{
    char lcores[32];
    int cpu = sched_getcpu();
    char *argv[] = {"flow-test",   "--lcores",       lcores, "--no-huge",    "--no-pci",
                    "--no-shconf", "--no-telemetry", "-m",   (char *)memory, NULL};

    if (cpu < 0 || snprintf(lcores, sizeof(lcores), "0@%d", cpu) < 0) {
        return -1;
    }
    return rte_eal_init((int)(RTE_DIM(argv) - 1U), argv);
}

static inline struct flow_worker_params flow_test_params(uint32_t capacity)
{
    return (struct flow_worker_params){.tsc_hz = 1U,
                                       .capacity = capacity,
                                       .tcp_timeout = 120U,
                                       .udp_timeout = 3U,
                                       .icmp_timeout = 5U,
                                       .other_timeout = FLOW_TIMEOUT_MAX,
                                       .socket_id = SOCKET_ID_ANY};
}

static inline void flow_test_meta(struct pkt_meta *meta, uint32_t id, uint64_t tsc, bool reverse)
{
    meta->key = (struct pkt_flow_key){.ip_version = 4U, .l4_proto = 6U};
    meta->timestamp_tsc = tsc;
    meta->key.address.ipv4.src = rte_cpu_to_be_32(reverse ? id : 0U);
    meta->key.address.ipv4.dst = rte_cpu_to_be_32(reverse ? 0U : id);
    meta->key.src_port = rte_cpu_to_be_16(reverse ? 80U : 1234U);
    meta->key.dst_port = rte_cpu_to_be_16(reverse ? 1234U : 80U);
}

#endif
