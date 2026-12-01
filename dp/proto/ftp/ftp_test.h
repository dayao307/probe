#ifndef PROBE_FTP_TEST_H
#define _GNU_SOURCE
#define PROBE_FTP_TEST_H

#include <sched.h>
#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_eal.h>

#include "ftp.h"

static inline int ftp_test_eal(void)
{
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *argv[] = {"ftp-test",       "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                    "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(argv) - 1, argv);
}

static inline void ftp_test_key(struct pkt_meta *m, uint8_t proto, uint8_t dir, uint16_t client,
                                uint16_t server)
{
    memset(m, 0, sizeof(*m));
    m->direction = dir;
    m->key.ip_version = 4U;
    m->key.l4_proto = proto;
    m->key.address.ipv4.src = rte_cpu_to_be_32(dir == 0U ? 0xc0000202U : 0xc0000201U);
    m->key.address.ipv4.dst = rte_cpu_to_be_32(dir == 0U ? 0xc0000201U : 0xc0000202U);
    m->key.src_port = rte_cpu_to_be_16(dir == 0U ? client : server);
    m->key.dst_port = rte_cpu_to_be_16(dir == 0U ? server : client);
}

#endif
