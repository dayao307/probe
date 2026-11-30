#ifndef PROBE_DNS_TEST_SUPPORT_H
#define PROBE_DNS_TEST_SUPPORT_H

#include <sched.h>
#include <stdio.h>

#include <rte_eal.h>

static inline int dns_test_eal(void)
{
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", sched_getcpu());
    char *args[] = {"dns-test",    "--lcores",       cores,           "--no-huge", "--no-pci",
                    "--no-shconf", "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(args) - 1, args);
}

static const uint8_t dns_test_query[] = {
    0, 23, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
};
static const uint8_t dns_test_response[] = {
    0, 23, 0x81, 0x80, 0,    1,  0, 1, 0, 0, 0, 0, 1, 'A', 4, 'T', 'E', 'S', 'T', 0,
    0, 1,  0,    1,    0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60,  0, 4,   192, 0,   2,   1,
};

#endif
