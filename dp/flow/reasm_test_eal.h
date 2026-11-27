#ifndef PROBE_REASM_TEST_EAL_H
#define PROBE_REASM_TEST_EAL_H

#include <sched.h>
#include <stdio.h>

#include <rte_eal.h>

static inline int reasm_test_eal_init(char *name)
{
    int cpu = sched_getcpu();
    if (cpu < 0) {
        return -1;
    }
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char *args[] = {name,          "--lcores",       cores,           "--no-huge", "--no-pci",
                    "--no-shconf", "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)(sizeof(args) / sizeof(args[0]) - 1U), args);
}

#endif
