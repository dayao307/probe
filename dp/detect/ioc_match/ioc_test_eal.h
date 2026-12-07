/* author : devin_ai */
#ifndef PROBE_IOC_TEST_EAL_H
#define PROBE_IOC_TEST_EAL_H

#include <sched.h>
#include <stdio.h>

#include <rte_eal.h>

static inline int ioc_test_eal_init(char *name)
{
    const int cpu = sched_getcpu();
    if (cpu < 0) {
        return -1;
    }
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char *args[] = {name,  "--lcores", cores,         "--no-huge",      "-m",
                    "192", "--no-pci", "--no-shconf", "--no-telemetry", "--log-level=3",
                    NULL};
    return rte_eal_init((int)(RTE_DIM(args) - 1U), args);
}

#endif
