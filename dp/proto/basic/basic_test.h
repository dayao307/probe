/* author : devin_ai */
#ifndef PROBE_BASIC_TEST_H
#define PROBE_BASIC_TEST_H

#include <sched.h>
#include <stdio.h>

#include <rte_common.h>
#include <rte_eal.h>

static inline int basic_test_eal(void)
{
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *argv[] = {"basic-test",     "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                    "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(argv) - 1, argv);
}

#endif
