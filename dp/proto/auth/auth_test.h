/* 认证解析器测试环境。 */
#ifndef PROBE_AUTH_TEST_H
#define _GNU_SOURCE
#define PROBE_AUTH_TEST_H

#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <rte_eal.h>
#include "auth.h"

static inline int auth_test_eal(void)
{
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *argv[] = {"auth-test",      "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                    "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(argv) - 1, argv);
}

#endif
