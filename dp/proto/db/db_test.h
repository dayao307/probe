/* T38 测试 EAL 和会话装配。author : devin_ai */
#ifndef PROBE_DB_TEST_H
#define _GNU_SOURCE
#define PROBE_DB_TEST_H

#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <rte_eal.h>
#include "db.h"

static inline int db_test_eal(void)
{
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *argv[] = {"db-test",        "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                    "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(argv) - 1, argv);
}

#endif
