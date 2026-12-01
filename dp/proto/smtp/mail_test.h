/* 测试、回放、基准共用的 EAL 初始化。author : devin_ai */
#ifndef PROBE_MAIL_TEST_H
#define PROBE_MAIL_TEST_H

#include <sched.h>
#include <stdio.h>

#include <rte_eal.h>

static inline int mail_test_eal(void)
{
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", sched_getcpu());
    char *args[] = {"mail-test",   "--lcores",       cores,           "--no-huge", "--no-pci",
                    "--no-shconf", "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(args) - 1, args);
}

#endif
