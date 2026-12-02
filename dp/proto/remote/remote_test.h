/* T37 测试用 EAL 和注册回调封装。author : devin_ai */
#ifndef PROBE_REMOTE_TEST_H
#define _GNU_SOURCE
#define PROBE_REMOTE_TEST_H

#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <rte_eal.h>
#include "remote.h"

static inline int remote_test_eal(void)
{
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *argv[] = {"remote-test",    "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                    "--no-telemetry", "--log-level=3", NULL};
    return rte_eal_init((int)RTE_DIM(argv) - 1, argv);
}

static inline enum proto_parse_status remote_feed(enum remote_proto type, struct dp_flow *flow,
                                                  uint8_t dir, const uint8_t *p, uint32_t len,
                                                  uint64_t tsc)
{
    struct pkt_meta meta = {.timestamp_tsc = tsc};
    struct proto_parse_ctx ctx = {
        .flow = flow, .meta = &meta, .session_state = flow->cl2.parser_state};
    return proto_parser_run(remote_registry[type].parser, &ctx, p, len, dir);
}

#endif
