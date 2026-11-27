#ifndef PROBE_TCP_REASM_STAGE_H
#define PROBE_TCP_REASM_STAGE_H

#include "dp_stage.h"
#include "tcp_reasm.h"

/* 流的重组状态由同一个 worker 管理。 / A flow stays with one reassembly worker. */
struct tcp_reasm_stage_state {
    struct tcp_reasm_worker *worker;
    uint64_t invalid;
    uint64_t fin;
    uint64_t rst;
    uint32_t timer_budget; /* 0 使用默认单次扫描上限。 / Zero selects default per-tick budget. */
} __rte_cache_aligned;

extern const struct dp_stage dp_tcp_reasm_stage;

#endif
