#ifndef PROBE_DP_OVERLOAD_H
#define PROBE_DP_OVERLOAD_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#define DP_OVERLOAD_SAMPLE_MS 100U
#define DP_OVERLOAD_RECOVERY_MS 30000U

/* 各级动作累积，告警输出不受影响 / Levels are cumulative and never disable alerts. */
enum dp_overload_level {
    DP_OVERLOAD_NORMAL,
    DP_OVERLOAD_NO_PCAP,
    DP_OVERLOAD_SHALLOW_DETECTION,
    DP_OVERLOAD_BYPASS,
    DP_OVERLOAD_SAMPLE_SESSIONS,
};

/* 最近采样的压力来源 / Pressure sources in the last sample. */
enum dp_overload_signal {
    DP_OVERLOAD_RX_BACKLOG = 1U << 0,
    DP_OVERLOAD_RX_MISSED = 1U << 1,
    DP_OVERLOAD_RING_BACKLOG = 1U << 2,
};

/* 单写者状态机；业务阶段可读取发布的等级 / Single-writer state, with a published level. */
struct dp_overload {
    _Atomic uint32_t level;
    uint64_t quiet_since_ms;
    uint64_t last_sample_ms;
    uint64_t transitions;
    bool quiet;
    bool paused;
};

/* 每端口丢包计数基线 / Per-port RX missed counter baseline. */
struct dp_overload_rx {
    uint64_t missed;
    bool valid;
};

void dp_overload_init(struct dp_overload *overload);
/* 暂停恢复，保留已累计的无压力时间 / Pause recovery without losing accrued quiet time. */
void dp_overload_pause(struct dp_overload *overload);
/* 采样按单调时间排序；无有效样本时不恢复 / Samples are monotonic; unknowns block recovery. */
void dp_overload_update(struct dp_overload *overload, uint64_t now_ms, uint32_t signals,
                        bool complete);
/* 初读、读失败后首读及计数器重置只建立基线 / First read, read after failure and reset rebase. */
bool dp_overload_rx_missed(struct dp_overload_rx *rx, bool valid, uint64_t missed);
uint32_t dp_overload_level(const struct dp_overload *overload);

#endif
