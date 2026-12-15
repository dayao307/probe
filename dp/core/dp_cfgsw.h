#ifndef PROBE_DP_CFGSW_H
#define PROBE_DP_CFGSW_H

/*
 * T20 RCU 配置切换（实现方案 3.14 节 DP-IF-01、DP-REL-06）。
 *
 * 可热切换的运行期配置即公共接口 struct dp_config（config.h）。管理线程是唯一写者：
 *   1. 以当前版本为底解析 runtime.* 键，dp_config_valid 校验，失败保持旧版本并回报（回滚）；
 *   2. 拷贝到空闲槽（固定 DP_CFGSW_SLOTS 个，缓存行对齐，不在运行期分配内存），版本号加一；
 *   3. dp_config_publish 以 release 语义原子替换全局指针；
 *   4. rte_rcu_qsbr_start 取令牌，等待全部已注册数据面核报告静默点（限时，非无限阻塞）；
 *   5. 宽限期结束后旧槽清零（version = 0，读到即为释放后使用）并回到空闲；超时则留待
 *      dp_cfgsw_poll 在后续管理周期非阻塞回收，期间该槽不复用。
 * 读者（Worker）每轮轮询用 dp_cfgsw_current（acquire）取指针，在本核下一次静默点之前有效，
 * 不加锁、不写共享数据。
 *
 * T20 RCU configuration switching (design 3.14, DP-IF-01, DP-REL-06).
 * The hot-swappable runtime configuration is the public struct dp_config. The management thread
 * is the only writer: parse runtime.* keys on top of the current version and validate (on failure
 * keep the old version and report: rollback); copy into a free slot (fixed DP_CFGSW_SLOTS,
 * cache-aligned, no runtime allocation) with version + 1; publish with release semantics; take an
 * rte_rcu_qsbr token and wait (bounded) until every registered data-plane core reports a
 * quiescent state; then zero the old slot (version 0 marks use-after-free) and free it. On timeout
 * the slot stays retired and is reclaimed later by dp_cfgsw_poll without blocking.
 * Readers (workers) load the pointer with acquire once per poll round; it stays valid until the
 * reader's next quiescent state. No locks, no shared writes on the read side.
 */

#include <stdbool.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <rte_common.h>
#include <rte_rcu_qsbr.h>

#include "config.h"

#define DP_CFGSW_SLOTS 4U
#define DP_CFGSW_ERR_MAX 160U
#define DP_CFGSW_MAX_TEXT 65536U
#define DP_CFGSW_MAX_LINE 512U
#define DP_CFGSW_MAX_FLOW_TIMEOUT_S (7U * 24U * 3600U)

/* runtime.* 键的默认值 / Defaults of runtime.* keys. */
#define DP_CFGSW_DEFAULT_FLOW_TIMEOUT_S 300U
#define DP_CFGSW_DEFAULT_MAX_PARSE_BYTES 65536U
#define DP_CFGSW_DEFAULT_MAX_EVENT_TLVS 64U

/* 切换结果 / Switch result. */
enum dp_cfgsw_status {
    /* 已生效且旧版本已回收 / Applied and the old version reclaimed. */
    DP_CFGSW_OK = 0,
    /* 已生效，旧版本等待宽限期，稍后由 dp_cfgsw_poll 回收 / Applied, old version pending. */
    DP_CFGSW_OK_PENDING,
    /* 新配置无效，保持旧版本 / Invalid candidate, old version kept. */
    DP_CFGSW_INVALID,
    /* 无空闲槽（旧版本仍在宽限期），保持旧版本 / No free slot, old version kept. */
    DP_CFGSW_BUSY,
};

/* 槽状态 / Slot state. */
enum dp_cfgsw_slot_state {
    DP_CFGSW_SLOT_FREE = 0,
    DP_CFGSW_SLOT_ACTIVE,
    DP_CFGSW_SLOT_RETIRED,
};

/* 一个配置槽，独占缓存行 / One configuration slot on its own cache line. */
struct dp_cfgsw_slot {
    struct dp_config config;
} __rte_cache_aligned;

/*
 * 配置切换器：store 由读者并发读取，其余字段只由管理线程访问。
 * Switcher: store is read concurrently by readers; other fields belong to the management thread.
 */
struct dp_cfgsw {
    struct dp_config_store store;
    /* NULL 表示没有并发读者（单线程/测试），旧版本立即回收。
     * NULL means no concurrent readers (single thread/tests): reclaim immediately. */
    struct rte_rcu_qsbr *qsbr;
    uint8_t state[DP_CFGSW_SLOTS];
    uint64_t token[DP_CFGSW_SLOTS];
    uint64_t switches;
    uint64_t failures;
    uint64_t reclaimed;
    uint64_t pending_timeouts;
    struct dp_cfgsw_slot slots[DP_CFGSW_SLOTS];
};

/* 填写 runtime 默认值（version = 1）/ Fill runtime defaults (version 1). */
void dp_cfgsw_defaults(struct dp_config *config);

/*
 * 应用单个 runtime.* 键：0 成功，-1 值无效或越界，-2 未知键。
 * Apply one runtime.* key: 0 ok, -1 invalid or out-of-range value, -2 unknown key.
 */
int dp_cfgsw_apply_kv(struct dp_config *config, const char *key, const char *value);

/*
 * 以 base 为底解析 "key = value" 文本（只接受 runtime.* 键，# 注释与空行忽略），并校验。
 * 成功返回 0 并写 out（version 保持 base 的值）；失败返回 -1 并写 error。
 * Parse "key = value" text on top of base (runtime.* keys only; comments and blank lines ignored)
 * and validate. Returns 0 and fills out (version kept from base), or -1 with error.
 */
int dp_cfgsw_parse(const struct dp_config *base, const char *text, size_t length,
                   struct dp_config *out, char *error, uint32_t capacity);

/* 初始化并发布 initial（版本强制为 1）/ Initialize and publish initial (version forced to 1). */
int dp_cfgsw_init(struct dp_cfgsw *sw, struct rte_rcu_qsbr *qsbr, const struct dp_config *initial,
                  char *error, uint32_t capacity);

/*
 * 管理线程：发布 candidate（版本 = 当前 + 1），最多等待 wait_us 微秒的宽限期。
 * Management thread: publish candidate (version = current + 1), waiting up to wait_us for the
 * grace period.
 */
enum dp_cfgsw_status dp_cfgsw_switch(struct dp_cfgsw *sw, const struct dp_config *candidate,
                                     uint64_t wait_us, char *error, uint32_t capacity);

/* dp_cfgsw_parse（以当前版本为底）+ dp_cfgsw_switch / Parse on top of current, then switch. */
enum dp_cfgsw_status dp_cfgsw_load_text(struct dp_cfgsw *sw, const char *text, size_t length,
                                        uint64_t wait_us, char *error, uint32_t capacity);

/* 非阻塞回收已过宽限期的旧槽，返回回收个数 / Reclaim retired slots past their grace period. */
uint32_t dp_cfgsw_poll(struct dp_cfgsw *sw);

/* 等待宽限期的槽数 / Number of retired slots awaiting their grace period. */
uint32_t dp_cfgsw_pending(const struct dp_cfgsw *sw);

/*
 * 读者：当前配置（acquire），在本核下一次静默点之前有效。
 * Reader: current configuration (acquire), valid until this core's next quiescent state.
 */
static inline const struct dp_config *dp_cfgsw_current(const struct dp_cfgsw *sw)
{
    return dp_config_load(&sw->store);
}

/*
 * 数据面核的读者状态（嵌入 Worker / pipeline 核，由所属核写，管理线程只读原子字段）。
 * Per-core reader state embedded in workers / pipeline cores: written by the owning core, the
 * management thread only reads the atomic fields.
 */
struct dp_cfgsw_reader {
    /* NULL 表示未接入配置切换 / NULL: configuration switching disabled. */
    const struct dp_cfgsw *sw;
    /* 非 NULL 时每轮在该 QSBR 上报告静默点；pipeline 核已向 pipeline QSBR 报告，置 NULL。
     * When non-NULL, report a quiescent state here each round; pipeline cores already report to
     * the pipeline QSBR and leave it NULL. */
    struct rte_rcu_qsbr *qsbr;
    uint32_t qsbr_id;
    /* 本轮使用的配置快照，下一次静默点前有效 / Snapshot valid until the next quiescent state. */
    const struct dp_config *config;
    /* 已生效的配置版本 / Version this core has adopted. */
    _Atomic uint32_t version_seen;
    /* 每轮轮询加一，管理线程据此判定核卡死 / Incremented per poll round for stall detection. */
    _Atomic uint64_t heartbeat;
    bool measure_busy;
    _Atomic uint64_t busy_tsc;
};

static inline void dp_cfgsw_record_busy(struct dp_cfgsw_reader *reader, uint64_t ticks)
{
    atomic_store_explicit(&reader->busy_tsc,
                          atomic_load_explicit(&reader->busy_tsc, memory_order_relaxed) + ticks,
                          memory_order_relaxed);
}

/* 接入配置切换（Worker 启动前调用）/ Attach a reader (before the core starts). */
void dp_cfgsw_reader_attach(struct dp_cfgsw_reader *reader, const struct dp_cfgsw *sw,
                            struct rte_rcu_qsbr *qsbr, uint32_t qsbr_id);
/* 所属核启动/退出时调用 / Called by the owning core at start / exit. */
void dp_cfgsw_reader_online(struct dp_cfgsw_reader *reader);
void dp_cfgsw_reader_offline(struct dp_cfgsw_reader *reader);

/*
 * 每轮轮询末尾调用：心跳加一、报告静默点、再取最新配置。只有所属核写这些字段，
 * 故心跳用 relaxed load + store 而非原子 RMW（x86 上 lock 前缀约 20 周期）。
 * Called at the end of each poll round: heartbeat + 1, quiescent state, then reload the
 * configuration. Single writer, so heartbeat uses relaxed load + store instead of an atomic RMW.
 */
static inline void dp_cfgsw_reader_round(struct dp_cfgsw_reader *reader)
{
    const struct dp_config *config;

    atomic_store_explicit(&reader->heartbeat,
                          atomic_load_explicit(&reader->heartbeat, memory_order_relaxed) + 1U,
                          memory_order_relaxed);
    if (reader->sw == NULL) {
        return;
    }
    if (reader->qsbr != NULL) {
        rte_rcu_qsbr_quiescent(reader->qsbr, reader->qsbr_id);
    }
    /* 槽可能被复用为新版本，版本号每轮都写，不能只按指针变化判断。 */
    config = dp_cfgsw_current(reader->sw);
    reader->config = config;
    atomic_store_explicit(&reader->version_seen, config->version, memory_order_relaxed);
}

const char *dp_cfgsw_status_name(enum dp_cfgsw_status status);

#endif
