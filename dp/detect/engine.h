#ifndef PROBE_DETECT_ENGINE_H
#define PROBE_DETECT_ENGINE_H

/* author : devin_ai */

#include "detect_buf.h"
#include "dp_stage.h"
#include "rule.h"

#define ENGINE_BUFFER_COUNT ((uint32_t)RULE_BUFFER_FILE_DATA + 1U)
#define ENGINE_MAX_RULES 65536U
#define ENGINE_MAX_CANDIDATES 1024U
#define ENGINE_MAX_VIEWS 4U
#define ENGINE_PROFILE_PERIOD 1024U

struct engine_db;
struct engine_worker;
struct dp_flow;
struct pkt_meta;

/* 半开区间，偏移属于当前缓冲区 / Half-open range in the current buffer. */
struct engine_hit {
    uint32_t start, end;
    uint16_t buffer_id;
    uint8_t option;
};

struct engine_error {
    size_t rule_index;
    unsigned int option;
    const char *reason;
};

/* 仅由 Worker 所属线程读取 / Read only on the owning worker. */
struct engine_stats {
    uint64_t invalid_buffers;
    uint64_t truncated_buffers;
    uint64_t candidate_limits;
    uint64_t work_limits;
    uint64_t scan_errors;
    uint64_t flowbit_limits;
    uint64_t threshold_limits;
    uint64_t alerts;
};

/* 原始样本计数，不外推；按规则库索引读取 / Raw sample counts indexed by DB rule. */
struct engine_rule_profile {
    uint64_t checks, matches, cycles;
    uint32_t sid, rev;
};

enum engine_context_flag {
    ENGINE_STATE_KNOWN = 1U << 0,
    ENGINE_ESTABLISHED = 1U << 1,
    ENGINE_STREAM = 1U << 2,
    ENGINE_TIME_KNOWN = 1U << 3,
    ENGINE_TCP_FLAGS_KNOWN = 1U << 4,
};

/* 当前检测单元的快照；时间是单调纳秒 / Inspection snapshot with monotonic nanoseconds. */
struct engine_context {
    uint64_t time_ns;
    uint32_t flags;
    uint8_t tcp_flags;
};

/* 借用的字段仅在回调期间有效 / Borrowed fields are valid only during the callback. */
struct engine_alert {
    const struct pkt_meta *meta;
    const struct engine_hit *hits;
    uint64_t session_id;
    uint32_t sid, rev;
    enum rule_action action;
    struct rule_span msg, classtype;
    const uint8_t *rule_bytes;
    uint8_t hit_count;
};

typedef void (*engine_alert_fn)(void *arg, const struct engine_alert *alert);
typedef void (*engine_match_fn)(void *arg, uint32_t rule_index, const struct pkt_meta *meta,
                                const struct engine_context *context);

/* 只接收 T40 解析对象；其生命周期覆盖 DB / T40 parser output must outlive the DB. */
struct engine_db *engine_compile(const struct rule *const *rules, size_t count,
                                 struct engine_error *error);
void engine_db_destroy(struct engine_db *db);

/* 每 NUMA 实例预分配；共享表只由按入口序号提交的消费者访问。 */
struct engine_threshold_table;
struct engine_threshold_table *engine_threshold_create(int socket_id, bool hugepages);
void engine_threshold_destroy(struct engine_threshold_table *table);
bool engine_threshold_commit(struct engine_threshold_table *table, const struct engine_db *db,
                             uint32_t rule_index, const struct pkt_meta *meta,
                             const struct engine_context *context, struct engine_stats *stats);

/* 所属核匹配与回填；提交结果仅包含规则标识，不保留匹配缓冲区。 */
struct engine_worker *engine_worker_create_deferred(const struct engine_db *db, int socket_id,
                                                    bool hugepages, size_t flowbit_slots,
                                                    engine_match_fn match);
void engine_report_deferred(struct engine_worker *worker, uint32_t rule_index,
                            const struct pkt_meta *meta, engine_alert_fn emit, void *arg);

/* 管理面预建每核状态，生产用 NUMA 大页；测试可用普通对齐内存。
 * Preallocate worker state on NUMA hugepages, or aligned memory for offline tests.
 */
struct engine_worker *engine_worker_create(const struct engine_db *db, int socket_id,
                                           bool hugepages);
/* 显式指定每 worker 的 flowbit 槽数；规则使用 flowbits 时须大于零。
 * Set per-worker flowbit slots explicitly; must be nonzero if rules use flowbits.
 */
struct engine_worker *engine_worker_create_with_flowbit_slots(const struct engine_db *db,
                                                              int socket_id, bool hugepages,
                                                              size_t flowbit_slots);
void engine_worker_destroy(struct engine_worker *worker);
const struct engine_stats *engine_worker_stats(const struct engine_worker *worker);

/* 仅在所有者核暂停扫描时调用；禁用不清空计数 / While idle on the owner; disable preserves counts.
 */
bool engine_worker_set_profiling(struct engine_worker *worker, bool enabled, int socket_id);
bool engine_worker_rule_profile(const struct engine_worker *worker, uint32_t rule_index,
                                struct engine_rule_profile *out);

/* 在拥有者 Worker 上关闭会话，且须在释放/复用会话前调用。
 * Close on the owning worker before freeing or reusing the flow.
 */
void engine_flow_release(struct engine_worker *worker, struct dp_flow *flow);

/* 每个逻辑 ID 至多一段；所有视图同属一次检测且须保持到返回。
 * At most one view per logical ID; all describe one inspection and must outlive the call.
 */
void engine_scan(struct engine_worker *worker, const struct detect_buf *buffers, uint32_t count,
                 const struct pkt_meta *meta, const struct engine_context *context,
                 engine_alert_fn emit, void *arg);

/* 过渡适配只从报文元数据/会话获取视图 / Transitional adapter reads packet metadata/session. */
typedef uint32_t (*engine_buffers_fn)(void *arg, const struct rte_mbuf *packet,
                                      const struct pkt_meta *meta, struct detect_buf *out,
                                      uint32_t capacity);
typedef uint32_t (*engine_buffers_next_fn)(void *arg, uint32_t index, struct detect_buf *out,
                                           uint32_t capacity);
typedef void (*engine_context_fn)(void *arg, const struct rte_mbuf *packet,
                                  const struct pkt_meta *meta, struct engine_context *out);
struct engine_stage_ctx {
    struct engine_worker *worker;
    engine_buffers_fn buffers;
    engine_buffers_next_fn buffers_next;
    engine_context_fn context;
    engine_alert_fn alert;
    void *arg;
};

extern const struct dp_stage dp_detect_stage;

#endif
