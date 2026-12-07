#ifndef PROBE_DETECT_ENGINE_H
#define PROBE_DETECT_ENGINE_H

/* author : devin_ai */

#include "detect_buf.h"
#include "dp_stage.h"
#include "rule.h"

#define ENGINE_BUFFER_COUNT ((uint32_t)RULE_BUFFER_FILE_DATA + 1U)
#define ENGINE_MAX_RULES 65536U
#define ENGINE_MAX_CANDIDATES 1024U

struct engine_db;
struct engine_worker;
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
};

/* 仅表示内容条件通过，不是告警；回调期间可用 / Content-only result, valid during callback. */
typedef void (*engine_match_fn)(void *arg, const struct pkt_meta *meta, const struct rule *rule,
                                const struct engine_hit *hits, uint8_t hit_count);

/* 只接收 T40 解析对象；其生命周期覆盖 DB / T40 parser output must outlive the DB. */
struct engine_db *engine_compile(const struct rule *const *rules, size_t count,
                                 struct engine_error *error);
void engine_db_destroy(struct engine_db *db);

/* 管理面预建每核状态，生产用 NUMA 大页；测试可用普通对齐内存。
 * Preallocate worker state on NUMA hugepages, or aligned memory for offline tests.
 */
struct engine_worker *engine_worker_create(const struct engine_db *db, int socket_id,
                                           bool hugepages);
void engine_worker_destroy(struct engine_worker *worker);
const struct engine_stats *engine_worker_stats(const struct engine_worker *worker);

/* 每个逻辑 ID 至多一段；所有视图同属一次检测且须保持到返回。
 * At most one view per logical ID; all describe one inspection and must outlive the call.
 */
void engine_scan(struct engine_worker *worker, const struct detect_buf *buffers, uint32_t count,
                 const struct pkt_meta *meta, engine_match_fn match, void *arg);

/* 过渡适配只从报文元数据/会话获取视图 / Transitional adapter reads packet metadata/session. */
typedef uint32_t (*engine_buffers_fn)(void *arg, const struct rte_mbuf *packet,
                                      const struct pkt_meta *meta, struct detect_buf *out,
                                      uint32_t capacity);
struct engine_stage_ctx {
    struct engine_worker *worker;
    engine_buffers_fn buffers;
    engine_match_fn match;
    void *arg;
};

extern const struct dp_stage dp_detect_stage;

#endif
