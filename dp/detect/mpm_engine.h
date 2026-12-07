#ifndef PROBE_DETECT_MPM_ENGINE_H
#define PROBE_DETECT_MPM_ENGINE_H

/* author : devin_ai */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "detect_buf.h"
#include "mpm.h"
#include "rule.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 模块容量上限 / Bounded module limits */
#define MPM_GROUP_MAX_BUFFERS 32U
#define MPM_GROUP_MAX_PATTERNS 65536U
#define MPM_GROUP_MAX_PATTERN_LEN 4096U
#define MPM_GROUP_MAX_SCAN_BYTES (1024U * 1024U)
#define MPM_MAX_WORKERS 128U
#define MPM_ERR_MSG_MAX 128U

/* 流模式容量上限 / Stream mode limits */
#define MPM_STREAM_MAX_BUFFERS 8U
#define MPM_STREAM_MAX_SESSIONS (1U << 20)

/* 序列化格式标识与上限 / Serialization header constants */
#define MPM_SERIAL_MAGIC 0x4D504D50U /* "PMPM" 小端 / little-endian */
#define MPM_SERIAL_FORMAT_VERSION 1U
#define MPM_SERIAL_HEADER_BYTES 64U
#define MPM_SERIAL_ENTRY_BYTES 24U
#define MPM_SERIAL_MAX_BYTES (256U * 1024U * 1024U)

/* 模式编译标志 / Pattern compile flags */
#define MPM_PAT_F_CASELESS (1U << 0)
#define MPM_PAT_F_DOTALL (1U << 1)
#define MPM_PAT_F_MULTILINE (1U << 2)
#define MPM_PAT_F_SINGLEMATCH (1U << 3)
#define MPM_PAT_F_SOM_LEFTMOST (1U << 4)
#define MPM_PAT_F_REGEX (1U << 5)
#define MPM_PAT_F_VALID_MASK                                                                       \
    (MPM_PAT_F_CASELESS | MPM_PAT_F_DOTALL | MPM_PAT_F_MULTILINE | MPM_PAT_F_SINGLEMATCH |         \
     MPM_PAT_F_SOM_LEFTMOST | MPM_PAT_F_REGEX)

/* 目标 CPU 架构 / Target CPU architecture */
enum mpm_arch {
    MPM_ARCH_UNKNOWN = 0,
    MPM_ARCH_X86_64 = 1,
    MPM_ARCH_AARCH64 = 2,
};

/* 编译期选定的 MPM 后端 / Compile-time selected MPM backend */
enum mpm_backend {
    MPM_BACKEND_NONE = 0,
    MPM_BACKEND_HYPERSCAN = 1,
    MPM_BACKEND_VECTORSCAN = 2,
};

/*
 * 后端与平台元信息 / Backend and platform metadata.
 * 用于日志、能力查询和序列化架构/版本校验。
 */
struct mpm_backend_info {
    enum mpm_backend backend;
    enum mpm_arch arch;
    const char *backend_name;
    const char *arch_name;
    const char *hs_version;
    uint16_t ver_major;
    uint16_t ver_minor;
    uint16_t ver_patch;
    bool available;
};

/*
 * 模式编译输入描述 / Pattern specification for grouped compilation.
 * 默认按二进制字面量编译（允许包含零字节）；置位 MPM_PAT_F_REGEX 时按正则编译。
 */
struct mpm_pattern_spec {
    const uint8_t *bytes;
    uint32_t length;
    uint32_t id;
    uint16_t buffer_id;
    uint16_t flags;
};

/*
 * 编译或反序列化错误诊断 / Diagnostic details for compile or deserialize failures.
 */
struct mpm_compile_error {
    uint16_t buffer_id;
    int32_t pattern_index;
    char message[MPM_ERR_MSG_MAX];
};

/*
 * 单次命中记录 / Single match event reported to caller callback.
 */
struct mpm_match {
    uint32_t id;
    uint64_t from;
    uint64_t to;
};

/* 命中回调：返回非零值立即中止本次扫描 / Match callback; non-zero stops scan early. */
typedef int (*mpm_match_cb)(const struct mpm_match *match, void *user_ctx);

/*
 * 序列化头部预览结构 / Parsed serialization header for inspection and validation.
 */
struct mpm_serial_info {
    uint32_t magic;
    uint16_t format_version;
    uint16_t arch;
    uint16_t backend;
    uint16_t buffer_count;
    uint16_t ver_major;
    uint16_t ver_minor;
    uint16_t ver_patch;
    uint16_t flags;
    uint32_t total_patterns;
    uint32_t payload_bytes;
    uint32_t crc32;
};

/* 按缓冲区分组的只读 MPM 数据库集合 / Immutable per-buffer MPM database group */
struct mpm_group_db;

/* 每 Worker 独占的扫描 scratch 句柄与计数 / Per-worker exclusive scratch state */
struct mpm_worker_scratch;

/* 多 Worker scratch 预分配池 / Pre-allocated pool of per-worker scratch spaces */
struct mpm_scratch_pool;

/*
 * 查询编译期选定的 MPM 后端与平台信息。
 * Query compile-time selected MPM backend and host platform metadata.
 */
void mpm_backend_get_info(struct mpm_backend_info *info);

/*
 * 按 buffer_id 分组编译模式集合（所有缓冲区使用统一扫描模式）。
 * Compile patterns grouped by buffer_id using a uniform scan mode.
 */
enum mpm_status mpm_group_compile(const struct mpm_pattern_spec *patterns, size_t count,
                                  enum mpm_mode mode, struct mpm_group_db **out_db,
                                  struct mpm_compile_error *err);

/*
 * 按 buffer_id 分组编译模式集合，支持为每个 buffer_id 单独指定扫描模式。
 * Compile patterns grouped by buffer_id with optional per-buffer scan modes.
 */
enum mpm_status mpm_group_compile_ex(const struct mpm_pattern_spec *patterns, size_t count,
                                     const uint8_t *buffer_modes, size_t buffer_modes_len,
                                     enum mpm_mode default_mode, struct mpm_group_db **out_db,
                                     struct mpm_compile_error *err);

/*
 * 从 T40 解析出的规则对象提取 fast_pattern 并按缓冲区分组编译。
 * Extract fast_pattern contents from T40 rules and compile them grouped by buffer.
 */
enum mpm_status mpm_group_compile_rules(const struct rule *const *rules, size_t rule_count,
                                        enum mpm_mode mode, struct mpm_group_db **out_db,
                                        struct mpm_compile_error *err);

/*
 * 释放分组数据库及其下所有底层数据库。
 * Destroy a grouped MPM database and release all underlying databases.
 */
void mpm_group_destroy(struct mpm_group_db *db);

/* 分组数据库只读查询接口 / Read-only inspection helpers */
uint16_t mpm_group_buffer_count(const struct mpm_group_db *db);
bool mpm_group_has_buffer(const struct mpm_group_db *db, uint16_t buffer_id);
uint32_t mpm_group_total_patterns(const struct mpm_group_db *db);
size_t mpm_group_total_db_bytes(const struct mpm_group_db *db);
uint32_t mpm_group_buffer_pattern_count(const struct mpm_group_db *db, uint16_t buffer_id);
size_t mpm_group_buffer_db_bytes(const struct mpm_group_db *db, uint16_t buffer_id);
enum mpm_mode mpm_group_buffer_mode(const struct mpm_group_db *db, uint16_t buffer_id);

/*
 * 将分组数据库序列化为带架构、后端、版本与 CRC32 校验头的字节流。
 * Serialize a grouped database with arch/backend/version/CRC32 validation header.
 */
enum mpm_status mpm_group_serialize(const struct mpm_group_db *db, uint8_t **out_bytes,
                                    size_t *out_len);

/* 释放 mpm_group_serialize 分配的字节缓冲区 / Free serialized byte buffer */
void mpm_bytes_free(uint8_t *bytes);

/*
 * 解析序列化头部元信息（不做后端反序列化）。
 * Parse and inspect the serialization header without deserializing databases.
 */
enum mpm_status mpm_serial_inspect(const uint8_t *bytes, size_t len, struct mpm_serial_info *info);

/*
 * 反序列化分组数据库，严格校验魔数、格式版本、架构、后端、libhs 版本与 CRC32。
 * Deserialize a grouped database after strict magic/arch/backend/version/CRC32 checks.
 */
enum mpm_status mpm_group_deserialize(const uint8_t *bytes, size_t len,
                                      struct mpm_group_db **out_db, struct mpm_compile_error *err);

/*
 * 为指定数量 Worker 预分配独立 scratch（覆盖 db 中所有已编译缓冲区）。
 * Pre-allocate per-worker exclusive scratch spaces covering all buffers in db.
 */
enum mpm_status mpm_scratch_pool_create(const struct mpm_group_db *db, uint32_t worker_count,
                                        struct mpm_scratch_pool **out_pool);

/*
 * 扩展已有 scratch 池使其同时兼容新数据库（用于管理面 RCU 热更新准备阶段）。
 * Grow an existing scratch pool to also accommodate a new database (control plane only).
 */
enum mpm_status mpm_scratch_pool_grow(struct mpm_scratch_pool *pool, const struct mpm_group_db *db);

/* 销毁 scratch 池并释放所有 Worker scratch / Destroy scratch pool */
void mpm_scratch_pool_destroy(struct mpm_scratch_pool *pool);

/*
 * 获取指定 Worker 的独占 scratch 句柄（热路径 O(1)，无锁零分配）。
 * Fetch the exclusive scratch handle for worker_id (hot-path O(1), lock-free).
 */
struct mpm_worker_scratch *mpm_scratch_pool_get(struct mpm_scratch_pool *pool, uint32_t worker_id);

/* 查询 scratch 池统计信息 / Scratch pool inspection helpers */
uint32_t mpm_scratch_pool_workers(const struct mpm_scratch_pool *pool);
size_t mpm_worker_scratch_bytes(const struct mpm_worker_scratch *ws);
uint64_t mpm_worker_scratch_scans(const struct mpm_worker_scratch *ws);
uint64_t mpm_worker_scratch_matches(const struct mpm_worker_scratch *ws);
uint64_t mpm_worker_scratch_limit_drops(const struct mpm_worker_scratch *ws);

/*
 * 热路径块扫描：零分配、无锁、无日志；若目标缓冲区无规则则 O(1) 返回 MPM_OK。
 * Hot-path block scan: zero-alloc, lock-free, no logging; O(1) no-op on empty buffer.
 */
enum mpm_status mpm_group_scan_block(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                                     uint16_t buffer_id, const uint8_t *data, size_t len,
                                     mpm_match_cb cb, void *user_ctx, uint32_t *match_count);

/*
 * 热路径块扫描（T11 detect_buf 适配封装）。
 * Hot-path block scan accepting a T11 struct detect_buf directly.
 */
enum mpm_status mpm_group_scan_buf(const struct mpm_group_db *db, struct mpm_worker_scratch *ws,
                                   const struct detect_buf *buf, mpm_match_cb cb, void *user_ctx,
                                   uint32_t *match_count);

/*
 * 流状态池配置 / Stream state pool configuration.
 * 每个 Worker 一个池，所有流状态在管理面预先打开，热路径只做 O(1) 取还。
 */
struct mpm_stream_pool_config {
    uint32_t session_capacity; /* 同时持有流状态的会话上限 / max concurrent sessions */
    uint32_t streams_per_buffer; /* 每个流缓冲区预开流数，0 表示等于会话上限 / 0 = capacity */
    uint64_t max_stream_bytes; /* 每会话每缓冲区扫描深度，0 表示不限 / per-stream depth */
};

/*
 * 流状态池统计 / Stream pool statistics.
 * 计数仅由所属 Worker 写入，管理面读取为近似值。
 */
struct mpm_stream_stats {
    uint32_t session_capacity;
    uint32_t sessions_in_use;
    uint32_t stream_buffers;
    uint32_t streams_per_buffer;
    uint64_t acquire_ok;
    uint64_t acquire_fail;
    uint64_t stream_exhausted;
    uint64_t depth_truncated;
    uint64_t scans;
    uint64_t matches;
    uint64_t flush_matches;
    uint64_t scan_errors;
    size_t stream_state_bytes; /* 单会话全部流缓冲区状态字节 / per-session stream state */
    size_t total_bytes;        /* 池总内存 / total pool memory */
};

/* 每 Worker 预分配的流状态池 / Per-worker pre-opened stream state pool */
struct mpm_stream_pool;

/* 挂在会话上的流状态句柄 / Per-session stream state handle */
struct mpm_session_stream;

/*
 * 为 db 中所有 MPM_MODE_STREAM 缓冲区预开流状态（管理面调用，可分配内存）。
 * Pre-open stream states for every stream-mode buffer of db (control plane only).
 */
enum mpm_status mpm_stream_pool_create(const struct mpm_group_db *db,
                                       const struct mpm_stream_pool_config *cfg,
                                       struct mpm_stream_pool **out_pool);

/* 销毁流状态池；调用前须确保无会话仍持有句柄 / Destroy pool after all sessions released */
void mpm_stream_pool_destroy(struct mpm_stream_pool *pool);

/* 流状态池绑定的数据库 / Database the pool was created for */
const struct mpm_group_db *mpm_stream_pool_db(const struct mpm_stream_pool *pool);

/* 查询流状态池统计 / Query stream pool statistics */
void mpm_stream_pool_get_stats(const struct mpm_stream_pool *pool, struct mpm_stream_stats *stats);

/*
 * 为新会话取一个流状态句柄（热路径 O(1)，零分配）；池满返回 NULL 并计数。
 * Acquire a session stream handle (hot-path O(1), zero-alloc); NULL when exhausted.
 */
struct mpm_session_stream *mpm_stream_acquire(struct mpm_stream_pool *pool);

/*
 * 热路径流式扫描：命中偏移相对于该会话该缓冲区的流起点；超过深度时截断并计数。
 * Hot-path stream scan; offsets are relative to stream start, depth-limited.
 */
enum mpm_status mpm_stream_scan(struct mpm_session_stream *ss, struct mpm_worker_scratch *ws,
                                uint16_t buffer_id, const uint8_t *data, size_t len,
                                mpm_match_cb cb, void *user_ctx, uint32_t *match_count);

/* 热路径流式扫描（T11 detect_buf 适配）/ Stream scan accepting a T11 detect_buf */
enum mpm_status mpm_stream_scan_buf(struct mpm_session_stream *ss, struct mpm_worker_scratch *ws,
                                    const struct detect_buf *buf, mpm_match_cb cb, void *user_ctx,
                                    uint32_t *match_count);

/*
 * 会话结束：上报流尾（EOD）命中、重置流状态并归还到池（零分配）。
 * Session end: report end-of-data matches, reset streams and return handle to pool.
 */
enum mpm_status mpm_stream_release(struct mpm_session_stream *ss, struct mpm_worker_scratch *ws,
                                   mpm_match_cb cb, void *user_ctx, uint32_t *match_count);

/* 句柄所属池与已扫描字节 / Owning pool and scanned bytes of a session stream */
struct mpm_stream_pool *mpm_session_stream_pool(const struct mpm_session_stream *ss);
uint64_t mpm_session_stream_bytes(const struct mpm_session_stream *ss, uint16_t buffer_id);

/*
 * 规则文本编译统计 / Statistics of compiling Suricata rule text.
 */
struct mpm_rules_stats {
    uint64_t records;
    uint64_t parsed;
    uint64_t rejected;
    uint64_t unsupported;
    uint64_t no_fast_pattern;
    uint64_t patterns;
    uint64_t input_bytes;
    uint64_t parse_ns;
    uint64_t compile_ns;
};

/*
 * 从单条 T40 规则提取 fast_pattern；out->bytes 指向规则对象内部。
 * Extract the fast_pattern of one T40 rule; out->bytes points into the rule object.
 */
bool mpm_rule_fast_pattern(const struct rule *r, struct mpm_pattern_spec *out);

/*
 * 解析 Suricata 规则文本、提取 fast_pattern 并按缓冲区分组编译（控制面使用）。
 * Parse rule text, extract fast patterns and compile them grouped by buffer (control plane).
 */
enum mpm_status mpm_rules_compile_text(const uint8_t *text, size_t len, const uint8_t *buffer_modes,
                                       size_t buffer_modes_len, enum mpm_mode default_mode,
                                       struct mpm_group_db **out_db, struct mpm_rules_stats *stats,
                                       struct mpm_compile_error *err);

#ifdef __cplusplus
}
#endif

#endif
