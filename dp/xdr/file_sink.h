#ifndef PROBE_DP_XDR_FILE_SINK_H
#define PROBE_DP_XDR_FILE_SINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xdr.h"

#define DP_XDR_TEMPLATE_MAX_FIELDS 128U
#define DP_XDR_DEFAULT_ROTATE_SEC 60U
#define DP_XDR_DEFAULT_MAX_FILE_BYTES (64ULL * 1024ULL * 1024ULL)
#define DP_XDR_DEFAULT_COMPRESS_QUEUE 64U
#define DP_XDR_DEFAULT_DIR "/data/xdr"

/* 话单文件格式（DP-XDR-09）。 / xDR file format (DP-XDR-09). */
enum dp_xdr_file_format {
    DP_XDR_FORMAT_JSONL = 0,
    DP_XDR_FORMAT_CSV = 1,
};

/* 话单文件压缩算法（独立压缩线程执行）。 / Compression codec executed in dedicated thread. */
enum dp_xdr_compression {
    DP_XDR_COMP_NONE = 0,
    DP_XDR_COMP_GZIP = 1,
    DP_XDR_COMP_ZSTD = 2,
};

/* 输出模板单列配置：source 为 T12 字段名，alias 为输出列名（为空沿用 source）。
 * Output template column: source is T12 field name; alias renames it (NULL keeps source). */
struct dp_xdr_template_field {
    const char *source;
    const char *alias;
};

/* 按记录类型自定义字段顺序、字段名映射与 CSV 分隔符（DP-XDR-09）。
 * Per-kind output template overriding field order, key/header mapping, and CSV delimiter. */
struct dp_xdr_template {
    const struct dp_xdr_template_field *fields;
    size_t field_count;
    char csv_delimiter; /* 0 默认使用 ','。 / Zero defaults to ','. */
};

/* 话单文件 sink 配置。 / Configuration for the xDR file sink. */
struct dp_xdr_file_sink_config {
    const char *dir;       /* 输出目录，NULL 默认 /data/xdr。 / Output directory. */
    const char *device_id; /* 设备 ID，必填。 / Device identifier (required). */
    enum dp_xdr_file_format format;      /* JSONL 或 CSV。 / File format. */
    enum dp_xdr_compression compression; /* NONE / GZIP / ZSTD。 / Compression codec. */
    int compression_level;   /* 0 使用算法默认级别。 / Zero uses codec default. */
    uint32_t rotate_sec;     /* 时间切分周期（秒），0 默认 60。 / Rotate seconds. */
    uint64_t max_file_bytes; /* 大小切分阈值（字节），0 默认 64 MiB。 / Size limit. */
    uint64_t max_dir_bytes; /* 目录容量上限（字节），0 表示不限。 / Dir cap bytes. */
    uint32_t compress_queue_cap; /* 压缩队列深度，0 默认 64。 / Compression queue depth. */
    bool disable_sync; /* 为 true 时跳过 fdatasync（默认 false，落盘前执行 fdatasync）。 */
    uint64_t (*now_ns_fn)(void *arg); /* 可选 UTC 纳秒时钟，NULL 用 CLOCK_REALTIME。 */
    void *clock_arg;
    const struct dp_xdr_template *templates[DP_XDR_KIND_COUNT];
};

/* 话单文件 sink 统计快照。 / Statistics snapshot for the xDR file sink. */
struct dp_xdr_file_sink_stats {
    uint64_t records_written;
    uint64_t bytes_written;
    uint64_t files_rotated;
    uint64_t files_completed;
    uint64_t write_errors;
    uint64_t compress_enqueued;
    uint64_t compress_completed;
    uint64_t compress_errors;
    uint64_t compress_queue_full;
    uint64_t evicted_files;
    uint64_t evicted_bytes;
    uint64_t dir_bytes;
};

struct dp_xdr_file_sink;

/* 创建话单文件 sink；开启压缩时启动独立压缩线程。
 * Create xDR file sink; starts dedicated compression thread when compression is enabled. */
struct dp_xdr_file_sink *dp_xdr_file_sink_create(const struct dp_xdr_file_sink_config *cfg);

/* 输出线程写入回调，签名与 dp_xdr_write_fn 一致。
 * Output-thread write callback matching dp_xdr_write_fn. */
bool dp_xdr_file_sink_write(void *arg, enum dp_xdr_kind kind, const char *json, size_t length);

/* 显式提供 out_seq 的写入接口，避免重复扫描 JSON 中的 out_seq。
 * Write with explicit out_seq to avoid scanning JSON for out_seq. */
bool dp_xdr_file_sink_write_seq(struct dp_xdr_file_sink *sink, enum dp_xdr_kind kind,
                                uint64_t out_seq, const char *json, size_t length);

/* 定时检查并切分达到时间阈值的打开文件。 / Periodic time-based rotation check. */
void dp_xdr_file_sink_tick(struct dp_xdr_file_sink *sink);

/* 强制切分所有打开中的文件并等待压缩线程排空队列。
 * Rotate all open files and wait for the compression thread to drain. */
bool dp_xdr_file_sink_flush(struct dp_xdr_file_sink *sink);

/* 读取统计快照。 / Read statistics snapshot. */
void dp_xdr_file_sink_stats(struct dp_xdr_file_sink *sink, struct dp_xdr_file_sink_stats *out);

/* 冲刷、停止压缩线程并释放全部资源。 / Flush, stop compression thread, and free resources. */
void dp_xdr_file_sink_destroy(struct dp_xdr_file_sink *sink);

#endif
