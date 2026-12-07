/* 文件扫描进程池接口。author : devin_ai */
#ifndef PROBE_YARA_POOL_H
#define PROBE_YARA_POOL_H

#include "file_restore.h"

#define YARA_RULE_NAME 256U
#define YARA_SOURCE_ID 256U
#define YARA_POOL_MAX_PROCESSES 16U

enum yara_verdict { YARA_UNKNOWN, YARA_CLEAN, YARA_SUSPICIOUS, YARA_MALICIOUS };

struct yara_job {
    struct file_result file;
    char source_record_id[YARA_SOURCE_ID + 1U];
};

struct yara_result {
    enum yara_verdict sandbox;
    bool scanned;
    char rule[YARA_RULE_NAME + 1U];
};

struct yara_pool_config {
    const char *scanner; /* 独立扫描可执行文件的路径。 */
    const char *repository;
    const char *rules;
    const char *sandbox_url; /* NULL 关闭 HTTP 送检。 */
    const unsigned *cpus;    /* 每个进程指定一个非隔离 CPU。 */
    unsigned processes, queue_slots;
    unsigned scan_seconds, sandbox_seconds;
    void (*complete)(void *, const struct yara_job *, const struct yara_result *);
    void *arg;
};

struct yara_pool_stats {
    uint64_t queue_drops, scan_errors, sandbox_unknown, process_errors;
};

struct yara_pool;

/* 全部接口由单个非隔离消费线程调用；不允许从解析钩子调用。 */
struct yara_pool *yara_pool_create(const struct yara_pool_config *);
bool yara_pool_submit(struct yara_pool *, const struct yara_job *);
size_t yara_pool_pump(struct yara_pool *); /* 无阻塞，返回剩余任务数。 */
struct yara_pool_stats yara_pool_stats(const struct yara_pool *);
void yara_pool_destroy(struct yara_pool *);

#endif
