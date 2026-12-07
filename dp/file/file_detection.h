/* 文件话单和检测告警接线。author : devin_ai */
#ifndef PROBE_FILE_DETECTION_H
#define PROBE_FILE_DETECTION_H

#include "file_restore.h"
#include "yara_pool.h"
#include "xdr.h"

struct file_detection;

struct file_detection_config {
    struct yara_pool_config scan;
    struct dp_xdr_identity identity;
    /* 可选：由装配方提供已关联的来源话单 ID（例如 SMB）。 */
    bool (*origin)(void *, const struct file_result *, char id[YARA_SOURCE_ID + 1U]);
    /* 与其他告警生产者共存时，由装配方提供不冲突的序号。 */
    uint32_t (*alert_seq)(void *, const struct file_result *);
    bool (*emit)(void *, const uint8_t *, size_t);
    void *arg;
};

struct file_detection_stats {
    struct yara_pool_stats scan;
    uint64_t unlinked, dropped;
};

/* 单个非隔离线程负责配置、drain、pump 和输出。Worker 只使用还原钩子。 */
struct file_detection *file_detection_create(const struct file_detection_config *,
                                             const struct file_restore_config *);
struct file_restore *file_detection_restore(const struct file_detection *);
size_t file_detection_pump(struct file_detection *);
struct file_detection_stats file_detection_stats(const struct file_detection *);
/* 调用方先停止生产、排空还原事件，再 flush 并 pump 至返回 0。 */
void file_detection_flush(struct file_detection *);
void file_detection_destroy(struct file_detection *);

#endif
