#ifndef PROBE_APP_NDPI_H
#define PROBE_APP_NDPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "app_sig.h"
#include "dp_stage.h"

#define APP_NDPI_PACKET_LIMIT 8U
#define APP_NDPI_MAX_FLOWS 8192U

struct app_ndpi_worker;
struct dp_flow;

enum app_ndpi_status {
    APP_NDPI_NEW,
    APP_NDPI_CLASSIFIED,
    APP_NDPI_UNKNOWN,
    APP_NDPI_DEGRADED,
    APP_NDPI_INSPECTING,
};

/* 由阶段所属线程读取，或停机后读取。 / Read on the owner thread or after stop. */
struct app_ndpi_stats {
    uint64_t submitted;
    uint64_t invalid;
    uint64_t classified;
    uint64_t unknown;
    uint64_t budget_exhausted;
    uint64_t flow_pool_full;
    uint64_t memory_pool_full;
    uint64_t custom_matched;
    uint64_t domain_matched;
    uint64_t sni_matched;
    uint64_t ip_matched;
    uint64_t ndpi_matched;
    uint32_t active;
};

/* 进程冷启动单线程调用，早于所有 nDPI 调用。 / Call at process startup before any nDPI use. */
bool app_ndpi_init(void);
/* 在 EAL 初始化后创建实例；同一会话固定在一个实例。 / Create after EAL; pin each flow to one
 * worker. */
struct app_ndpi_worker *app_ndpi_worker_create(uint32_t capacity, uint64_t tsc_hz, int socket_id);
/* 绑定/解绑自研特征库 RCU 管理器与读端槽位。 / Attach/detach signature RCU manager and slot. */
bool app_ndpi_worker_attach_sig(struct app_ndpi_worker *worker, struct app_sig_manager *mgr,
                                uint16_t rcu_slot);
void app_ndpi_worker_detach_sig(struct app_ndpi_worker *worker);
/* 调度停止后销毁；仍有活跃状态时拒绝。 / Destroy after scheduling stops; refuses active flows. */
bool app_ndpi_worker_destroy(struct app_ndpi_worker *worker);
const struct app_ndpi_stats *app_ndpi_worker_stats(const struct app_ndpi_worker *worker);
enum app_ndpi_status app_ndpi_flow_status(const struct dp_flow *flow);
/* 解析应用 ID 为名称与分类（先查特征库，再回退 nDPI）。 / Resolve app_id to name and category. */
bool app_ndpi_resolve_app(const struct app_ndpi_worker *worker, uint16_t app_id, char *name,
                          size_t name_cap, char *category, size_t cat_cap);
/* 末包处理后、最终话单读取前，在实例所属线程调用。 / Owner call after last packet, before final
 * record. */
bool app_ndpi_flow_close(struct app_ndpi_worker *worker, struct dp_flow *flow);

/* ctx->user_data 为该阶段实例。 / ctx->user_data holds the stage worker. */
extern const struct dp_stage app_ndpi_stage;

#endif
