#ifndef PROBE_APP_NDPI_H
#define PROBE_APP_NDPI_H

#include <stdbool.h>
#include <stdint.h>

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
    uint32_t active;
};

/*************************************************************
 function name    : app_ndpi_init
 function         : 安装 nDPI 内存回调并校验 nDPI 运行库版本与结构体大小
                    Install nDPI memory hooks and verify the nDPI runtime version and struct size
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : true - 运行库与头文件匹配；false - 不匹配 / true if the runtime matches the
                    headers, false otherwise
 created time     : 2026-11-28
*************************************************************/
/* 进程冷启动单线程调用，早于所有 nDPI 调用。 / Call at process startup before any nDPI use. */
bool app_ndpi_init(void);
/*************************************************************
 function name    : app_ndpi_worker_create
 function         : 创建一个 nDPI 识别实例：流槽位、私有内存池与检测模块
                    Create an nDPI worker with flow slots, a private memory pool and a detection
                    module
 author           : devin_ai
 input parameters : capacity - 最大并发识别流数(1..APP_NDPI_MAX_FLOWS) / max concurrent inspected
                    flows
                    tsc_hz - TSC 频率，用于换算包时间 / TSC frequency for packet time conversion
                    socket_id - 分配内存的 NUMA 节点 / NUMA socket for allocations
 output parameters: none / 无
 return value     : 实例指针；参数非法或资源不足返回 NULL / worker pointer, or NULL on bad arguments
                    or resource failure
 created time     : 2026-11-28
*************************************************************/
/* 在 EAL 初始化后创建实例；同一会话固定在一个实例。 / Create after EAL; pin each flow to one
 * worker. */
struct app_ndpi_worker *app_ndpi_worker_create(uint32_t capacity, uint64_t tsc_hz, int socket_id);
/*************************************************************
 function name    : app_ndpi_worker_destroy
 function         : 释放实例的检测模块、内存池与槽位
                    Release the worker's detection module, memory pool and slots
 author           : devin_ai
 input parameters : worker - 待销毁实例 / worker to destroy
 output parameters: none / 无
 return value     : true - 已销毁；false - 为 NULL 或仍有活跃流 / true if destroyed, false if NULL
                    or flows are still active
 created time     : 2026-11-28
*************************************************************/
/* 调度停止后销毁；仍有活跃状态时拒绝。 / Destroy after scheduling stops; refuses active flows. */
bool app_ndpi_worker_destroy(struct app_ndpi_worker *worker);
/*************************************************************
 function name    : app_ndpi_worker_stats
 function         : 获取实例的统计计数
                    Get the worker's statistics counters
 author           : devin_ai
 input parameters : worker - 识别实例 / nDPI worker
 output parameters: none / 无
 return value     : 统计结构只读指针；worker 为 NULL 时返回 NULL / read-only stats pointer, NULL if
                    worker is NULL
 created time     : 2026-11-28
*************************************************************/
const struct app_ndpi_stats *app_ndpi_worker_stats(const struct app_ndpi_worker *worker);
/*************************************************************
 function name    : app_ndpi_flow_status
 function         : 从流的 recognition_state 解码应用识别状态
                    Decode the app recognition status from the flow's recognition_state
 author           : devin_ai
 input parameters : flow - 会话流，可为 NULL / session flow, may be NULL
 output parameters: none / 无
 return value     : 识别状态；NULL 返回 APP_NDPI_NEW，持有槽位返回 APP_NDPI_INSPECTING / status;
                    APP_NDPI_NEW for NULL, APP_NDPI_INSPECTING while a slot is held
 created time     : 2026-11-28
*************************************************************/
enum app_ndpi_status app_ndpi_flow_status(const struct dp_flow *flow);
/*************************************************************
 function name    : app_ndpi_flow_close
 function         : 结束流的识别：识别中的流强制 giveup 并释放槽位，未送检的流记为未知
                    Finalize recognition: give up inspecting flows and free the slot; mark new flows
                    unknown
 author           : devin_ai
 input parameters : worker - 流所属识别实例 / owning nDPI worker
                    flow - 待结束的会话流 / session flow to finalize
 output parameters: flow - 更新 cl2.app_id 与 recognition_state / updates cl2.app_id and
                    recognition_state
 return value     : true - 成功；false - 参数为 NULL 或槽位句柄失效 / true on success, false on NULL
                    arguments or a stale slot handle
 created time     : 2026-11-28
*************************************************************/
/* 末包处理后、最终话单读取前，在实例所属线程调用。 / Owner call after last packet, before final
 * record. */
bool app_ndpi_flow_close(struct app_ndpi_worker *worker, struct dp_flow *flow);

/* ctx->user_data 为该阶段实例。 / ctx->user_data holds the stage worker. */
extern const struct dp_stage app_ndpi_stage;

#endif
