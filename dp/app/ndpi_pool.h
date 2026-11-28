#ifndef PROBE_APP_NDPI_POOL_H
#define PROBE_APP_NDPI_POOL_H

#include <stdbool.h>
#include <stdint.h>

#define APP_NDPI_POOL_CLASSES 5U

struct app_ndpi_pool_class {
    void *storage;
    void *free;
};

/* 每实例固定大小类，只有其所属线程可修改。 / Fixed classes private to the owner thread. */
struct app_ndpi_pool {
    struct app_ndpi_pool_class classes[APP_NDPI_POOL_CLASSES];
    bool exhausted;
};

/*************************************************************
 function name    : app_ndpi_pool_install
 function         : 将 nDPI 的全部内存分配回调替换为本模块的池/堆分配器
                    Install this module's pool/heap allocators as all nDPI memory callbacks
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : none / 无
 created time     : 2026-11-28
*************************************************************/
void app_ndpi_pool_install(void);
/*************************************************************
 function name    : app_ndpi_pool_init
 function         : 按流数在指定 NUMA 节点预分配各大小类内存块并建立空闲链表
                    Preallocate per-class blocks for the flow count on a NUMA socket and build free
                    lists
 author           : devin_ai
 input parameters : pool - 待初始化的池（须已清零） / pool to initialize (must be zeroed)
                    flows - 设计并发流数 / number of concurrent flows to size for
                    socket_id - 分配内存的 NUMA 节点 / NUMA socket for the allocation
 output parameters: pool - 填充后的各大小类 / populated size classes
 return value     : true - 成功；false - 分配失败（已释放部分资源） / true on success, false on
                    allocation failure (partial allocations released)
 created time     : 2026-11-28
*************************************************************/
bool app_ndpi_pool_init(struct app_ndpi_pool *pool, uint32_t flows, int socket_id);
/*************************************************************
 function name    : app_ndpi_pool_destroy
 function         : 释放池中所有大小类存储并清空状态
                    Free every size-class storage of the pool and reset it
 author           : devin_ai
 input parameters : pool - 待销毁的池 / pool to destroy
 output parameters: pool - 各大小类被清零 / size classes zeroed
 return value     : none / 无
 created time     : 2026-11-28
*************************************************************/
void app_ndpi_pool_destroy(struct app_ndpi_pool *pool);
/*************************************************************
 function name    : app_ndpi_pool_enter
 function         : 将当前线程的 nDPI 分配切换到指定池，并清除耗尽标志
                    Route this thread's nDPI allocations to the pool and clear its exhausted flag
 author           : devin_ai
 input parameters : pool - 当前线程独占使用的池 / pool owned by the calling thread
 output parameters: pool - exhausted 置为 false / exhausted reset to false
 return value     : none / 无
 created time     : 2026-11-28
*************************************************************/
void app_ndpi_pool_enter(struct app_ndpi_pool *pool);
/*************************************************************
 function name    : app_ndpi_pool_leave
 function         : 退出池模式，当前线程的 nDPI 分配回退到堆
                    Leave pool mode so this thread's nDPI allocations fall back to the heap
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : none / 无
 created time     : 2026-11-28
*************************************************************/
void app_ndpi_pool_leave(void);

#endif
