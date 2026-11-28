#define _POSIX_C_SOURCE 200112L

#include "ndpi_pool.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include <ndpi_api.h>
#include <rte_malloc.h>

struct allocation {
    struct app_ndpi_pool_class *pool_class;
    void *base;
    size_t size;
};

static const uint32_t class_sizes[APP_NDPI_POOL_CLASSES] = {256U, 1024U, 4096U, 16384U, 131072U};
static _Thread_local struct app_ndpi_pool *current_pool;

/*************************************************************
 function name    : allocate
 function         : nDPI 对齐分配回调：池模式下从首个容量足够的大小类弹出块，否则用 posix_memalign
                    nDPI aligned allocator: pop a block from the first fitting class in pool mode,
                    else posix_memalign
 author           : devin_ai
 input parameters : alignment - 对齐要求，小于 max_align_t 时提升 / alignment, raised to max_align_t
                    size - 请求字节数，0 按 1 处理 / requested bytes, 0 treated as 1
 output parameters: none / 无
 return value     : 用户内存指针；失败返回 NULL / user pointer, or NULL on failure
 Note             : 用户指针前隐藏 struct allocation 头；池模式失败会置 exhausted；池模式对齐不得超
                    过缓存行； current_pool 为线程局部，仅所属线程使用 / A hidden struct allocation
                    header precedes the pointer; pool-mode failure sets exhausted; pool alignment is
                    capped at a cache line; current_pool is thread-local
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void *allocate(size_t alignment, size_t size)
{
    struct app_ndpi_pool_class *chosen = NULL;
    void *base = NULL;
    const size_t min_alignment = _Alignof(max_align_t);
    if (alignment < min_alignment) {
        alignment = min_alignment;
    }
    if (alignment > SIZE_MAX - sizeof(struct allocation) || (alignment & (alignment - 1U)) != 0U) {
        goto fail;
    }
    /* 头部置于用户指针之前，偏移按对齐向上取整。
     * The header precedes the user pointer; offset is rounded up to alignment. */
    size_t offset = (sizeof(struct allocation) + alignment - 1U) & ~(alignment - 1U);
    if (size == 0U) {
        size = 1U;
    }
    if (size > SIZE_MAX - offset) {
        goto fail;
    }
    /* 池模式：取首个容量足够且非空的大小类，弹出空闲链表头；否则走堆分配。
     * Pool mode: pop the head of the first large-enough non-empty class; else use the heap. */
    if (current_pool != NULL) {
        if (alignment > RTE_CACHE_LINE_SIZE) {
            goto fail;
        }
        for (uint32_t i = 0U; i < APP_NDPI_POOL_CLASSES; i++) {
            struct app_ndpi_pool_class *entry = &current_pool->classes[i];
            if (size + offset <= class_sizes[i] && entry->free != NULL) {
                chosen = entry;
                base = entry->free;
                entry->free = *(void **)base;
                break;
            }
        }
        if (base == NULL) {
            goto fail;
        }
    } else if (posix_memalign(&base, alignment, offset + size) != 0) {
        return NULL;
    }
    uint8_t *result = (uint8_t *)base + offset;
    /* 记录来源大小类、基址与请求大小，供 recycle/resize 使用。
     * Record class, base and size for recycle/resize. */
    struct allocation *header = (struct allocation *)result - 1;
    *header = (struct allocation){.pool_class = chosen, .base = base, .size = size};
    return result;

fail:
    /* 标记池耗尽，由识别逻辑将流降级。
     * Flag exhaustion so the recognition logic degrades the flow. */
    if (current_pool != NULL) {
        current_pool->exhausted = true;
    }
    return NULL;
}

/*************************************************************
 function name    : recycle
 function         : nDPI 释放回调：池块压回所属大小类空闲链表，堆块调用 free
                    nDPI free hook: push pool blocks back to their class free list, free() heap
                    blocks
 author           : devin_ai
 input parameters : ptr - allocate 返回的指针，可为 NULL / pointer returned by allocate, may be NULL
 output parameters: none / 无
 return value     : none / 无
 Note             : 依据隐藏头判断来源，与释放时是否处于池模式无关；非线程安全 / The source is taken
                    from the hidden header, independent of the current mode; not thread-safe
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void recycle(void *ptr)
{
    if (ptr == NULL) {
        return;
    }
    struct allocation *header = (struct allocation *)ptr - 1;
    struct app_ndpi_pool_class *entry = header->pool_class;
    void *base = header->base;
    if (entry != NULL) {
        *(void **)base = entry->free;
        entry->free = base;
    } else {
        free(base);
    }
}

/*************************************************************
 function name    : allocate_default
 function         : 以 max_align_t 对齐分配内存（malloc 语义）
                    Allocate with max_align_t alignment (malloc semantics)
 author           : devin_ai
 input parameters : size - 请求字节数 / requested bytes
 output parameters: none / 无
 return value     : 用户内存指针；失败返回 NULL / user pointer, or NULL on failure
 Note             : none / 无
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void *allocate_default(size_t size) { return allocate(_Alignof(max_align_t), size); }

/*************************************************************
 function name    : allocate_zero
 function         : calloc 语义：检查乘法溢出后分配并清零 count*size 字节
                    calloc semantics: check multiplication overflow, then allocate and zero
                    count*size bytes
 author           : devin_ai
 input parameters : count - 元素个数 / element count
                    size - 单个元素字节数 / bytes per element
 output parameters: none / 无
 return value     : 已清零的内存指针；溢出或失败返回 NULL / zeroed pointer, or NULL on overflow or
                    failure
 Note             : 溢出时若处于池模式则置 exhausted / Sets exhausted on overflow in pool mode
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void *allocate_zero(size_t count, size_t size)
{
    if (size != 0U && count > SIZE_MAX / size) {
        if (current_pool != NULL) {
            current_pool->exhausted = true;
        }
        return NULL;
    }
    size *= count;
    void *ptr = allocate_default(size);
    if (ptr != NULL) {
        memset(ptr, 0, size);
    }
    return ptr;
}

/*************************************************************
 function name    : resize
 function         : realloc 语义：size 为 0 时释放，ptr 为 NULL 时新分配，变大时分配新块并拷贝旧数据
                    realloc semantics: free on size 0, allocate on NULL ptr, grow by allocating and
                    copying
 author           : devin_ai
 input parameters : ptr - 原内存指针，可为 NULL / original pointer, may be NULL
                    size - 新的字节数 / new size in bytes
 output parameters: none / 无
 return value     : 新内存指针；失败返回 NULL 且原块保持有效 / new pointer, or NULL on failure with
                    the original block still valid
 Note             : 从不收缩：新尺寸不大于原请求大小时直接返回原指针 / Never shrinks: returns ptr
                    when the new size does not exceed the original request
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static void *resize(void *ptr, size_t size)
{
    if (size == 0U) {
        recycle(ptr);
        return NULL;
    }
    if (ptr == NULL) {
        return allocate_default(size);
    }
    struct allocation *header = (struct allocation *)ptr - 1;
    /* 不超过原请求大小时原地复用。
     * Reuse in place when not larger than the original request. */
    if (size <= header->size) {
        return ptr;
    }
    void *replacement = allocate_default(size);
    if (replacement != NULL) {
        memcpy(replacement, ptr, header->size);
        recycle(ptr);
    }
    return replacement;
}

/*************************************************************
 function name    : app_ndpi_pool_install
 function         : 将 nDPI 的 malloc/free/calloc/realloc、对齐分配与 flow 分配回调全部注册为本模块
                    实现
                    Register this module's functions for every nDPI hook:
                    malloc/free/calloc/realloc, aligned and flow allocation
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : none / 无
 Note             : 须在任何 nDPI 分配前、单线程调用 / Call single-threaded before any nDPI
                    allocation
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void app_ndpi_pool_install(void)
{
    ndpi_set_memory_alloction_functions(allocate_default, recycle, allocate_zero, resize, allocate,
                                        recycle, allocate_default, recycle);
}

/*************************************************************
 function name    : app_ndpi_pool_init
 function         : 按流数在指定 NUMA 节点为 5 个大小类分配连续存储，并切分成块串成空闲链表
                    Allocate contiguous storage for the 5 size classes on a NUMA socket, carved into
                    free lists, sized by the flow count
 author           : devin_ai
 input parameters : pool - 待初始化的池（须已清零） / pool to initialize (must be zeroed)
                    flows - 设计并发流数 / number of concurrent flows to size for
                    socket_id - 分配内存的 NUMA 节点 / NUMA socket for the allocation
 output parameters: pool - 填充后的各大小类 / populated size classes
 return value     : true - 成功；false - rte_malloc 失败 / true on success, false if rte_malloc
                    fails
 Note             : 失败时已销毁整个池；需在 EAL 初始化后调用 / Destroys the whole pool on failure;
                    requires EAL
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
bool app_ndpi_pool_init(struct app_ndpi_pool *pool, uint32_t flows, int socket_id)
{
    /* 各大小类块数按每流用量估算：小块多、大块少。
     * Per-class block counts scale with flows: many small blocks, few large ones. */
    const uint32_t counts[APP_NDPI_POOL_CLASSES] = {
        4U * flows, 2U * flows, flows, (flows + 7U) / 8U, (flows + 63U) / 64U,
    };
    for (uint32_t i = 0U; i < APP_NDPI_POOL_CLASSES; i++) {
        struct app_ndpi_pool_class *entry = &pool->classes[i];
        entry->storage = rte_malloc_socket("app-ndpi-aux", (size_t)class_sizes[i] * counts[i],
                                           RTE_CACHE_LINE_SIZE, socket_id);
        if (entry->storage == NULL) {
            app_ndpi_pool_destroy(pool);
            return false;
        }
        /* 块首字存放 next 指针，串成空闲链表。
         * Each block's first word stores the next pointer of the free list. */
        for (uint32_t j = 0U; j < counts[i]; j++) {
            void **block = (void **)((uint8_t *)entry->storage + (size_t)class_sizes[i] * j);
            *block = entry->free;
            entry->free = block;
        }
    }
    return true;
}

/*************************************************************
 function name    : app_ndpi_pool_destroy
 function         : 释放各大小类存储并清零类描述
                    Free every size-class storage and zero the class descriptors
 author           : devin_ai
 input parameters : pool - 待销毁的池 / pool to destroy
 output parameters: pool - 各大小类被清零 / size classes zeroed
 return value     : none / 无
 Note             : 对部分初始化的池同样安全；须确保已无块被 nDPI 持有 / Safe on partially
                    initialized pools; no block may still be held by nDPI
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void app_ndpi_pool_destroy(struct app_ndpi_pool *pool)
{
    for (uint32_t i = 0U; i < APP_NDPI_POOL_CLASSES; i++) {
        rte_free(pool->classes[i].storage);
        pool->classes[i] = (struct app_ndpi_pool_class){0};
    }
}

/*************************************************************
 function name    : app_ndpi_pool_enter
 function         : 清除池耗尽标志并将当前线程的分配目标设为该池
                    Clear the pool's exhausted flag and make it the calling thread's allocation
                    target
 author           : devin_ai
 input parameters : pool - 当前线程独占使用的池 / pool owned by the calling thread
 output parameters: pool - exhausted 置为 false / exhausted reset to false
 return value     : none / 无
 Note             : 仅影响当前线程（_Thread_local） / Affects only the calling thread
                    (_Thread_local)
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void app_ndpi_pool_enter(struct app_ndpi_pool *pool)
{
    pool->exhausted = false;
    current_pool = pool;
}

/*************************************************************
 function name    : app_ndpi_pool_leave
 function         : 清除当前线程的池绑定，后续分配回退到堆
                    Clear the calling thread's pool binding so later allocations use the heap
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : none / 无
 Note             : 仅影响当前线程 / Affects only the calling thread
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
void app_ndpi_pool_leave(void) { current_pool = NULL; }
