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
    size_t offset = (sizeof(struct allocation) + alignment - 1U) & ~(alignment - 1U);
    if (size == 0U) {
        size = 1U;
    }
    if (size > SIZE_MAX - offset) {
        goto fail;
    }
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
    struct allocation *header = (struct allocation *)result - 1;
    *header = (struct allocation){.pool_class = chosen, .base = base, .size = size};
    return result;

fail:
    if (current_pool != NULL) {
        current_pool->exhausted = true;
    }
    return NULL;
}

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

static void *allocate_default(size_t size) { return allocate(_Alignof(max_align_t), size); }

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

void app_ndpi_pool_install(void)
{
    ndpi_set_memory_alloction_functions(allocate_default, recycle, allocate_zero, resize, allocate,
                                        recycle, allocate_default, recycle);
}

bool app_ndpi_pool_init(struct app_ndpi_pool *pool, uint32_t flows, int socket_id)
{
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
        for (uint32_t j = 0U; j < counts[i]; j++) {
            void **block = (void **)((uint8_t *)entry->storage + (size_t)class_sizes[i] * j);
            *block = entry->free;
            entry->free = block;
        }
    }
    return true;
}

void app_ndpi_pool_destroy(struct app_ndpi_pool *pool)
{
    for (uint32_t i = 0U; i < APP_NDPI_POOL_CLASSES; i++) {
        rte_free(pool->classes[i].storage);
        pool->classes[i] = (struct app_ndpi_pool_class){0};
    }
}

void app_ndpi_pool_enter(struct app_ndpi_pool *pool)
{
    pool->exhausted = false;
    current_pool = pool;
}

void app_ndpi_pool_leave(void) { current_pool = NULL; }
