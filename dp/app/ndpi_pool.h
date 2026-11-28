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

void app_ndpi_pool_install(void);
bool app_ndpi_pool_init(struct app_ndpi_pool *pool, uint32_t flows, int socket_id);
void app_ndpi_pool_destroy(struct app_ndpi_pool *pool);
void app_ndpi_pool_enter(struct app_ndpi_pool *pool);
void app_ndpi_pool_leave(void);

#endif
