#ifndef PROBE_DETECT_MPM_INTERNAL_H
#define PROBE_DETECT_MPM_INTERNAL_H

/* author : devin_ai */

#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mpm_engine.h"

#if defined(MPM_HAVE_LIBHS)
#include <hs/hs.h>
#endif

/* 缓存行对齐：鲲鹏上 DPDK 缓存行为 128 B，x86 为 64 B / Cache line alignment */
#if defined(__aarch64__)
#define MPM_CACHE_LINE_BYTES 128U
#else
#define MPM_CACHE_LINE_BYTES 64U
#endif

/* 单个逻辑缓冲区的只读数据库槽 / Immutable database slot for one logical buffer */
struct mpm_buffer_slot {
#if defined(MPM_HAVE_LIBHS)
    hs_database_t *db;
#else
    void *db;
#endif
    size_t db_bytes;
    uint32_t pattern_count;
    uint16_t buffer_id;
    uint8_t mode;
    bool present;
};

/* 按缓冲区分组的只读数据库集合 / Immutable grouped database collection */
struct mpm_group_db {
    struct mpm_buffer_slot slots[MPM_GROUP_MAX_BUFFERS];
    size_t total_db_bytes;
    uint32_t total_patterns;
    uint16_t buffer_count;
    uint16_t arch;
    uint16_t backend;
    uint16_t ver_major;
    uint16_t ver_minor;
    uint16_t ver_patch;
};

/*
 * 每 Worker 独占 scratch：按缓存行对齐，热字段集中在首行，避免伪共享。
 * Per-worker exclusive scratch aligned to cache line to avoid false sharing.
 */
struct mpm_worker_scratch {
#if defined(MPM_HAVE_LIBHS)
    alignas(MPM_CACHE_LINE_BYTES) hs_scratch_t *scratch;
#else
    alignas(MPM_CACHE_LINE_BYTES) void *scratch;
#endif
    uint64_t scans;
    uint64_t matches;
    uint64_t limit_drops;
    size_t scratch_bytes;
    uint32_t worker_id;
    uint32_t reserved;
};

struct mpm_scratch_pool {
    uint32_t worker_count;
    struct mpm_worker_scratch *workers;
};

/* 内部错误填充工具 / Internal error helper */
void mpm_set_error(struct mpm_compile_error *err, uint16_t buffer_id, int32_t pattern_index,
                   const char *msg);

/* IEEE 802.3 CRC32 计算 / Standard IEEE CRC32 checksum */
uint32_t mpm_crc32(const uint8_t *data, size_t len);

/* 小端序编解码工具 / Little-endian serialization helpers */
static inline void mpm_put_u16(uint8_t *dst, uint16_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static inline void mpm_put_u32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static inline void mpm_put_u64(uint8_t *dst, uint64_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[4] = (uint8_t)((v >> 32U) & 0xFFU);
    dst[5] = (uint8_t)((v >> 40U) & 0xFFU);
    dst[6] = (uint8_t)((v >> 48U) & 0xFFU);
    dst[7] = (uint8_t)((v >> 56U) & 0xFFU);
}

static inline uint16_t mpm_get_u16(const uint8_t *src)
{
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8U));
}

static inline uint32_t mpm_get_u32(const uint8_t *src)
{
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8U) | ((uint32_t)src[2] << 16U) |
           ((uint32_t)src[3] << 24U);
}

static inline uint64_t mpm_get_u64(const uint8_t *src)
{
    return (uint64_t)src[0] | ((uint64_t)src[1] << 8U) | ((uint64_t)src[2] << 16U) |
           ((uint64_t)src[3] << 24U) | ((uint64_t)src[4] << 32U) | ((uint64_t)src[5] << 40U) |
           ((uint64_t)src[6] << 48U) | ((uint64_t)src[7] << 56U);
}

#endif
