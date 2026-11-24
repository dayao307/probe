#ifndef PROBE_DETECT_BUF_H
#define PROBE_DETECT_BUF_H

#include <stdbool.h>
#include <stdint.h>

#define DETECT_BUF_MAX_SIZE (1024U * 1024U)

#define DETECT_BUF_F_NORMALIZED (1U << 0)
#define DETECT_BUF_F_TRUNCATED (1U << 1)

struct detect_buf {
    const uint8_t *data;
    uint32_t length;
    uint16_t buffer_id;
    uint16_t flags;
};

bool detect_buf_init(struct detect_buf *buffer, uint16_t buffer_id, const uint8_t *data,
                     uint32_t length, uint16_t flags);
bool detect_buf_valid(const struct detect_buf *buffer);

#endif
