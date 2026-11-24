#include "detect_buf.h"

#include <stddef.h>

bool detect_buf_init(struct detect_buf *buffer, uint16_t buffer_id, const uint8_t *data,
                     uint32_t length, uint16_t flags)
{
    if (buffer == NULL || (data == NULL && length != 0U) || length > DETECT_BUF_MAX_SIZE) {
        return false;
    }
    buffer->data = data;
    buffer->length = length;
    buffer->buffer_id = buffer_id;
    buffer->flags = flags;
    return true;
}

bool detect_buf_valid(const struct detect_buf *buffer)
{
    return buffer != NULL && (buffer->data != NULL || buffer->length == 0U) &&
           buffer->length <= DETECT_BUF_MAX_SIZE;
}
