#ifndef PROBE_OUTPUT_ROWBINARY_H
#define PROBE_OUTPUT_ROWBINARY_H

#include "output.h"

#define OUTPUT_ROWBINARY_TABLES 15U
#define OUTPUT_ROWBINARY_MAX (DP_EVENT_MAX_BYTES * 2U + DP_EVENT_MAX_TLVS * 16U)

/* 将已经通过 JSON 校验的事件编码为一行。 / Encode one event already validated by the JSON path. */
size_t output_rowbinary(const uint8_t *data, size_t length, uint8_t *row, unsigned *table);
size_t output_rowbinary_prepared(const char *data, size_t length, uint16_t type, uint8_t *row,
                                 unsigned *table);
const char *output_rowbinary_table(unsigned table);

#endif
