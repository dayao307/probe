/* author : devin_ai */

#ifndef PROBE_RULE_FILE_H
#define PROBE_RULE_FILE_H

#include "rule.h"

/* 单条文件记录，数据仅在回调内有效 / File record, valid only during the callback. */
struct rule_record {
    size_t first_line;
    enum rule_status status;
    const char *reason;
    size_t error_line;
    const struct rule *rule;
    const uint8_t *text;
    size_t length;
    const size_t *lines;
};

typedef void (*rule_record_fn)(const struct rule_record *record, void *context);

/* 按字节块读取一个文件；先清零 / Zero-initialize before streaming one file. */
struct rule_file {
    uint8_t text[RULE_MAX_BYTES + 2U];
    size_t lines[RULE_MAX_BYTES + 2U];
    size_t length;
    size_t line;
    size_t first_line;
    size_t overflow_line;
    bool comment;
    bool escaped;
    bool cr;
    bool continued;
};

/* 读取任意分块；最后调用 finish / Feed arbitrary chunks, then call finish at EOF. */
void rule_file_feed(struct rule_file *file, const uint8_t *data, size_t length, rule_record_fn emit,
                    void *context);
void rule_file_finish(struct rule_file *file, rule_record_fn emit, void *context);

#endif
