/* author : devin_ai */

#include "rule_file.h"
#include "rule_internal.h"

static size_t physical_line(const struct rule_file *file) { return file->line + 1U; }

static void emit_record(struct rule_file *file, bool dangling, rule_record_fn emit, void *context)
{
    if (file->first_line == 0)
        return;

    struct rule_record record = {
        .first_line = file->first_line,
        .text = file->text,
        .length = file->length,
        .lines = file->lines,
    };
    struct rule *rule = NULL;
    if (file->overflow_line != 0 || file->length > RULE_MAX_BYTES) {
        record.status = RULE_LIMIT;
        record.reason = "rule too long";
        record.error_line =
            file->overflow_line != 0 ? file->overflow_line : file->lines[RULE_MAX_BYTES];
    } else if (dangling) {
        record.status = RULE_INVALID;
        record.reason = "dangling line continuation";
        record.error_line = file->continued ? file->line : physical_line(file);
    } else {
        struct rule_error error;
        record.status = rule_parse(file->text, file->length, &rule, &error);
        record.rule = rule;
        record.reason = error.reason;
        if (record.status != RULE_OK)
            record.error_line =
                error.offset < file->length ? file->lines[error.offset] : physical_line(file);
    }
    emit(&record, context);
    rule_free(rule);
    file->length = 0;
    file->first_line = 0;
    file->overflow_line = 0;
}

static void trim_cr(struct rule_file *file)
{
    if (file->cr && file->overflow_line == 0)
        file->length--;
}

static void finish_line(struct rule_file *file, rule_record_fn emit, void *context)
{
    trim_cr(file);
    file->continued = file->escaped;
    if (file->continued) {
        if (file->overflow_line == 0)
            file->length--;
    } else {
        emit_record(file, false, emit, context);
    }
    file->line++;
    file->escaped = false;
    file->cr = false;
    file->comment = false;
}

void rule_file_feed(struct rule_file *file, const uint8_t *data, size_t length, rule_record_fn emit,
                    void *context)
{
    for (size_t i = 0; i < length; i++) {
        const uint8_t c = data[i];
        if (c == '\n') {
            finish_line(file, emit, context);
            continue;
        }
        if (file->comment)
            continue;
        if (file->first_line == 0) {
            if (rule_space(c))
                continue;
            if (c == '#') {
                file->comment = true;
                continue;
            }
            file->first_line = physical_line(file);
        }
        if (file->length < sizeof(file->text)) {
            file->lines[file->length] = physical_line(file);
            file->text[file->length++] = c;
        } else if (file->overflow_line == 0) {
            file->overflow_line = file->lines[RULE_MAX_BYTES];
        }
        file->continued = false;
        if (c != '\r' || file->cr)
            file->escaped = c == '\\' && !file->escaped && !file->cr;
        file->cr = c == '\r';
    }
}

void rule_file_finish(struct rule_file *file, rule_record_fn emit, void *context)
{
    trim_cr(file);
    emit_record(file, file->escaped || file->continued, emit, context);
    file->escaped = false;
    file->cr = false;
    file->continued = false;
}
