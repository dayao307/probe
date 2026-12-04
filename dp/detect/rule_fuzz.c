/* author : devin_ai */

#include "rule_file.h"

static void discard(const struct rule_record *record, void *context)
{
    (void)record;
    (void)context;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct rule *rule = NULL;
    (void)rule_parse(data, size, &rule, NULL);
    rule_free(rule);
    struct rule_file file = {0};
    rule_file_feed(&file, data, size / 2U, discard, NULL);
    rule_file_feed(&file, data + size / 2U, size - size / 2U, discard, NULL);
    rule_file_finish(&file, discard, NULL);
    return 0;
}
