/* author : devin_ai */

#include "rule.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct rule *rule = NULL;
    (void)rule_parse(data, size, &rule, NULL);
    rule_free(rule);
    return 0;
}
