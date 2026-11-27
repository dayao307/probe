#include "output.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct dp_output_json json;
    if (dp_output_serialize(data, size, &json)) {
        dp_output_json_clear(&json);
    }
    return 0;
}
