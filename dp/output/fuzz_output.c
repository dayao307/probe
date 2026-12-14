#include "http_response.h"
#include "rowbinary.h"

#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size <= OUTPUT_HTTP_RESPONSE_MAX) {
        char response[OUTPUT_HTTP_RESPONSE_MAX + 1U];
        memcpy(response, data, size);
        response[size] = '\0';
        (void)output_http_response_ok(response, size);
    }
    struct dp_output_json json;
    uint8_t row[OUTPUT_ROWBINARY_MAX];
    unsigned table;
    const struct dp_output_json prepared = {
        .type = size == 0U ? DP_EVENT_SESSION : DP_EVENT_SESSION + data[0] % 4U,
        .data = (const char *)data,
        .length = size,
    };
    (void)output_rowbinary_prepared(&prepared, row, &table);
    if (dp_output_serialize(data, size, &json)) {
        (void)output_rowbinary(data, size, row, &table);
        dp_output_json_clear(&json);
    }
    return 0;
}
