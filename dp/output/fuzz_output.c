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
    if (dp_output_serialize(data, size, &json)) {
        uint8_t row[OUTPUT_ROWBINARY_MAX];
        unsigned table;
        (void)output_rowbinary(data, size, row, &table);
        dp_output_json_clear(&json);
    }
    return 0;
}
