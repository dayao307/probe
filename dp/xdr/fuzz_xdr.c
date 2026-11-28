#include <string.h>

#include "xdr_internal.h"

static bool accept(void *arg, enum dp_xdr_kind kind, const char *json, size_t length)
{
    (void)arg;
    (void)kind;
    (void)json;
    return length > 0U;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2U || size > 4096U) {
        return 0;
    }
    const struct dp_xdr_identity id = {"fuzz", "00112233445566778899aabbccddeeff"};
    const struct dp_xdr_policy policy = {
        .kinds = DP_XDR_ALL_KINDS,
        .sample_per_million = DP_XDR_SAMPLE_SCALE,
    };
    struct dp_xdr *xdr = dp_xdr_create(&id, &policy, NULL, 0U, accept, NULL);
    if (xdr != NULL) {
        struct dp_output_json input = {
            .data = (char *)(data + 1U),
            .length = size - 1U,
            .type = (uint16_t)(data[0] % 4U + 1U),
            .session_id = 1U,
        };
        xdr_process(xdr, &input, data[0]);
        dp_xdr_destroy(xdr);
    }
    char text[4096];
    memcpy(text, data + 1U, size - 1U);
    text[size - 1U] = '\0';
    struct dp_xdr_tables *tables = dp_xdr_tables_create(1U);
    if (tables != NULL) {
        const struct dp_xdr_row row = {
            .kind = DP_XDR_GEOGRAPHY,
            .network = {{10}, 4U, 8U},
            .value = text,
        };
        dp_xdr_tables_load(tables, &row, 1U);
        dp_xdr_tables_destroy(tables);
    }
    return 0;
}
