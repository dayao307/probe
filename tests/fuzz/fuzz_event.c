#include <stddef.h>
#include <stdint.h>

#include "event.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct dp_event_header header;
    struct dp_event_tlv tlvs[DP_EVENT_MAX_TLVS];
    size_t count;

    if (size <= DP_EVENT_MAX_BYTES) {
        (void)dp_event_tlvs_decode(data, size, tlvs, DP_EVENT_MAX_TLVS, &count);
        if (size >= DP_EVENT_HEADER_SIZE) {
            (void)dp_event_header_decode(data, size, &header);
        }
    }
    return 0;
}
