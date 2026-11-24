#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t offset = 14;
    uint16_t ether_type;

    if (size < offset) {
        return 0;
    }

    ether_type = (uint16_t)(((uint16_t)data[12] << 8) | data[13]);
    while ((ether_type == 0x8100 || ether_type == 0x88a8) && size >= offset + 4) {
        ether_type = (uint16_t)(((uint16_t)data[offset + 2] << 8) | data[offset + 3]);
        offset += 4;
    }

    if (ether_type == 0x0800 && size >= offset + 20) {
        size_t ip_header_length = (size_t)(data[offset] & 0x0f) * 4;
        if ((data[offset] >> 4) == 4 && ip_header_length >= 20 &&
            size >= offset + ip_header_length) {
            (void)data[offset + 9];
        }
    }
    return 0;
}
