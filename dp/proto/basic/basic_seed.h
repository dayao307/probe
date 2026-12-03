/* author : devin_ai */
#ifndef PROBE_BASIC_SEED_H
#define PROBE_BASIC_SEED_H

#include "basic.h"

static inline unsigned basic_seed(struct basic_worker *w, enum basic_proto proto, const uint8_t *p,
                                  size_t n, uint64_t start)
{
    static const uint16_t ports[] = {67U, 0U, 0U, 123U, 161U};
    unsigned packets = 0U;
    while (n >= 3U && packets < 64U) {
        const bool response = (p[0] & 1U) != 0U;
        const uint32_t len = ((uint32_t)p[1] << 8U) | p[2];
        if (len > n - 3U) {
            break;
        }
        const uint16_t client = proto == BASIC_DHCP ? 68U : 41000U;
        const uint16_t server = ports[proto];
        struct basic_input in = {.worker = w,
                                 .tsc = start + ++packets,
                                 .session_id = 1U,
                                 .addr_len = 4U,
                                 .l4 = proto == BASIC_ICMP ? 1U : 17U,
                                 .src = {192U, 0U, 2U, response ? 2U : 1U},
                                 .dst = {192U, 0U, 2U, response ? 1U : 2U},
                                 .src_port = response ? server : client,
                                 .dst_port = response ? client : server};
        (void)basic_feed(&in, proto, p + 3U, len);
        p += len + 3U;
        n -= len + 3U;
    }
    return packets;
}

#endif
