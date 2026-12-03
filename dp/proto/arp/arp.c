/* author : devin_ai */
#include "basic_internal.h"

#include <string.h>

bool basic_arp(const struct basic_config *cfg, uint8_t l4, const uint8_t *p, uint32_t n,
               struct basic_message *m)
{
    (void)cfg;
    (void)l4;
    if (n < 28U || basic_be16(p) != 1U || basic_be16(p + 2U) != 0x0800U || p[4] != 6U ||
        p[5] != 4U || (basic_be16(p + 6U) != 1U && basic_be16(p + 6U) != 2U) || (p[8] & 1U) != 0U) {
        return false;
    }
    memcpy(m->record.mac, p + 8U, 6U);
    memcpy(m->record.ip, p + 14U, 4U);
    if (basic_be32(p + 14U) != 0U && memcmp(p + 8U, "\0\0\0\0\0\0", 6U) != 0) {
        m->record.has_ip = true;
    }
    return true;
}
