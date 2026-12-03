/* author : devin_ai */
#include "basic_internal.h"

bool basic_ntp(const struct basic_config *cfg, uint8_t l4, const uint8_t *p, uint32_t n,
               struct basic_message *m)
{
    (void)cfg;
    (void)l4;
    if (n == 0U) {
        return false;
    }
    const uint8_t version = (p[0] >> 3U) & 7U;
    const uint8_t mode = p[0] & 7U;
    if (version == 0U || version > 4U) {
        return false;
    }
    if (mode != 3U && mode != 4U) {
        return true;
    }
    if (n < 48U) {
        return false;
    }
    const uint8_t *t = p + (mode == 4U ? 24U : 40U);
    m->id = (uint64_t)basic_be32(t) << 32U | basic_be32(t + 4U);
    m->record.version = version;
    m->record.mode = mode;
    m->record.stratum = p[1];
    m->response = mode == 4U;
    m->terminal = m->id != 0U;
    return true;
}
