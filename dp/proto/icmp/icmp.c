/* author : devin_ai */
#include "basic_internal.h"

bool basic_icmp(const struct basic_config *cfg, uint8_t l4, const uint8_t *p, uint32_t n,
                struct basic_message *m)
{
    (void)cfg;
    if (n < 4U || (l4 != 1U && l4 != 58U)) {
        return false;
    }
    const uint8_t req = l4 == 1U ? 8U : 128U;
    const uint8_t rsp = l4 == 1U ? 0U : 129U;
    if (p[0] != req && p[0] != rsp) {
        return true;
    }
    if (n < 8U || p[1] != 0U) {
        return false;
    }
    m->record.type = p[0];
    m->record.code = p[1];
    m->id = basic_be32(p + 4U);
    m->response = p[0] == rsp;
    m->terminal = true;
    return true;
}
