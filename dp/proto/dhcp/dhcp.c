/* author : devin_ai */
#include "basic_internal.h"

#include <string.h>

struct options {
    uint8_t type, overload;
};

static bool options(const struct basic_config *cfg, const uint8_t *p, uint32_t n,
                    struct basic_record *r, struct options *opt, bool main)
{
    for (uint32_t i = 0U; i < n;) {
        const uint8_t tag = p[i++];
        if (tag == 255U) {
            return true;
        }
        if (tag == 0U) {
            continue;
        }
        if (i == n) {
            return false;
        }
        const uint8_t len = p[i++];
        if (len > n - i) {
            return false;
        }
        if (tag == 53U) {
            if (!main || len != 1U || opt->type != 0U || p[i] == 0U) {
                return false;
            }
            opt->type = p[i];
        } else if (tag == 52U && main) {
            if (len != 1U || opt->overload != 0U || p[i] == 0U || p[i] > 3U) {
                return false;
            }
            opt->overload = p[i];
        } else if (tag == 51U) {
            if (len != 4U || r->has_lease) {
                return false;
            }
            r->has_lease = true;
            r->lease = basic_be32(p + i);
        } else if (tag == 12U || tag == 60U) {
            const enum basic_field f = tag == 12U ? BASIC_HOSTNAME : BASIC_VENDOR_CLASS;
            basic_text_append(&r->text[f], cfg->field_max[f], p + i, len);
        }
        i += len;
    }
    return false;
}

bool basic_dhcp(const struct basic_config *cfg, uint8_t l4, const uint8_t *p, uint32_t n,
                struct basic_message *m)
{
    (void)l4;
    if (n < 240U || p[1] != 1U || p[2] != 6U || (p[0] != 1U && p[0] != 2U) ||
        basic_be32(p + 236U) != UINT32_C(0x63825363)) {
        return false;
    }
    struct basic_record *r = &m->record;
    struct options opt = {0};
    if (!options(cfg, p + 240U, n - 240U, r, &opt, true) || opt.type == 0U ||
        ((opt.overload & 1U) != 0U && !options(cfg, p + 108U, 128U, r, &opt, false)) ||
        ((opt.overload & 2U) != 0U && !options(cfg, p + 44U, 64U, r, &opt, false))) {
        return false;
    }
    m->response = p[0] == 2U;
    m->terminal = m->response ? opt.type == 5U || opt.type == 6U
                              : opt.type == 1U || opt.type == 3U || opt.type == 8U;
    if ((m->response && (opt.type == 1U || opt.type == 3U || opt.type == 8U)) ||
        (!m->response && (opt.type == 5U || opt.type == 6U)) || (p[28] & 1U) != 0U ||
        memcmp(p + 28U, "\0\0\0\0\0\0", 6U) == 0) {
        return false;
    }
    m->id = basic_be32(p + 4U);
    r->type = opt.type;
    memcpy(r->mac, p + 28U, 6U);
    if (opt.type == 5U) {
        const uint8_t *assigned = basic_be32(p + 16U) != 0U ? p + 16U : p + 12U;
        r->has_ip = basic_be32(assigned) != 0U;
        memcpy(r->ip, assigned, sizeof(r->ip));
    }
    return true;
}
