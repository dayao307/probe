/* author : devin_ai */
#include "basic_internal.h"

#include <inttypes.h>
#include <stdio.h>

#include "../common/ber.h"

static bool next(struct ber_view *v, uint8_t tag, struct ber_view *out)
{
    struct ber_tlv t;
    if (!ber_next(v, &t) || t.tag != tag) {
        return false;
    }
    *out = t.value;
    return true;
}

static bool number(struct ber_view *v, int32_t *n)
{
    struct ber_view value;
    return next(v, 2U, &value) && ber_int32(value, n);
}

const char *basic_snmp_pdu(uint8_t type)
{
    static const char *const names[] = {"get",      "get-next", "response", "set",    "trap",
                                        "get-bulk", "inform",   "trap-v2",  "report", "encrypted"};
    return type < RTE_DIM(names) ? names[type] : NULL;
}

static bool oid(struct ber_view v, char *out, bool *truncated)
{
    uint64_t arc = 0U;
    unsigned used = 0U, start = 0U;
    bool first = true;
    if (v.len == 0U) {
        return false;
    }
    for (uint32_t i = 0U; i < v.len; ++i) {
        const uint8_t byte = v.data[i];
        if ((i == start && byte == 128U) || arc > (UINT32_MAX + UINT64_C(80)) >> 7U) {
            return false;
        }
        arc = (arc << 7U) | (byte & 127U);
        if ((byte & 128U) != 0U) {
            continue;
        }
        if (arc > UINT32_MAX + (first ? UINT64_C(80) : 0U)) {
            return false;
        }
        if (out != NULL && used < BASIC_OID_TEXT) {
            const unsigned left = BASIC_OID_TEXT - used;
            const unsigned root = arc < 40U ? 0U : arc < 80U ? 1U : 2U;
            const int n = first ? snprintf(out + used, left, "%u.%" PRIu64, root, arc - root * 40U)
                                : snprintf(out + used, left, ".%" PRIu64, arc);
            if (n < 0 || (unsigned)n >= left) {
                *truncated = true;
                out[used] = '\0';
                used = BASIC_OID_TEXT;
            } else {
                used += (unsigned)n;
            }
        }
        first = false;
        start = i + 1U;
        arc = 0U;
    }
    return start == v.len;
}

static bool bindings(const struct basic_config *cfg, struct ber_view v, struct basic_record *r)
{
    while (v.len != 0U) {
        struct ber_view bind, name;
        struct ber_tlv value;
        if (!next(&v, 0x30U, &bind) || !next(&bind, 6U, &name) || !ber_next(&bind, &value) ||
            bind.len != 0U) {
            return false;
        }
        char *out = r->oid_count < cfg->oid_max ? r->oids[r->oid_count] : NULL;
        bool truncated = false;
        if (!oid(name, out, &truncated)) {
            return false;
        }
        if (out == NULL || truncated) {
            r->oids_truncated = true;
        } else {
            ++r->oid_count;
        }
    }
    return true;
}

static bool pdu(const struct basic_config *cfg, struct ber_view v, struct basic_message *m)
{
    struct ber_tlv t;
    int32_t id, status, index;
    struct ber_view list;
    struct basic_record *r = &m->record;
    if (!ber_next(&v, &t) || v.len != 0U || t.tag < 0xa0U || t.tag > 0xa8U) {
        return false;
    }
    r->type = t.tag - 0xa0U;
    if (r->type == 4U) {
        return r->version == 0U;
    }
    if ((r->version == 0U && r->type > 4U) || (r->version != 3U && r->type == 8U) ||
        !number(&t.value, &id) || !number(&t.value, &status) || !number(&t.value, &index) ||
        !next(&t.value, 0x30U, &list) || t.value.len != 0U || !bindings(cfg, list, r)) {
        return false;
    }
    if (r->version != 3U) {
        m->id = (uint32_t)id;
    }
    m->response = r->type == 2U || r->type == 8U;
    m->terminal = r->type != 7U;
    return true;
}

static bool v3(const struct basic_config *cfg, struct ber_view v, struct basic_message *m)
{
    struct ber_view header, flags, params, engine, user, auth, priv;
    int32_t id, size, model, boots, time;
    if (!next(&v, 0x30U, &header) || !number(&header, &id) || id < 0 || !number(&header, &size) ||
        size < 484 || !next(&header, 4U, &flags) || flags.len != 1U || flags.data[0] > 7U ||
        !number(&header, &model) || model != 3 || header.len != 0U || !next(&v, 4U, &params) ||
        !ber_unwrap(params, 0x30U, &params) || !next(&params, 4U, &engine) ||
        !number(&params, &boots) || !number(&params, &time) || !next(&params, 4U, &user) ||
        user.len > 32U || !next(&params, 4U, &auth) || !next(&params, 4U, &priv) ||
        params.len != 0U || boots < 0 || time < 0) {
        return false;
    }
    m->id = (uint32_t)id;
    basic_text_append(&m->record.text[BASIC_USERNAME], cfg->field_max[BASIC_USERNAME], user.data,
                      user.len);
    if ((flags.data[0] & 2U) != 0U) {
        if ((flags.data[0] & 1U) == 0U || !ber_unwrap(v, 4U, &priv) || priv.len == 0U) {
            return false;
        }
        m->response = (flags.data[0] & 4U) == 0U;
        m->terminal = true;
        m->record.type = 9U;
        return true;
    }
    return ber_unwrap(v, 0x30U, &v) && next(&v, 4U, &engine) && next(&v, 4U, &priv) &&
           pdu(cfg, v, m);
}

bool basic_snmp(const struct basic_config *cfg, uint8_t l4, const uint8_t *p, uint32_t n,
                struct basic_message *m)
{
    (void)l4;
    struct ber_view msg = {p, n}, community;
    int32_t version;
    if (!ber_validate(msg) || !ber_unwrap(msg, 0x30U, &msg) || !number(&msg, &version) ||
        (version != 0 && version != 1 && version != 3)) {
        return false;
    }
    m->record.version = (uint8_t)version;
    m->context = (uint32_t)version;
    if (version == 3) {
        return v3(cfg, msg, m);
    }
    if (!next(&msg, 4U, &community)) {
        return false;
    }
    if (community.len != 0U) {
        basic_text_append(&m->record.text[BASIC_COMMUNITY], cfg->field_max[BASIC_COMMUNITY],
                          (const uint8_t *)"***", 3U);
        m->record.text[BASIC_COMMUNITY].truncated |=
            community.len > cfg->field_max[BASIC_COMMUNITY];
    }
    return pdu(cfg, msg, m);
}
