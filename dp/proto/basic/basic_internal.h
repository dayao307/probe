/* author : devin_ai */
#ifndef PROBE_BASIC_INTERNAL_H
#define PROBE_BASIC_INTERNAL_H

#include "basic.h"

struct basic_message {
    struct basic_record record;
    uint64_t id;
    uint32_t context;
    bool response;
    bool terminal;
};

typedef bool (*basic_decode)(const struct basic_config *, uint8_t l4, const uint8_t *, uint32_t,
                             struct basic_message *);
bool basic_dhcp(const struct basic_config *, uint8_t, const uint8_t *, uint32_t,
                struct basic_message *);
bool basic_arp(const struct basic_config *, uint8_t, const uint8_t *, uint32_t,
               struct basic_message *);
bool basic_icmp(const struct basic_config *, uint8_t, const uint8_t *, uint32_t,
                struct basic_message *);
bool basic_ntp(const struct basic_config *, uint8_t, const uint8_t *, uint32_t,
               struct basic_message *);
bool basic_snmp(const struct basic_config *, uint8_t, const uint8_t *, uint32_t,
                struct basic_message *);

void basic_text_append(struct basic_text *, uint16_t, const uint8_t *, uint32_t);

static inline uint16_t basic_be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8U | p[1]);
}

static inline uint32_t basic_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24U | (uint32_t)p[1] << 16U | (uint32_t)p[2] << 8U | p[3];
}

#endif
