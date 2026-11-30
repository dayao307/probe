#ifndef PROBE_DNS_WIRE_H
#define PROBE_DNS_WIRE_H

#include "dns.h"

struct dns_message {
    struct dns_question question;
    uint16_t id, flags, rcode;
    uint8_t answer_count, ip_count;
    bool answers_truncated, ips_truncated;
    struct dns_answer answers[DNS_ANSWER_MAX];
    char ips[DNS_ANSWER_MAX][46];
};

static inline uint16_t dns_u16(const uint8_t *data)
{
    return (uint16_t)((uint16_t)data[0] << 8U | data[1]);
}

bool dns_message_read(const uint8_t *data, uint32_t length, const struct dns_config *config,
                      struct dns_message *message);
bool dns_name_text(const struct dns_question *question, char *out, uint16_t limit);
const char *dns_type_text(uint16_t type);
const char *dns_class_text(uint16_t class);
const char *dns_rcode_text(uint16_t rcode);

#endif
