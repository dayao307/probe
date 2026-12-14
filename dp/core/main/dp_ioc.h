#ifndef PROBE_DP_SERVICE_IOC_H
#define PROBE_DP_SERVICE_IOC_H

#include "ioc.h"

struct service_intel;

struct service_intel *service_intel_open(const char *directory, int socket_id);
void service_intel_close(struct service_intel *intel);
const struct ioc_table *service_intel_table(const struct service_intel *intel);
size_t service_intel_alert(const struct service_intel *intel, const struct pkt_meta *meta,
                           enum ioc_hit_site site, const struct ioc_key *key, uint32_t id,
                           uint64_t session, uint32_t seq, uint64_t time, uint16_t lcore,
                           uint16_t flags, uint8_t *event, size_t capacity);

#endif
