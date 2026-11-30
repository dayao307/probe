#ifndef PROBE_TLS_EVENT_H
#define PROBE_TLS_EVENT_H

#include "event.h"
#include "tls.h"

bool tls_event_encode(const struct tls_record *record, uint64_t session_id,
                      const struct pkt_meta *meta, uint16_t lcore, uint8_t *out, size_t capacity,
                      size_t *written);

#endif
