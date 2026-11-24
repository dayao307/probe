#ifndef PROBE_CONFIG_H
#define PROBE_CONFIG_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

struct dp_config {
    uint32_t version;
    uint32_t flow_timeout_seconds;
    uint32_t max_parse_bytes;
    uint16_t max_event_tlvs;
    uint16_t flags;
};

struct dp_config_store {
    _Atomic(const struct dp_config *) current;
};

bool dp_config_valid(const struct dp_config *config);
void dp_config_store_init(struct dp_config_store *store, const struct dp_config *initial);
const struct dp_config *dp_config_load(const struct dp_config_store *store);
const struct dp_config *dp_config_publish(struct dp_config_store *store,
                                          const struct dp_config *replacement);

#endif
