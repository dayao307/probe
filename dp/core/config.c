#include "config.h"

#include "event.h"
#include "proto_parser.h"

bool dp_config_valid(const struct dp_config *config)
{
    return config != NULL && config->version > 0U && config->flow_timeout_seconds > 0U &&
           config->max_parse_bytes <= PROTO_PARSER_MAX_INPUT &&
           config->max_event_tlvs <= DP_EVENT_MAX_TLVS;
}

void dp_config_store_init(struct dp_config_store *store, const struct dp_config *initial)
{
    if (store != NULL) {
        atomic_init(&store->current, initial);
    }
}

const struct dp_config *dp_config_load(const struct dp_config_store *store)
{
    if (store == NULL) {
        return NULL;
    }
    return atomic_load_explicit(&store->current, memory_order_acquire);
}

const struct dp_config *dp_config_publish(struct dp_config_store *store,
                                          const struct dp_config *replacement)
{
    if (store == NULL || replacement == NULL || !dp_config_valid(replacement)) {
        return NULL;
    }
    return atomic_exchange_explicit(&store->current, replacement, memory_order_acq_rel);
}
