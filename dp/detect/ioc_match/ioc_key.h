/* author : devin_ai */
#ifndef PROBE_IOC_KEY_H
#define PROBE_IOC_KEY_H

#include "ioc.h"

/* 分隔位置用于域名的逐级查询。 Label boundaries delimit successive suffix candidates. */
struct ioc_normalized {
    uint16_t length;
    uint8_t labels;
    uint8_t label_end[(IOC_DOMAIN_MAX + 1U) / 2U];
    uint8_t data[IOC_URL_MAX];
};

bool ioc_normalize(const struct ioc_key *key, struct ioc_normalized *out);
uint64_t ioc_xxh64(const uint8_t *data, uint16_t length);

#endif
