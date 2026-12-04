#ifndef PROBE_RULE_INTERNAL_H
#define PROBE_RULE_INTERNAL_H

/* author : devin_ai */

#include "rule.h"

struct rule_parser {
    struct rule *rule;
    size_t length;
    size_t pos;
    struct rule_error *error;
};

struct rule_slice {
    size_t start;
    size_t end;
};

bool rule_space(uint8_t c);
bool rule_name(const struct rule_parser *p, struct rule_slice s);
bool rule_equal(const struct rule_parser *p, struct rule_slice s, const char *text);
bool rule_uint(const struct rule_parser *p, struct rule_slice s, uint32_t max, uint32_t *out);
struct rule_span rule_span_of(struct rule_slice s);
struct rule_slice rule_trim(const struct rule_parser *p, struct rule_slice s);
void rule_skip_space(struct rule_parser *p);
enum rule_status rule_fail(const struct rule_parser *p, enum rule_status status, size_t offset,
                           const char *reason);
enum rule_status rule_parse_header(struct rule_parser *p);
enum rule_status rule_parse_options(struct rule_parser *p);
enum rule_tier rule_recommend_tier(const struct rule *rule);

#endif
