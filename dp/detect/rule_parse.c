/* author : devin_ai */

#include "rule_internal.h"

#include <stdlib.h>
#include <string.h>

bool rule_space(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

bool rule_name(const struct rule_parser *p, struct rule_slice s)
{
    if (s.start == s.end)
        return false;
    for (size_t i = s.start; i < s.end; i++) {
        const uint8_t c = p->rule->bytes[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.'))
            return false;
    }
    return true;
}

bool rule_equal(const struct rule_parser *p, struct rule_slice s, const char *text)
{
    const size_t length = s.end - s.start;
    return strlen(text) == length && memcmp(p->rule->bytes + s.start, text, length) == 0;
}

bool rule_uint(const struct rule_parser *p, struct rule_slice s, uint32_t max, uint32_t *out)
{
    if (s.start == s.end)
        return false;
    uint32_t n = 0;
    for (size_t i = s.start; i < s.end; i++) {
        const uint8_t c = p->rule->bytes[i];
        if (c < '0' || c > '9')
            return false;
        const uint32_t digit = c - '0';
        if (n > max / 10U || (n == max / 10U && digit > max % 10U))
            return false;
        n = n * 10U + digit;
    }
    *out = n;
    return true;
}

struct rule_span rule_span_of(struct rule_slice s)
{
    return (struct rule_span){(uint16_t)s.start, (uint16_t)(s.end - s.start)};
}

struct rule_slice rule_trim(const struct rule_parser *p, struct rule_slice s)
{
    while (s.start < s.end && rule_space(p->rule->bytes[s.start]))
        s.start++;
    while (s.start < s.end && rule_space(p->rule->bytes[s.end - 1U]))
        s.end--;
    return s;
}

void rule_skip_space(struct rule_parser *p)
{
    while (p->pos < p->length && rule_space(p->rule->bytes[p->pos]))
        p->pos++;
}

enum rule_status rule_fail(const struct rule_parser *p, enum rule_status status, size_t offset,
                           const char *reason)
{
    if (p->error != NULL)
        *p->error = (struct rule_error){offset, reason};
    return status;
}

enum rule_status rule_parse(const uint8_t *input, size_t length, struct rule **out,
                            struct rule_error *error)
{
    struct rule_parser p = {.length = length, .error = error};
    if (error != NULL)
        *error = (struct rule_error){0};
    if (out == NULL)
        return rule_fail(&p, RULE_INVALID, 0, "missing output pointer");
    *out = NULL;
    if (length > RULE_MAX_BYTES)
        return rule_fail(&p, RULE_LIMIT, RULE_MAX_BYTES, "rule too long");
    if (input == NULL || length == 0)
        return rule_fail(&p, RULE_INVALID, 0, "empty input");
    const uint8_t *nul = memchr(input, 0, length);
    if (nul != NULL)
        return rule_fail(&p, RULE_INVALID, (size_t)(nul - input), "NUL in rule");

    p.rule = calloc(1, sizeof(*p.rule) + length);
    if (p.rule == NULL)
        return rule_fail(&p, RULE_NOMEM, 0, "out of memory");
    memcpy(p.rule->bytes, input, length);
    enum rule_status status = rule_parse_header(&p);
    if (status == RULE_OK)
        status = rule_parse_options(&p);
    if (status == RULE_OK) {
        p.rule->tier = rule_recommend_tier(p.rule);
        *out = p.rule;
    } else {
        rule_free(p.rule);
    }
    return status;
}

void rule_free(struct rule *rule) { free(rule); }
