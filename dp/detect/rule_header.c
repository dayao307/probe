/* author : devin_ai */

#include "rule_internal.h"

#include <arpa/inet.h>
#include <string.h>

static struct rule_slice word(struct rule_parser *p)
{
    rule_skip_space(p);
    const size_t start = p->pos;
    while (p->pos < p->length && !rule_space(p->rule->bytes[p->pos]) &&
           strchr("[],()!", p->rule->bytes[p->pos]) == NULL)
        p->pos++;
    return (struct rule_slice){start, p->pos};
}

static size_t separator(const struct rule_parser *p, struct rule_slice s, uint8_t c)
{
    size_t i = s.start;
    while (i < s.end && p->rule->bytes[i] != c)
        i++;
    return i;
}

static bool gap(const struct rule_parser *p)
{
    return p->pos < p->length && rule_space(p->rule->bytes[p->pos]);
}

static bool port(const struct rule_parser *p, struct rule_slice s, struct rule_term *term)
{
    const size_t colon = separator(p, s, ':');
    uint32_t first = 0;
    uint32_t last = UINT16_MAX;
    if (colon == s.end) {
        if (!rule_uint(p, s, UINT16_MAX, &first))
            return false;
        last = first;
    } else {
        if ((colon == s.start && colon + 1U == s.end) ||
            (colon > s.start &&
             !rule_uint(p, (struct rule_slice){s.start, colon}, UINT16_MAX, &first)) ||
            (colon + 1U < s.end &&
             !rule_uint(p, (struct rule_slice){colon + 1U, s.end}, UINT16_MAX, &last)) ||
            first > last)
            return false;
    }
    term->kind = RULE_PORT;
    term->data.port.first = (uint16_t)first;
    term->data.port.last = (uint16_t)last;
    return true;
}

static bool address(const struct rule_parser *p, struct rule_slice s, struct rule_term *term)
{
    const size_t slash = separator(p, s, '/');
    char text[INET6_ADDRSTRLEN];
    const size_t length = slash - s.start;
    if (length == 0 || length >= sizeof(text))
        return false;
    memcpy(text, p->rule->bytes + s.start, length);
    text[length] = '\0';
    const bool ipv6 = strchr(text, ':') != NULL;
    uint32_t prefix = ipv6 ? 128U : 32U;
    if (inet_pton(ipv6 ? AF_INET6 : AF_INET, text, term->data.address.bytes) != 1 ||
        (slash < s.end && !rule_uint(p, (struct rule_slice){slash + 1U, s.end}, prefix, &prefix)))
        return false;
    term->kind = ipv6 ? RULE_IPV6 : RULE_IPV4;
    term->data.address.prefix = (uint8_t)prefix;
    return true;
}

static enum rule_status expression(struct rule_parser *p, struct rule_expression *expr, bool ports)
{
    uint8_t groups[RULE_MAX_LIST_DEPTH];
    size_t depth = 0;
    bool need_term = true;
    for (;;) {
        if (!need_term && depth == 0)
            return RULE_OK;
        rule_skip_space(p);
        if (p->pos == p->length)
            return rule_fail(p, RULE_INVALID, p->pos, "incomplete header expression");
        uint8_t c = p->rule->bytes[p->pos];
        if (!need_term) {
            if (c == ']') {
                expr->terms[groups[--depth]].next = expr->count;
                p->pos++;
            } else if (c == ',') {
                need_term = true;
                p->pos++;
            } else {
                return rule_fail(p, RULE_INVALID, p->pos, "expected comma or closing bracket");
            }
            continue;
        }
        if (expr->count == RULE_MAX_LIST_NODES)
            return rule_fail(p, RULE_LIMIT, p->pos, "too many header terms");
        const uint8_t index = expr->count++;
        struct rule_term *term = &expr->terms[index];
        if (c == '!') {
            term->negated = true;
            p->pos++;
            rule_skip_space(p);
            if (p->pos == p->length)
                return rule_fail(p, RULE_INVALID, p->pos, "missing negated term");
            c = p->rule->bytes[p->pos];
        }
        if (c == '[') {
            if (depth == RULE_MAX_LIST_DEPTH)
                return rule_fail(p, RULE_LIMIT, p->pos, "header list nested too deeply");
            term->kind = RULE_LIST;
            groups[depth++] = index;
            p->pos++;
            continue;
        }
        const struct rule_slice s = word(p);
        if (c == '$') {
            const struct rule_slice name = {s.start + 1U, s.end};
            if (name.end - name.start > RULE_MAX_NAME)
                return rule_fail(p, RULE_LIMIT, name.start, "header variable name too long");
            if (!rule_name(p, name))
                return rule_fail(p, RULE_INVALID, name.start, "invalid header variable name");
            term->kind = RULE_VARIABLE;
            term->data.variable = rule_span_of(name);
        } else if (rule_equal(p, s, "any")) {
            term->kind = RULE_ANY;
        } else if (!(ports ? port(p, s, term) : address(p, s, term))) {
            return rule_fail(p, RULE_INVALID, s.start, ports ? "invalid port" : "invalid address");
        }
        term->next = expr->count;
        need_term = false;
    }
}

enum rule_status rule_parse_header(struct rule_parser *p)
{
    static const char *const actions[] = {
        "alert", "drop", "pass", "reject", "rejectsrc", "rejectdst", "rejectboth",
    };
    const struct rule_slice action = word(p);
    size_t i = 0;
    while (i < sizeof(actions) / sizeof(actions[0]) && !rule_equal(p, action, actions[i]))
        i++;
    if (i == sizeof(actions) / sizeof(actions[0]))
        return rule_fail(p, RULE_INVALID, action.start, "invalid action");
    p->rule->action = (enum rule_action)i;
    if (!gap(p))
        return rule_fail(p, RULE_INVALID, p->pos, "expected protocol after whitespace");
    const struct rule_slice protocol = word(p);
    if (protocol.end - protocol.start > RULE_MAX_NAME)
        return rule_fail(p, RULE_LIMIT, protocol.start, "protocol name too long");
    if (!rule_name(p, protocol))
        return rule_fail(p, RULE_INVALID, protocol.start, "invalid protocol");
    p->rule->protocol = rule_span_of(protocol);

    if (!gap(p))
        return rule_fail(p, RULE_INVALID, p->pos, "expected source address after whitespace");
    enum rule_status status = expression(p, &p->rule->src_addr, false);
    if (status != RULE_OK)
        return status;
    if (!gap(p))
        return rule_fail(p, RULE_INVALID, p->pos, "expected source port after whitespace");
    status = expression(p, &p->rule->src_port, true);
    if (status != RULE_OK)
        return status;
    if (!gap(p))
        return rule_fail(p, RULE_INVALID, p->pos, "expected direction after whitespace");
    const struct rule_slice direction = word(p);
    if (rule_equal(p, direction, "<>"))
        p->rule->direction = RULE_BIDIRECTIONAL;
    else if (!rule_equal(p, direction, "->"))
        return rule_fail(p, RULE_INVALID, direction.start, "invalid direction");
    if (!gap(p))
        return rule_fail(p, RULE_INVALID, p->pos, "expected destination address after whitespace");
    status = expression(p, &p->rule->dst_addr, false);
    if (status != RULE_OK)
        return status;
    if (!gap(p))
        return rule_fail(p, RULE_INVALID, p->pos, "expected destination port after whitespace");
    return expression(p, &p->rule->dst_port, true);
}
