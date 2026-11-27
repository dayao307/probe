/* 存储策略：默认值、校验、RCU 风格发布、指定会话匹配与文本解析（冷路径）。
 * Storage policy: defaults, validation, publish, specified-session match and text parsing. */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "dp_pcap.h"

#define POLICY_LINE_MAX 256U
#define POLICY_LINES_MAX 512U

void dp_pcap_policy_default(struct dp_pcap_policy *policy)
{
    if (policy == NULL) {
        return;
    }
    memset(policy, 0, sizeof(*policy));
    policy->version = 1U;
    policy->enable_mask = (1U << DP_PCAP_REASON_FIRST_N) | (1U << DP_PCAP_REASON_ALERT) |
                          (1U << DP_PCAP_REASON_IOC) | (1U << DP_PCAP_REASON_SESSION) |
                          (1U << DP_PCAP_REASON_RULE);
    policy->first_n = 16U;
    policy->pre_packets = 32U;
    policy->snaplen = DP_PCAP_MAX_SNAPLEN;
}

static bool rule_valid(const struct dp_pcap_session_rule *rule)
{
    if (rule->ip_version == 4U) {
        return rule->prefix_len <= 32U;
    }
    if (rule->ip_version == 6U) {
        return rule->prefix_len <= 128U;
    }
    return false;
}

bool dp_pcap_policy_valid(const struct dp_pcap_policy *policy, uint16_t pre_capacity)
{
    uint32_t allowed = 0U;

    if (policy == NULL) {
        return false;
    }
    for (uint32_t reason = DP_PCAP_REASON_FIRST_N; reason < DP_PCAP_REASON_COUNT; reason++) {
        allowed |= 1U << reason;
    }
    if ((policy->enable_mask & ~allowed) != 0U || policy->first_n > DP_PCAP_MAX_FIRST_N ||
        policy->pre_packets > pre_capacity || policy->pre_packets > DP_PCAP_MAX_PRE_PACKETS ||
        policy->snaplen < DP_PCAP_MIN_SNAPLEN || policy->snaplen > DP_PCAP_MAX_SNAPLEN ||
        policy->rule_count > DP_PCAP_MAX_SESSION_RULES) {
        return false;
    }
    for (uint16_t i = 0U; i < policy->rule_count; i++) {
        if (!rule_valid(&policy->rules[i])) {
            return false;
        }
    }
    return true;
}

void dp_pcap_policy_store_init(struct dp_pcap_policy_store *store,
                               const struct dp_pcap_policy *initial)
{
    if (store != NULL) {
        atomic_init(&store->current, initial);
    }
}

const struct dp_pcap_policy *dp_pcap_policy_load(const struct dp_pcap_policy_store *store)
{
    if (store == NULL) {
        return NULL;
    }
    return atomic_load_explicit(&((struct dp_pcap_policy_store *)(uintptr_t)store)->current,
                                memory_order_acquire);
}

const struct dp_pcap_policy *dp_pcap_policy_publish(struct dp_pcap_policy_store *store,
                                                    const struct dp_pcap_policy *replacement)
{
    if (store == NULL) {
        return NULL;
    }
    return atomic_exchange_explicit(&store->current, replacement, memory_order_acq_rel);
}

static bool prefix_match(const uint8_t *addr, const uint8_t *prefix, uint8_t bits)
{
    uint8_t full = (uint8_t)(bits / 8U);
    uint8_t rest = (uint8_t)(bits % 8U);

    if (full > 16U || memcmp(addr, prefix, full) != 0) {
        return false;
    }
    if (rest == 0U) {
        return true;
    }
    uint8_t mask = (uint8_t)(0xFFU << (8U - rest));
    return (uint8_t)(addr[full] & mask) == (uint8_t)(prefix[full] & mask);
}

static bool endpoint_match(const struct dp_pcap_session_rule *rule, const uint8_t *addr,
                           uint16_t port_be)
{
    if (rule->port != 0U && rte_be_to_cpu_16(port_be) != rule->port) {
        return false;
    }
    return prefix_match(addr, rule->addr, rule->prefix_len);
}

bool dp_pcap_policy_match(const struct dp_pcap_policy *policy, const struct pkt_flow_key *key)
{
    const uint8_t *src;
    const uint8_t *dst;
    uint16_t count;

    if (policy == NULL || key == NULL) {
        return false;
    }
    if (key->ip_version == 4U) {
        src = (const uint8_t *)&key->address.ipv4.src;
        dst = (const uint8_t *)&key->address.ipv4.dst;
    } else if (key->ip_version == 6U) {
        src = key->address.ipv6.src;
        dst = key->address.ipv6.dst;
    } else {
        return false;
    }
    count = RTE_MIN(policy->rule_count, (uint16_t)DP_PCAP_MAX_SESSION_RULES);
    for (uint16_t i = 0U; i < count; i++) {
        const struct dp_pcap_session_rule *rule = &policy->rules[i];

        if (rule->ip_version != key->ip_version ||
            (rule->l4_proto != 0U && rule->l4_proto != key->l4_proto)) {
            continue;
        }
        if (endpoint_match(rule, src, key->src_port) || endpoint_match(rule, dst, key->dst_port)) {
            return true;
        }
    }
    return false;
}

static void set_error(char *error, size_t capacity, unsigned int line, const char *message)
{
    if (error != NULL && capacity > 0U) {
        (void)snprintf(error, capacity, "第 %u 行：%s", line, message);
    }
}

static bool parse_u64(const char *text, uint64_t max, uint64_t *out)
{
    uint64_t value = 0U;
    size_t length = strlen(text);

    if (length == 0U || length > 20U) {
        return false;
    }
    for (size_t i = 0U; i < length; i++) {
        uint64_t digit;

        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        digit = (uint64_t)(text[i] - '0');
        if (value > (max - digit) / 10U) {
            return false;
        }
        value = value * 10U + digit;
    }
    *out = value;
    return true;
}

static bool parse_enable(char *value, uint32_t *mask)
{
    static const char *const names[DP_PCAP_REASON_COUNT] = {
        [DP_PCAP_REASON_FIRST_N] = "first_n", [DP_PCAP_REASON_ALERT] = "alert",
        [DP_PCAP_REASON_IOC] = "ioc",         [DP_PCAP_REASON_SESSION] = "session",
        [DP_PCAP_REASON_RULE] = "rule",
    };
    char *save = NULL;
    uint32_t result = 0U;

    if (strcmp(value, "none") == 0) {
        *mask = 0U;
        return true;
    }
    for (char *item = strtok_r(value, ",", &save); item != NULL;
         item = strtok_r(NULL, ",", &save)) {
        bool found = false;

        for (uint32_t i = DP_PCAP_REASON_FIRST_N; i <= DP_PCAP_REASON_RULE; i++) {
            if (names[i] != NULL && strcmp(item, names[i]) == 0) {
                result |= 1U << i;
                found = true;
            }
        }
        if (!found) {
            return false;
        }
    }
    *mask = result;
    return true;
}

/* 语法：session=<地址>[/<前缀>][,<端口>[,<协议号>]]。 / Syntax of a session rule. */
static bool parse_session(char *value, struct dp_pcap_session_rule *rule)
{
    char *save = NULL;
    char *address = strtok_r(value, ",", &save);
    char *port = strtok_r(NULL, ",", &save);
    char *proto = strtok_r(NULL, ",", &save);
    char *slash;
    uint64_t number;

    if (address == NULL || strtok_r(NULL, ",", &save) != NULL) {
        return false;
    }
    memset(rule, 0, sizeof(*rule));
    slash = strchr(address, '/');
    if (slash != NULL) {
        *slash = '\0';
    }
    if (inet_pton(AF_INET, address, rule->addr) == 1) {
        rule->ip_version = 4U;
        rule->prefix_len = 32U;
    } else if (inet_pton(AF_INET6, address, rule->addr) == 1) {
        rule->ip_version = 6U;
        rule->prefix_len = 128U;
    } else {
        return false;
    }
    if (slash != NULL) {
        if (!parse_u64(slash + 1, rule->prefix_len, &number)) {
            return false;
        }
        rule->prefix_len = (uint8_t)number;
    }
    if (port != NULL) {
        if (!parse_u64(port, UINT16_MAX, &number)) {
            return false;
        }
        rule->port = (uint16_t)number;
    }
    if (proto != NULL) {
        if (!parse_u64(proto, UINT8_MAX, &number)) {
            return false;
        }
        rule->l4_proto = (uint8_t)number;
    }
    return true;
}

static size_t trim(char *line)
{
    size_t length = strlen(line);
    size_t start = 0U;

    while (length > 0U &&
           (line[length - 1U] == ' ' || line[length - 1U] == '\t' || line[length - 1U] == '\r')) {
        line[--length] = '\0';
    }
    while (start < length && (line[start] == ' ' || line[start] == '\t')) {
        start++;
    }
    if (start > 0U) {
        memmove(line, line + start, length - start + 1U);
    }
    return length - start;
}

static bool apply_line(char *line, struct dp_pcap_policy *policy, const char **message)
{
    char *eq = strchr(line, '=');
    uint64_t number;

    *message = "格式应为 key=value";
    if (eq == NULL) {
        return false;
    }
    *eq = '\0';
    char *value = eq + 1;

    (void)trim(line);
    (void)trim(value);

    *message = "取值非法";
    if (strcmp(line, "first_n") == 0) {
        if (!parse_u64(value, DP_PCAP_MAX_FIRST_N, &number)) {
            return false;
        }
        policy->first_n = (uint16_t)number;
    } else if (strcmp(line, "pre_packets") == 0) {
        if (!parse_u64(value, DP_PCAP_MAX_PRE_PACKETS, &number)) {
            return false;
        }
        policy->pre_packets = (uint16_t)number;
    } else if (strcmp(line, "snaplen") == 0) {
        if (!parse_u64(value, DP_PCAP_MAX_SNAPLEN, &number) || number < DP_PCAP_MIN_SNAPLEN) {
            return false;
        }
        policy->snaplen = (uint32_t)number;
    } else if (strcmp(line, "post_packets") == 0) {
        if (!parse_u64(value, UINT32_MAX, &number)) {
            return false;
        }
        policy->post_packets = (uint32_t)number;
    } else if (strcmp(line, "session_max_bytes") == 0) {
        if (!parse_u64(value, UINT64_MAX, &number)) {
            return false;
        }
        policy->session_max_bytes = number;
    } else if (strcmp(line, "version") == 0) {
        if (!parse_u64(value, UINT32_MAX, &number)) {
            return false;
        }
        policy->version = (uint32_t)number;
    } else if (strcmp(line, "enable") == 0) {
        return parse_enable(value, &policy->enable_mask);
    } else if (strcmp(line, "session") == 0) {
        if (policy->rule_count >= DP_PCAP_MAX_SESSION_RULES) {
            *message = "指定会话规则超过上限";
            return false;
        }
        if (!parse_session(value, &policy->rules[policy->rule_count])) {
            return false;
        }
        policy->rule_count++;
    } else {
        *message = "未知配置项";
        return false;
    }
    return true;
}

bool dp_pcap_policy_parse(const char *text, size_t length, struct dp_pcap_policy *policy,
                          char *error, size_t error_capacity)
{
    struct dp_pcap_policy parsed;
    size_t pos = 0U;
    unsigned int line_no = 0U;

    if (text == NULL || policy == NULL) {
        set_error(error, error_capacity, 0U, "参数为空");
        return false;
    }
    dp_pcap_policy_default(&parsed);
    while (pos < length) {
        char line[POLICY_LINE_MAX];
        size_t end = pos;
        const char *message = NULL;

        if (++line_no > POLICY_LINES_MAX) {
            set_error(error, error_capacity, line_no, "行数超过上限");
            return false;
        }
        while (end < length && text[end] != '\n') {
            end++;
        }
        if (end - pos >= sizeof(line)) {
            set_error(error, error_capacity, line_no, "行过长");
            return false;
        }
        memcpy(line, text + pos, end - pos);
        line[end - pos] = '\0';
        pos = end < length ? end + 1U : end;
        if (trim(line) == 0U || line[0] == '#') {
            continue;
        }
        if (!apply_line(line, &parsed, &message)) {
            set_error(error, error_capacity, line_no, message);
            return false;
        }
    }
    if (!dp_pcap_policy_valid(&parsed, DP_PCAP_MAX_PRE_PACKETS)) {
        set_error(error, error_capacity, line_no, "策略校验失败");
        return false;
    }
    *policy = parsed;
    return true;
}
