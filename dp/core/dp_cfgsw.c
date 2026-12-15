/* T20 RCU 配置切换实现，设计见 dp_cfgsw.h。全部函数运行在管理线程（冷路径）。 */
#include "dp_cfgsw.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_cycles.h>

#include "event.h"
#include "proto_parser.h"

#define DP_CFGSW_WAIT_STEP_US 50U

static void cfgsw_error(char *error, uint32_t capacity, const char *format, ...)
{
    va_list args;

    if (error == NULL || capacity == 0U) {
        return;
    }
    va_start(args, format);
    (void)vsnprintf(error, capacity, format, args);
    va_end(args);
}

static int parse_bounded(const char *value, uint64_t min, uint64_t max, uint64_t *out)
{
    char *end = NULL;
    unsigned long long parsed;

    if (value == NULL || *value == '\0' || *value == '-' || *value == '+') {
        return -1;
    }
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed < min || parsed > max) {
        return -1;
    }
    *out = (uint64_t)parsed;
    return 0;
}

void dp_cfgsw_defaults(struct dp_config *config)
{
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->version = 1U;
    config->flow_timeout_seconds = DP_CFGSW_DEFAULT_FLOW_TIMEOUT_S;
    config->max_parse_bytes = DP_CFGSW_DEFAULT_MAX_PARSE_BYTES;
    config->max_event_tlvs = DP_CFGSW_DEFAULT_MAX_EVENT_TLVS;
}

int dp_cfgsw_apply_kv(struct dp_config *config, const char *key, const char *value)
{
    uint64_t parsed = 0U;

    if (config == NULL || key == NULL || value == NULL) {
        return -1;
    }
    if (strcmp(key, "runtime.flow_timeout_s") == 0) {
        if (parse_bounded(value, 1U, DP_CFGSW_MAX_FLOW_TIMEOUT_S, &parsed) != 0) {
            return -1;
        }
        config->flow_timeout_seconds = (uint32_t)parsed;
    } else if (strcmp(key, "runtime.max_parse_bytes") == 0) {
        if (parse_bounded(value, 0U, PROTO_PARSER_MAX_INPUT, &parsed) != 0) {
            return -1;
        }
        config->max_parse_bytes = (uint32_t)parsed;
    } else if (strcmp(key, "runtime.max_event_tlvs") == 0) {
        if (parse_bounded(value, 0U, DP_EVENT_MAX_TLVS, &parsed) != 0) {
            return -1;
        }
        config->max_event_tlvs = (uint16_t)parsed;
    } else if (strcmp(key, "runtime.flags") == 0) {
        if (parse_bounded(value, 0U, UINT16_MAX, &parsed) != 0) {
            return -1;
        }
        config->flags = (uint16_t)parsed;
    } else {
        return -2;
    }
    return 0;
}

static char *trim(char *text)
{
    char *end;

    while (*text == ' ' || *text == '\t') {
        text++;
    }
    end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r')) {
        *--end = '\0';
    }
    return text;
}

static int parse_line(struct dp_config *config, char *line, uint32_t number, char *error,
                      uint32_t capacity)
{
    char *key;
    char *value;
    char *equals;
    int rc;

    key = trim(line);
    if (*key == '\0' || *key == '#') {
        return 0;
    }
    equals = strchr(key, '=');
    if (equals == NULL) {
        cfgsw_error(error, capacity, "line %u: missing '='", number);
        return -1;
    }
    *equals = '\0';
    value = trim(equals + 1);
    key = trim(key);
    rc = dp_cfgsw_apply_kv(config, key, value);
    if (rc == -2) {
        cfgsw_error(error, capacity, "line %u: key '%.64s' is not hot-reloadable", number, key);
        return -1;
    }
    if (rc != 0) {
        cfgsw_error(error, capacity, "line %u: invalid value for %.64s", number, key);
        return -1;
    }
    return 0;
}

int dp_cfgsw_parse(const struct dp_config *base, const char *text, size_t length,
                   struct dp_config *out, char *error, uint32_t capacity)
{
    char line[DP_CFGSW_MAX_LINE];
    struct dp_config work;
    size_t pos = 0U;
    uint32_t number = 0U;

    if (base == NULL || out == NULL || (text == NULL && length > 0U)) {
        cfgsw_error(error, capacity, "invalid argument");
        return -1;
    }
    if (length > DP_CFGSW_MAX_TEXT) {
        cfgsw_error(error, capacity, "config text too large (%zu > %u)", length, DP_CFGSW_MAX_TEXT);
        return -1;
    }
    work = *base;
    while (pos < length) {
        size_t end = pos;
        size_t size;

        while (end < length && text[end] != '\n') {
            end++;
        }
        size = end - pos;
        number++;
        if (size >= sizeof(line)) {
            cfgsw_error(error, capacity, "line %u: too long", number);
            return -1;
        }
        if (memchr(text + pos, '\0', size) != NULL) {
            cfgsw_error(error, capacity, "line %u: embedded NUL", number);
            return -1;
        }
        memcpy(line, text + pos, size);
        line[size] = '\0';
        if (parse_line(&work, line, number, error, capacity) != 0) {
            return -1;
        }
        pos = end + 1U;
    }
    if (!dp_config_valid(&work)) {
        cfgsw_error(error, capacity, "config failed validation");
        return -1;
    }
    *out = work;
    return 0;
}

int dp_cfgsw_init(struct dp_cfgsw *sw, struct rte_rcu_qsbr *qsbr, const struct dp_config *initial,
                  char *error, uint32_t capacity)
{
    if (sw == NULL || initial == NULL) {
        cfgsw_error(error, capacity, "invalid argument");
        return -1;
    }
    memset(sw, 0, sizeof(*sw));
    sw->qsbr = qsbr;
    sw->slots[0].config = *initial;
    sw->slots[0].config.version = 1U;
    if (!dp_config_valid(&sw->slots[0].config)) {
        cfgsw_error(error, capacity, "initial config failed validation");
        return -1;
    }
    sw->state[0] = DP_CFGSW_SLOT_ACTIVE;
    dp_config_store_init(&sw->store, &sw->slots[0].config);
    return 0;
}

static int slot_of(const struct dp_cfgsw *sw, const struct dp_config *config)
{
    uint32_t i;

    for (i = 0U; i < DP_CFGSW_SLOTS; i++) {
        if (&sw->slots[i].config == config) {
            return (int)i;
        }
    }
    return -1;
}

static void reclaim_slot(struct dp_cfgsw *sw, uint32_t slot)
{
    /* 清零使 version = 0：宽限期判定若有误，读者会读到无效配置而被测试捕获。 */
    memset(&sw->slots[slot].config, 0, sizeof(sw->slots[slot].config));
    sw->state[slot] = DP_CFGSW_SLOT_FREE;
    sw->reclaimed++;
}

uint32_t dp_cfgsw_poll(struct dp_cfgsw *sw)
{
    uint32_t i;
    uint32_t done = 0U;

    if (sw == NULL) {
        return 0U;
    }
    for (i = 0U; i < DP_CFGSW_SLOTS; i++) {
        if (sw->state[i] == DP_CFGSW_SLOT_RETIRED &&
            (sw->qsbr == NULL || rte_rcu_qsbr_check(sw->qsbr, sw->token[i], false) == 1)) {
            reclaim_slot(sw, i);
            done++;
        }
    }
    return done;
}

uint32_t dp_cfgsw_pending(const struct dp_cfgsw *sw)
{
    uint32_t i;
    uint32_t pending = 0U;

    if (sw == NULL) {
        return 0U;
    }
    for (i = 0U; i < DP_CFGSW_SLOTS; i++) {
        pending += sw->state[i] == DP_CFGSW_SLOT_RETIRED ? 1U : 0U;
    }
    return pending;
}

enum dp_cfgsw_status dp_cfgsw_switch(struct dp_cfgsw *sw, const struct dp_config *candidate,
                                     uint64_t wait_us, char *error, uint32_t capacity)
{
    const struct dp_config *old;
    uint32_t slot;
    int old_slot;
    uint64_t waited = 0U;

    if (sw == NULL || candidate == NULL || !dp_config_valid(candidate)) {
        if (sw != NULL) {
            sw->failures++;
        }
        cfgsw_error(error, capacity, "config failed validation, keeping current version");
        return DP_CFGSW_INVALID;
    }
    (void)dp_cfgsw_poll(sw);
    for (slot = 0U; slot < DP_CFGSW_SLOTS; slot++) {
        if (sw->state[slot] == DP_CFGSW_SLOT_FREE) {
            break;
        }
    }
    if (slot == DP_CFGSW_SLOTS) {
        sw->failures++;
        cfgsw_error(error, capacity, "previous versions still in grace period, retry later");
        return DP_CFGSW_BUSY;
    }
    old = dp_cfgsw_current(sw);
    sw->slots[slot].config = *candidate;
    sw->slots[slot].config.version = old->version == UINT32_MAX ? 1U : old->version + 1U;
    sw->state[slot] = DP_CFGSW_SLOT_ACTIVE;
    (void)dp_config_publish(&sw->store, &sw->slots[slot].config);
    sw->switches++;

    old_slot = slot_of(sw, old);
    if (old_slot < 0) {
        return DP_CFGSW_OK;
    }
    sw->state[old_slot] = DP_CFGSW_SLOT_RETIRED;
    if (sw->qsbr == NULL) {
        reclaim_slot(sw, (uint32_t)old_slot);
        return DP_CFGSW_OK;
    }
    sw->token[old_slot] = rte_rcu_qsbr_start(sw->qsbr);
    for (;;) {
        if (rte_rcu_qsbr_check(sw->qsbr, sw->token[old_slot], false) == 1) {
            reclaim_slot(sw, (uint32_t)old_slot);
            return DP_CFGSW_OK;
        }
        if (waited >= wait_us) {
            break;
        }
        rte_delay_us_sleep(DP_CFGSW_WAIT_STEP_US);
        waited += DP_CFGSW_WAIT_STEP_US;
    }
    sw->pending_timeouts++;
    return DP_CFGSW_OK_PENDING;
}

enum dp_cfgsw_status dp_cfgsw_load_text(struct dp_cfgsw *sw, const char *text, size_t length,
                                        uint64_t wait_us, char *error, uint32_t capacity)
{
    struct dp_config candidate;

    if (sw == NULL) {
        cfgsw_error(error, capacity, "invalid argument");
        return DP_CFGSW_INVALID;
    }
    if (dp_cfgsw_parse(dp_cfgsw_current(sw), text, length, &candidate, error, capacity) != 0) {
        sw->failures++;
        return DP_CFGSW_INVALID;
    }
    return dp_cfgsw_switch(sw, &candidate, wait_us, error, capacity);
}

const char *dp_cfgsw_status_name(enum dp_cfgsw_status status)
{
    switch (status) {
    case DP_CFGSW_OK:
        return "ok";
    case DP_CFGSW_OK_PENDING:
        return "ok_pending";
    case DP_CFGSW_INVALID:
        return "invalid";
    case DP_CFGSW_BUSY:
        return "busy";
    }
    return "unknown";
}

void dp_cfgsw_reader_attach(struct dp_cfgsw_reader *reader, const struct dp_cfgsw *sw,
                            struct rte_rcu_qsbr *qsbr, uint32_t qsbr_id)
{
    if (reader == NULL) {
        return;
    }
    reader->sw = sw;
    reader->qsbr = qsbr;
    reader->qsbr_id = qsbr_id;
    reader->config = sw == NULL ? NULL : dp_cfgsw_current(sw);
    reader->measure_busy = false;
    atomic_init(&reader->busy_tsc, 0U);
    atomic_store_explicit(&reader->version_seen,
                          reader->config == NULL ? 0U : reader->config->version,
                          memory_order_relaxed);
}

void dp_cfgsw_reader_online(struct dp_cfgsw_reader *reader)
{
    if (reader != NULL && reader->sw != NULL && reader->qsbr != NULL) {
        rte_rcu_qsbr_thread_online(reader->qsbr, reader->qsbr_id);
    }
    if (reader != NULL && reader->sw != NULL) {
        /* 上线后再取指针：上线前发布的版本此后才受宽限期保护。 */
        reader->config = dp_cfgsw_current(reader->sw);
        atomic_store_explicit(&reader->version_seen, reader->config->version, memory_order_relaxed);
    }
}

void dp_cfgsw_reader_offline(struct dp_cfgsw_reader *reader)
{
    if (reader == NULL || reader->sw == NULL) {
        return;
    }
    reader->config = NULL;
    if (reader->qsbr != NULL) {
        rte_rcu_qsbr_thread_offline(reader->qsbr, reader->qsbr_id);
    }
}
