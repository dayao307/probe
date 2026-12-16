#include "dp_conf.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "dp_cfgsw.h"
#include "dp_stage.h"
#include "mempool_limits.h"

#define DP_CONF_MAX_FILE_BYTES (DP_CONF_MAX_LINES * DP_CONF_MAX_LINE)

static int conf_fail(struct dp_conf_error *err, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static int conf_fail(struct dp_conf_error *err, const char *format, ...)
{
    if (err != NULL) {
        va_list args;

        va_start(args, format);
        (void)vsnprintf(err->message, sizeof(err->message), format, args);
        va_end(args);
    }
    return -1;
}

static bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static int parse_u64(const char *text, uint64_t max, uint64_t *value)
{
    uint64_t result = 0U;
    size_t i;

    if (text == NULL || text[0] == '\0') {
        return -1;
    }
    for (i = 0U; text[i] != '\0'; i++) {
        uint64_t digit;

        if (text[i] < '0' || text[i] > '9' || i >= 20U) {
            return -1;
        }
        digit = (uint64_t)(text[i] - '0');
        if (digit > max || result > (max - digit) / 10U) {
            return -1;
        }
        result = result * 10U + digit;
    }
    *value = result;
    return 0;
}

static int parse_u16(const char *text, uint16_t max, uint16_t *value)
{
    uint64_t parsed;

    if (parse_u64(text, max, &parsed) != 0) {
        return -1;
    }
    *value = (uint16_t)parsed;
    return 0;
}

static int parse_u32(const char *text, uint32_t max, uint32_t *value)
{
    uint64_t parsed;

    if (parse_u64(text, max, &parsed) != 0) {
        return -1;
    }
    *value = (uint32_t)parsed;
    return 0;
}

static int parse_bool(const char *text, bool *value)
{
    if (strcmp(text, "1") == 0 || strcmp(text, "true") == 0 || strcmp(text, "yes") == 0) {
        *value = true;
        return 0;
    }
    if (strcmp(text, "0") == 0 || strcmp(text, "false") == 0 || strcmp(text, "no") == 0) {
        *value = false;
        return 0;
    }
    return -1;
}

static int copy_text(char *out, size_t capacity, const char *text)
{
    size_t length = strlen(text);

    if (length == 0U || length >= capacity) {
        return -1;
    }
    memcpy(out, text, length + 1U);
    return 0;
}

/* 可选绝对路径：空串表示关闭该功能。 */
static int copy_optional_path(char *out, size_t capacity, const char *text)
{
    if (*text == '\0') {
        out[0] = '\0';
        return 0;
    }
    if (text[0] != '/') {
        return -1;
    }
    return copy_text(out, capacity, text);
}

static bool valid_prefix(const char *text)
{
    size_t i;

    for (i = 0U; text[i] != '\0'; i++) {
        char c = text[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_')) {
            return false;
        }
    }
    return i > 0U;
}

const char *dp_sched_mode_name(enum dp_sched_mode mode)
{
    switch (mode) {
    case DP_SCHED_RTC:
        return "rtc";
    case DP_SCHED_PIPELINE2:
        return "pipeline2";
    case DP_SCHED_PIPELINE3:
        return "pipeline3";
    default:
        return "unknown";
    }
}

const char *dp_ring_full_policy_name(enum dp_ring_full_policy policy)
{
    switch (policy) {
    case DP_RING_FULL_AUTO:
        return "auto";
    case DP_RING_FULL_DROP:
        return "drop";
    case DP_RING_FULL_WAIT:
        return "wait";
    default:
        return "unknown";
    }
}

static int ring_full_policy_parse(const char *text, enum dp_ring_full_policy *policy)
{
    if (strcmp(text, "auto") == 0) {
        *policy = DP_RING_FULL_AUTO;
    } else if (strcmp(text, "drop") == 0) {
        *policy = DP_RING_FULL_DROP;
    } else if (strcmp(text, "wait") == 0) {
        *policy = DP_RING_FULL_WAIT;
    } else {
        return -1;
    }
    return 0;
}

int dp_sched_mode_parse(const char *text, enum dp_sched_mode *mode)
{
    if (text == NULL || mode == NULL) {
        return -1;
    }
    if (strcmp(text, "rtc") == 0) {
        *mode = DP_SCHED_RTC;
    } else if (strcmp(text, "pipeline2") == 0) {
        *mode = DP_SCHED_PIPELINE2;
    } else if (strcmp(text, "pipeline3") == 0) {
        *mode = DP_SCHED_PIPELINE3;
    } else {
        return -1;
    }
    return 0;
}

static bool lcore_seen(const uint16_t *list, uint16_t count, uint16_t lcore)
{
    uint16_t i;

    for (i = 0U; i < count; i++) {
        if (list[i] == lcore) {
            return true;
        }
    }
    return false;
}

int dp_conf_parse_lcore_list(const char *text, uint16_t *out, uint16_t capacity, uint16_t *count)
{
    char token[16];
    size_t position = 0U;
    uint16_t total = 0U;

    if (text == NULL || out == NULL || count == NULL || capacity == 0U) {
        return -1;
    }
    for (;;) {
        size_t length = 0U;
        char *dash;
        uint16_t first;
        uint16_t last;
        uint32_t lcore;

        while (text[position] != '\0' && text[position] != ',') {
            if (length + 1U >= sizeof(token)) {
                return -1;
            }
            token[length++] = text[position++];
        }
        token[length] = '\0';
        dash = strchr(token, '-');
        if (dash != NULL) {
            *dash = '\0';
            if (parse_u16(token, DP_CONF_MAX_LCORES * 8U - 1U, &first) != 0 ||
                parse_u16(dash + 1, DP_CONF_MAX_LCORES * 8U - 1U, &last) != 0 || first > last) {
                return -1;
            }
        } else {
            if (parse_u16(token, DP_CONF_MAX_LCORES * 8U - 1U, &first) != 0) {
                return -1;
            }
            last = first;
        }
        for (lcore = first; lcore <= last; lcore++) {
            if (lcore_seen(out, total, (uint16_t)lcore)) {
                return -1;
            }
            if (total >= capacity) {
                return -1;
            }
            out[total++] = (uint16_t)lcore;
        }
        if (text[position] == '\0') {
            break;
        }
        position++;
    }
    *count = total;
    return 0;
}

void dp_conf_defaults(struct dp_conf *conf)
{
    uint16_t i;

    memset(conf, 0, sizeof(*conf));
    conf->numa_strict = true;
    conf->sched_mode = DP_SCHED_RTC;
    conf->burst = DP_MAX_BURST;
    conf->flow_capacity = DP_CONF_DEFAULT_FLOW_CAPACITY;
    conf->pipeline2_rx_lcores = 4U;
    conf->pipeline3_rx_lcores = 4U;
    conf->pipeline3_session_lcores = 14U;
    conf->pipeline3_detect_lcores = 13U;
    conf->ring_size = 4096U;
    conf->ring_high_watermark_pct = 80U;
    conf->ring_full_policy = DP_RING_FULL_AUTO;
    conf->ring_wait_us = 100000U;
    /* 默认值对应实现方案 3.2 节鲲鹏 NUMA0：管理核 10，Worker 17-47。 */
    conf->main_lcore = 10U;
    conf->lcore_count = 31U;
    for (i = 0U; i < conf->lcore_count; i++) {
        conf->lcores[i] = (uint16_t)(17U + i);
    }
    conf->mtu = DP_CONF_MAX_FRAME_LEN;
    conf->rx_desc = 4096U;
    conf->mbufs = 2U * 1024U * 1024U - 1U;
    conf->mbuf_cache = 256U;
    conf->offline_idle_ms = 200U;
    conf->stats_interval_ms = 1000U;
    conf->cfg_wait_ms = 1000U;
    dp_cfgsw_defaults(&conf->runtime);
}

static int apply_port_key(struct dp_conf *conf, const char *key, const char *value,
                          struct dp_conf_error *err)
{
    uint16_t index;
    const char *kind;
    struct dp_conf_port *port;

    /* 形如 port.<N>.pci 或 port.<N>.pcap，N 只允许单个数字。 */
    if (key[0] < '0' || key[0] > '9' || key[1] != '.') {
        return conf_fail(err, "未知配置项 port.%s", key);
    }
    index = (uint16_t)(key[0] - '0');
    if (index >= DP_CONF_MAX_PORTS) {
        return conf_fail(err, "端口编号 %u 超过上限 %u", index, DP_CONF_MAX_PORTS);
    }
    kind = key + 2;
    port = &conf->ports[index];
    if (strcmp(kind, "pci") == 0) {
        port->kind = DP_PORT_PCI;
    } else if (strcmp(kind, "pcap") == 0) {
        port->kind = DP_PORT_PCAP;
    } else {
        return conf_fail(err, "未知配置项 port.%s", key);
    }
    if (copy_text(port->source, sizeof(port->source), value) != 0 || strchr(value, ',') != NULL) {
        return conf_fail(err, "端口 %u 的地址为空、过长或含逗号", index);
    }
    /* 省略 PCI 域的短地址（bb:dd.f）补全为 DPDK 注册的设备名 0000:bb:dd.f。 */
    if (port->kind == DP_PORT_PCI && strchr(value, ':') == strrchr(value, ':')) {
        int written = snprintf(port->source, sizeof(port->source), "0000:%s", value);

        if (written < 0 || (size_t)written >= sizeof(port->source)) {
            return conf_fail(err, "端口 %u 的地址过长", index);
        }
    }
    if (index + 1U > conf->port_count) {
        conf->port_count = (uint16_t)(index + 1U);
    }
    return 0;
}

static int apply_key(struct dp_conf *conf, const char *key, const char *value,
                     struct dp_conf_error *err)
{
    int rc = 0;

    if (strcmp(key, "instance.id") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_INSTANCES - 1U, &conf->instance_id);
    } else if (strcmp(key, "instance.numa") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_NUMA - 1U, &conf->numa_id);
    } else if (strcmp(key, "instance.numa_strict") == 0) {
        rc = parse_bool(value, &conf->numa_strict);
    } else if (strcmp(key, "dataplane.sched_mode") == 0) {
        rc = dp_sched_mode_parse(value, &conf->sched_mode);
    } else if (strcmp(key, "dataplane.burst") == 0) {
        rc = parse_u16(value, DP_MAX_BURST, &conf->burst);
    } else if (strcmp(key, "dataplane.flow_capacity") == 0) {
        rc = parse_u32(value, DP_MEMPOOL_MAX_FLOWS, &conf->flow_capacity);
    } else if (strcmp(key, "dataplane.pipeline2.rx_lcores") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_LCORES, &conf->pipeline2_rx_lcores);
    } else if (strcmp(key, "dataplane.pipeline3.rx_lcores") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_LCORES, &conf->pipeline3_rx_lcores);
    } else if (strcmp(key, "dataplane.pipeline3.session_lcores") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_LCORES, &conf->pipeline3_session_lcores);
    } else if (strcmp(key, "dataplane.pipeline3.detect_lcores") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_LCORES, &conf->pipeline3_detect_lcores);
    } else if (strcmp(key, "dataplane.ring_size") == 0) {
        rc = parse_u32(value, 65536U, &conf->ring_size);
    } else if (strcmp(key, "dataplane.ring_full_policy") == 0) {
        rc = ring_full_policy_parse(value, &conf->ring_full_policy);
    } else if (strcmp(key, "dataplane.ring_wait_us") == 0) {
        rc = parse_u32(value, 10U * 1000U * 1000U, &conf->ring_wait_us);
    } else if (strcmp(key, "dataplane.ring_high_watermark") == 0) {
        char number[8];
        size_t length = strlen(value);
        uint16_t pct = 0U;

        if (length > 0U && value[length - 1U] == '%') {
            length--;
        }
        if (length == 0U || length >= sizeof(number)) {
            rc = -1;
        } else {
            memcpy(number, value, length);
            number[length] = '\0';
            rc = parse_u16(number, 100U, &pct);
            if (rc == 0) {
                conf->ring_high_watermark_pct = (uint8_t)pct;
            }
        }
    } else if (strcmp(key, "eal.main_lcore") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_LCORES * 8U - 1U, &conf->main_lcore);
    } else if (strcmp(key, "eal.lcores") == 0) {
        rc = dp_conf_parse_lcore_list(value, conf->lcores, DP_CONF_MAX_LCORES, &conf->lcore_count);
    } else if (strcmp(key, "eal.no_huge") == 0) {
        rc = parse_bool(value, &conf->no_huge);
    } else if (strcmp(key, "eal.in_memory") == 0) {
        rc = parse_bool(value, &conf->in_memory);
    } else if (strcmp(key, "eal.memory_mb") == 0) {
        rc = parse_u32(value, 1024U * 1024U, &conf->memory_mb);
    } else if (strcmp(key, "eal.file_prefix") == 0) {
        rc = valid_prefix(value) ? copy_text(conf->file_prefix, sizeof(conf->file_prefix), value)
                                 : -1;
    } else if (strncmp(key, "port.", 5U) == 0 && strcmp(key, "port.mtu") != 0 &&
               strcmp(key, "port.rx_desc") != 0 && strcmp(key, "port.mbufs") != 0 &&
               strcmp(key, "port.mbuf_cache") != 0) {
        return apply_port_key(conf, key + 5, value, err);
    } else if (strcmp(key, "port.mtu") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_FRAME_LEN, &conf->mtu);
    } else if (strcmp(key, "port.rx_desc") == 0) {
        rc = parse_u16(value, DP_CONF_MAX_DESC, &conf->rx_desc);
    } else if (strcmp(key, "port.mbufs") == 0) {
        rc = parse_u32(value, DP_CONF_MAX_MBUFS, &conf->mbufs);
    } else if (strcmp(key, "port.mbuf_cache") == 0) {
        rc = parse_u16(value, 512U, &conf->mbuf_cache);
    } else if (strcmp(key, "run.offline_idle_ms") == 0) {
        rc = parse_u32(value, 3600U * 1000U, &conf->offline_idle_ms);
    } else if (strcmp(key, "run.duration_s") == 0) {
        rc = parse_u32(value, 365U * 24U * 3600U, &conf->duration_s);
    } else if (strcmp(key, "output.xdr_dir") == 0) {
        rc = copy_optional_path(conf->xdr_dir, sizeof(conf->xdr_dir), value);
    } else if (strcmp(key, "output.clickhouse_host") == 0) {
        rc = copy_text(conf->clickhouse_host, sizeof(conf->clickhouse_host), value);
    } else if (strcmp(key, "output.clickhouse_port") == 0) {
        rc = parse_u16(value, UINT16_MAX, &conf->clickhouse_port);
    } else if (strcmp(key, "output.spool_dir") == 0) {
        rc = copy_optional_path(conf->spool_dir, sizeof(conf->spool_dir), value);
    } else if (strcmp(key, "detect.rules") == 0) {
        rc = copy_optional_path(conf->detect_rules, sizeof(conf->detect_rules), value);
    } else if (strcmp(key, "detect.ioc_dir") == 0) {
        rc = copy_optional_path(conf->ioc_dir, sizeof(conf->ioc_dir), value);
    } else if (strcmp(key, "run.ctl_socket") == 0) {
        rc = copy_optional_path(conf->ctl_socket, sizeof(conf->ctl_socket), value);
    } else if (strcmp(key, "run.stats_shm") == 0) {
        rc = copy_optional_path(conf->stats_shm, sizeof(conf->stats_shm), value);
    } else if (strcmp(key, "run.stats_interval_ms") == 0) {
        rc = parse_u32(value, 60000U, &conf->stats_interval_ms);
    } else if (strcmp(key, "run.cfg_wait_ms") == 0) {
        rc = parse_u32(value, 10000U, &conf->cfg_wait_ms);
    } else if (strncmp(key, "runtime.", 8U) == 0) {
        rc = dp_cfgsw_apply_kv(&conf->runtime, key, value);
        if (rc == -2) {
            return conf_fail(err, "未知配置项 %s", key);
        }
    } else {
        return conf_fail(err, "未知配置项 %s", key);
    }
    if (rc != 0) {
        return conf_fail(err, "配置项 %s 的值无效或越界: %s", key, value);
    }
    return 0;
}

int dp_conf_apply_line(struct dp_conf *conf, const char *line, size_t length,
                       struct dp_conf_error *err)
{
    char buffer[DP_CONF_MAX_LINE];
    char *key;
    char *value;
    char *equals;
    char *end;

    if (conf == NULL || (line == NULL && length > 0U)) {
        return conf_fail(err, "参数无效");
    }
    if (length >= sizeof(buffer)) {
        return conf_fail(err, "行长度超过 %u 字节", DP_CONF_MAX_LINE - 1U);
    }
    if (length > 0U) {
        memcpy(buffer, line, length);
    }
    buffer[length] = '\0';
    if (memchr(buffer, '\0', length) != NULL) {
        return conf_fail(err, "行内含 NUL 字符");
    }
    key = buffer;
    while (*key != '\0' && is_space(*key)) {
        key++;
    }
    if (*key == '\0' || *key == '#') {
        return 0;
    }
    equals = strchr(key, '=');
    if (equals == NULL) {
        return conf_fail(err, "缺少 '='");
    }
    *equals = '\0';
    value = equals + 1;
    end = equals;
    while (end > key && is_space(end[-1])) {
        end--;
    }
    *end = '\0';
    while (*value != '\0' && is_space(*value)) {
        value++;
    }
    end = value + strlen(value);
    while (end > value && is_space(end[-1])) {
        end--;
    }
    *end = '\0';
    /* 可选路径键允许空值，表示关闭该功能。 */
    if (key[0] == '\0' || (value[0] == '\0' && strcmp(key, "run.ctl_socket") != 0 &&
                           strcmp(key, "run.stats_shm") != 0)) {
        return conf_fail(err, "键或值为空");
    }
    return apply_key(conf, key, value, err);
}

static bool is_power_of_two(uint32_t value) { return value != 0U && (value & (value - 1U)) == 0U; }

int dp_conf_validate(const struct dp_conf *conf, struct dp_conf_error *err)
{
    uint16_t i;

    if (conf == NULL) {
        return conf_fail(err, "参数无效");
    }
    /* 向量收包（如 hns3）把请求数向下取整到 4 的倍数，小于 4 会一直收不到包。 */
    if (conf->burst < DP_CONF_MIN_BURST || conf->burst > DP_MAX_BURST) {
        return conf_fail(err, "dataplane.burst 必须在 %u~%u", DP_CONF_MIN_BURST, DP_MAX_BURST);
    }
    if (conf->flow_capacity == 0U || conf->flow_capacity > DP_MEMPOOL_MAX_FLOWS) {
        return conf_fail(err, "dataplane.flow_capacity 必须在 1~%u", DP_MEMPOOL_MAX_FLOWS);
    }
    if (conf->ring_size < 64U || !is_power_of_two(conf->ring_size)) {
        return conf_fail(err, "dataplane.ring_size 必须是 64~65536 的 2 的幂");
    }
    if (conf->ring_high_watermark_pct == 0U || conf->ring_high_watermark_pct >= 100U) {
        return conf_fail(err, "dataplane.ring_high_watermark 必须在 1%%~99%%");
    }
    if (conf->ring_wait_us == 0U) {
        return conf_fail(err, "dataplane.ring_wait_us must be in 1~10000000");
    }
    if (conf->lcore_count == 0U) {
        return conf_fail(err, "eal.lcores 不能为空");
    }
    if (lcore_seen(conf->lcores, conf->lcore_count, conf->main_lcore)) {
        return conf_fail(err, "eal.main_lcore %u 不能同时出现在 eal.lcores", conf->main_lcore);
    }
    if (conf->port_count == 0U) {
        return conf_fail(err, "至少需要配置 port.0.pci 或 port.0.pcap");
    }
    for (i = 0U; i < conf->port_count; i++) {
        if (conf->ports[i].kind == DP_PORT_NONE) {
            return conf_fail(err, "端口编号必须连续，缺少 port.%u", i);
        }
        if (conf->ports[i].kind != conf->ports[0].kind) {
            return conf_fail(err, "同一实例不能混用 PCI 口与 net_pcap 口");
        }
    }
    if (conf->mtu < 68U) {
        return conf_fail(err, "port.mtu 必须在 68~%u", DP_CONF_MAX_FRAME_LEN);
    }
    if (conf->rx_desc < 64U || !is_power_of_two(conf->rx_desc)) {
        return conf_fail(err, "port.rx_desc 必须是 64~%u 的 2 的幂", DP_CONF_MAX_DESC);
    }
    if (conf->mbufs < 1024U) {
        return conf_fail(err, "port.mbufs 必须在 1024~%u", DP_CONF_MAX_MBUFS);
    }
    if ((uint64_t)conf->mbuf_cache * 3U > (uint64_t)conf->mbufs * 2U) {
        return conf_fail(err, "port.mbuf_cache 不得超过 port.mbufs 的 2/3");
    }
    if (conf->no_huge && conf->memory_mb == 0U) {
        return conf_fail(err, "eal.no_huge=1 时必须设置 eal.memory_mb");
    }
    if (conf->stats_interval_ms < 100U) {
        return conf_fail(err, "run.stats_interval_ms 必须在 100~60000");
    }
    if ((conf->clickhouse_host[0] != '\0' &&
         (conf->xdr_dir[0] == '\0' || conf->spool_dir[0] == '\0' || conf->clickhouse_port == 0U)) ||
        (conf->clickhouse_host[0] == '\0' &&
         (conf->clickhouse_port != 0U || conf->spool_dir[0] != '\0'))) {
        return conf_fail(err, "ClickHouse requires xDR directory, host, port and spool directory");
    }
    if (conf->detect_rules[0] != '\0' && conf->xdr_dir[0] == '\0') {
        return conf_fail(err, "detect.rules requires output.xdr_dir");
    }
    if (conf->ioc_dir[0] != '\0' && conf->xdr_dir[0] == '\0') {
        return conf_fail(err, "detect.ioc_dir requires output.xdr_dir");
    }
    if (!dp_config_valid(&conf->runtime)) {
        return conf_fail(err, "runtime.* 配置无效");
    }
    return 0;
}

static int conf_parse_text(struct dp_conf *conf, const char *text, size_t length,
                           struct dp_conf_error *err)
{
    size_t start = 0U;
    uint32_t line = 0U;

    if (conf == NULL || (text == NULL && length > 0U)) {
        return conf_fail(err, "参数无效");
    }
    if (err != NULL) {
        err->line = 0U;
        err->message[0] = '\0';
    }
    while (start < length) {
        const char *newline = memchr(text + start, '\n', length - start);
        size_t end = newline != NULL ? (size_t)(newline - text) : length;

        line++;
        if (line > DP_CONF_MAX_LINES) {
            return conf_fail(err, "配置超过 %u 行", DP_CONF_MAX_LINES);
        }
        if (dp_conf_apply_line(conf, text + start, end - start, err) != 0) {
            if (err != NULL) {
                err->line = line;
            }
            return -1;
        }
        start = end + 1U;
    }
    return 0;
}

int dp_conf_parse_buffer(struct dp_conf *conf, const char *text, size_t length,
                         struct dp_conf_error *err)
{
    if (conf_parse_text(conf, text, length, err) != 0) {
        return -1;
    }
    return dp_conf_validate(conf, err);
}

int dp_conf_read_file(struct dp_conf *conf, const char *path, struct dp_conf_error *err)
{
    static char text[DP_CONF_MAX_FILE_BYTES + 1U];
    FILE *file;
    size_t length;
    int rc;

    if (conf == NULL || path == NULL) {
        return conf_fail(err, "参数无效");
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return conf_fail(err, "无法打开配置文件 %s: %s", path, strerror(errno));
    }
    length = fread(text, 1U, sizeof(text), file);
    rc = ferror(file);
    (void)fclose(file);
    if (rc != 0) {
        return conf_fail(err, "读取配置文件 %s 失败", path);
    }
    if (length > DP_CONF_MAX_FILE_BYTES) {
        return conf_fail(err, "配置文件超过 %u 字节", DP_CONF_MAX_FILE_BYTES);
    }
    return conf_parse_text(conf, text, length, err);
}

int dp_conf_load_file(struct dp_conf *conf, const char *path, struct dp_conf_error *err)
{
    if (dp_conf_read_file(conf, path, err) != 0) {
        return -1;
    }
    return dp_conf_validate(conf, err);
}
