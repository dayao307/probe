#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_eal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_lcore.h>

static char *args_push(struct dp_eal_args *args, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static char *args_push(struct dp_eal_args *args, const char *format, ...)
{
    va_list list;
    int written;
    char *slot;
    uint32_t left;

    if ((uint32_t)args->argc >= DP_EAL_MAX_ARGS || args->used >= DP_EAL_STORAGE) {
        return NULL;
    }
    slot = args->storage + args->used;
    left = DP_EAL_STORAGE - args->used;
    va_start(list, format);
    written = vsnprintf(slot, left, format, list);
    va_end(list);
    if (written < 0 || (uint32_t)written >= left) {
        return NULL;
    }
    args->used += (uint32_t)written + 1U;
    args->argv[args->argc++] = slot;
    args->argv[args->argc] = NULL;
    return slot;
}

int dp_eal_file_prefix(const struct dp_conf *conf, char *out, uint32_t capacity)
{
    int written;

    if (conf == NULL || out == NULL || capacity == 0U) {
        return -1;
    }
    if (conf->file_prefix[0] != '\0') {
        written = snprintf(out, capacity, "%s", conf->file_prefix);
    } else {
        written = snprintf(out, capacity, "probe-dp%u", conf->instance_id);
    }
    return written < 0 || (uint32_t)written >= capacity ? -1 : 0;
}

int dp_eal_pcap_vdev_name(const struct dp_conf *conf, uint16_t port_index, char *out,
                          uint32_t capacity)
{
    int written;

    if (conf == NULL || out == NULL || capacity == 0U || port_index >= DP_CONF_MAX_PORTS) {
        return -1;
    }
    written =
        snprintf(out, capacity, DP_EAL_PCAP_VDEV_PREFIX "%up%u", conf->instance_id, port_index);
    return written < 0 || (uint32_t)written >= capacity ? -1 : 0;
}

static int push_lcores(const struct dp_conf *conf, struct dp_eal_args *args)
{
    char list[DP_CONF_MAX_LCORES * 6U + 8U];
    size_t used = 0U;
    uint16_t i;
    int written;

    written = snprintf(list, sizeof(list), "%u", conf->main_lcore);
    if (written < 0 || (size_t)written >= sizeof(list)) {
        return -1;
    }
    used = (size_t)written;
    for (i = 0U; i < conf->lcore_count && i < DP_CONF_MAX_LCORES; i++) {
        written = snprintf(list + used, sizeof(list) - used, ",%u", conf->lcores[i]);
        if (written < 0 || (size_t)written >= sizeof(list) - used) {
            return -1;
        }
        used += (size_t)written;
    }
    if (args_push(args, "-l") == NULL || args_push(args, "%s", list) == NULL ||
        args_push(args, "--main-lcore") == NULL ||
        args_push(args, "%u", conf->main_lcore) == NULL) {
        return -1;
    }
    return 0;
}

static int push_socket_mem(const struct dp_conf *conf, struct dp_eal_args *args)
{
    char value[DP_CONF_MAX_NUMA * 12U];
    size_t used = 0U;
    uint16_t node;

    /* 只在实例所属 NUMA 节点上预留大页，其余节点为 0。 */
    for (node = 0U; node <= conf->numa_id && node < DP_CONF_MAX_NUMA; node++) {
        int written = snprintf(value + used, sizeof(value) - used, "%s%u", node == 0U ? "" : ",",
                               node == conf->numa_id ? conf->memory_mb : 0U);

        if (written < 0 || (size_t)written >= sizeof(value) - used) {
            return -1;
        }
        used += (size_t)written;
    }
    if (args_push(args, "--socket-mem") == NULL || args_push(args, "%s", value) == NULL ||
        args_push(args, "--socket-limit") == NULL || args_push(args, "%s", value) == NULL) {
        return -1;
    }
    return 0;
}

int dp_eal_build_args(const struct dp_conf *conf, const char *program, struct dp_eal_args *args)
{
    char prefix[DP_CONF_NAME_MAX];
    uint16_t i;

    if (conf == NULL || args == NULL || conf->port_count > DP_CONF_MAX_PORTS) {
        return -1;
    }
    memset(args, 0, sizeof(*args));
    if (args_push(args, "%s", program != NULL ? program : "probe-dp") == NULL ||
        dp_eal_file_prefix(conf, prefix, sizeof(prefix)) != 0 ||
        args_push(args, "--file-prefix") == NULL || args_push(args, "%s", prefix) == NULL ||
        push_lcores(conf, args) != 0) {
        return -1;
    }
    if (conf->no_huge) {
        if (args_push(args, "--no-huge") == NULL || args_push(args, "-m") == NULL ||
            args_push(args, "%u", conf->memory_mb) == NULL) {
            return -1;
        }
    } else if (conf->memory_mb != 0U && push_socket_mem(conf, args) != 0) {
        return -1;
    }
    /* --no-huge 隐含 legacy 内存模式，与 --in-memory 互斥，改用 --no-shconf 达到同样隔离效果。 */
    if (conf->in_memory &&
        args_push(args, "%s", conf->no_huge ? "--no-shconf" : "--in-memory") == NULL) {
        return -1;
    }
    if (conf->port_count > 0U && conf->ports[0].kind == DP_PORT_PCAP) {
        /* 离线/CI 只使用虚拟口，禁止探测 PCI 设备，避免误占生产网卡。 */
        if (args_push(args, "--no-pci") == NULL) {
            return -1;
        }
        for (i = 0U; i < conf->port_count; i++) {
            char name[32];

            if (dp_eal_pcap_vdev_name(conf, i, name, sizeof(name)) != 0 ||
                args_push(args, "--vdev") == NULL ||
                args_push(args, "%s,rx_pcap=%s", name, conf->ports[i].source) == NULL) {
                return -1;
            }
        }
    } else {
        for (i = 0U; i < conf->port_count; i++) {
            if (args_push(args, "-a") == NULL ||
                args_push(args, "%s", conf->ports[i].source) == NULL) {
                return -1;
            }
        }
    }
    return 0;
}

static int eal_fail(char *error, uint32_t capacity, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static int eal_fail(char *error, uint32_t capacity, const char *format, ...)
{
    if (error != NULL && capacity > 0U) {
        va_list list;

        va_start(list, format);
        (void)vsnprintf(error, capacity, format, list);
        va_end(list);
    }
    return -1;
}

int dp_eal_init(const struct dp_conf *conf, const char *program, char *error, uint32_t capacity)
{
    static struct dp_eal_args args;
    uint16_t i;
    int rc;

    if (dp_eal_build_args(conf, program, &args) != 0) {
        return eal_fail(error, capacity, "EAL 参数构建失败（参数过多或过长）");
    }
    rc = rte_eal_init(args.argc, args.argv);
    if (rc < 0) {
        return eal_fail(error, capacity, "rte_eal_init 失败: %s", rte_strerror(rte_errno));
    }
    if (rte_get_main_lcore() != conf->main_lcore) {
        return eal_fail(error, capacity, "主 lcore 不是 %u", conf->main_lcore);
    }
    for (i = 0U; i < conf->lcore_count; i++) {
        uint16_t lcore = conf->lcores[i];
        unsigned int socket;

        if (!rte_lcore_is_enabled(lcore)) {
            return eal_fail(error, capacity, "lcore %u 未启用", lcore);
        }
        socket = rte_lcore_to_socket_id(lcore);
        if (conf->numa_strict && socket != conf->numa_id) {
            return eal_fail(error, capacity, "lcore %u 位于 NUMA %u，与实例 NUMA %u 不一致", lcore,
                            socket, conf->numa_id);
        }
    }
    return 0;
}
