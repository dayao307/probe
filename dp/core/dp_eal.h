#ifndef PROBE_DP_EAL_H
#define PROBE_DP_EAL_H

/* T20 EAL 参数构建与按 NUMA 实例初始化（模块内部接口）。 */

#include <stdint.h>

#include "dp_conf.h"

#define DP_EAL_MAX_ARGS 32U
#define DP_EAL_STORAGE 4096U
#define DP_EAL_PCAP_VDEV_PREFIX "net_pcap_i"

struct dp_eal_args {
    int argc;
    char *argv[DP_EAL_MAX_ARGS + 1U];
    char storage[DP_EAL_STORAGE];
    uint32_t used;
};

/* 实例默认 file-prefix：probe-dp<instance_id>，保证双 NUMA 实例的共享内存互不冲突。 */
int dp_eal_file_prefix(const struct dp_conf *conf, char *out, uint32_t capacity);
/* net_pcap 虚拟口名：net_pcap_i<实例>p<端口>。 */
int dp_eal_pcap_vdev_name(const struct dp_conf *conf, uint16_t port_index, char *out,
                          uint32_t capacity);
int dp_eal_build_args(const struct dp_conf *conf, const char *program, struct dp_eal_args *args);
/* 调用 rte_eal_init，并校验 lcore 已启用且位于实例 NUMA 节点。 */
int dp_eal_init(const struct dp_conf *conf, const char *program, char *error, uint32_t capacity);

#endif
