#ifndef PROBE_DP_CONF_H
#define PROBE_DP_CONF_H

/*
 * T20 数据面启动配置（模块内部接口，非 dp/include 公共接口）。
 * 配置文件为扁平的 key = value 文本，键名与实现方案 3.1 节 YAML 的点分路径一致，
 * 例如 dataplane.sched_mode = rtc。完整 YAML 下发由控制面（T20 第 3/4 部分）转换。
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

#define DP_CONF_MIN_BURST 4U
#define DP_CONF_DEFAULT_FLOW_CAPACITY 1024U
#define DP_CONF_MAX_LINE 512U
#define DP_CONF_MAX_LINES 1024U
#define DP_CONF_MAX_PORTS 2U
#define DP_CONF_MAX_LCORES 128U
#define DP_CONF_MAX_INSTANCES 4U
#define DP_CONF_MAX_NUMA 8U
#define DP_CONF_PATH_MAX 256U
/* sockaddr_un.sun_path 为 108 字节 / sockaddr_un.sun_path is 108 bytes. */
#define DP_CONF_SOCK_PATH_MAX 108U
#define DP_CONF_NAME_MAX 64U
#define DP_CONF_ERR_MAX 160U
#define DP_CONF_MAX_FRAME_LEN 9600U
#define DP_CONF_MAX_DESC 32768U
#define DP_CONF_MAX_MBUFS (8U * 1024U * 1024U)

enum dp_sched_mode {
    DP_SCHED_RTC = 0,
    DP_SCHED_PIPELINE2,
    DP_SCHED_PIPELINE3,
};

/*
 * ring 满处理：auto = net_pcap 离线回放等待（保证输出与 RTC 一致）、PCI 在线口丢弃。
 * Ring-full policy: auto waits for net_pcap offline replay (output matches RTC), drops on PCI.
 */
enum dp_ring_full_policy {
    DP_RING_FULL_AUTO = 0,
    DP_RING_FULL_DROP,
    DP_RING_FULL_WAIT,
};

enum dp_port_kind {
    DP_PORT_NONE = 0,
    DP_PORT_PCI,
    DP_PORT_PCAP,
};

struct dp_conf_port {
    enum dp_port_kind kind;
    char source[DP_CONF_PATH_MAX];
};

struct dp_conf {
    uint16_t instance_id;
    uint16_t numa_id;
    bool numa_strict;
    enum dp_sched_mode sched_mode;
    uint16_t burst;
    uint32_t flow_capacity;
    uint16_t pipeline2_rx_lcores;
    uint16_t pipeline3_rx_lcores;
    uint16_t pipeline3_session_lcores;
    uint16_t pipeline3_detect_lcores;
    uint32_t ring_size;
    uint8_t ring_high_watermark_pct;
    enum dp_ring_full_policy ring_full_policy;
    /* WAIT 策略单次入队的最长等待，超时仍丢包计 ring_full。
     * Max wait per enqueue under WAIT; on timeout packets are dropped as ring_full. */
    uint32_t ring_wait_us;
    uint16_t main_lcore;
    uint16_t lcore_count;
    uint16_t lcores[DP_CONF_MAX_LCORES];
    bool no_huge;
    bool in_memory;
    uint32_t memory_mb;
    char file_prefix[DP_CONF_NAME_MAX];
    uint16_t port_count;
    struct dp_conf_port ports[DP_CONF_MAX_PORTS];
    uint16_t mtu;
    uint16_t rx_desc;
    uint32_t mbufs;
    uint16_t mbuf_cache;
    uint32_t offline_idle_ms;
    uint32_t duration_s;
    char xdr_dir[DP_CONF_PATH_MAX];
    char clickhouse_host[DP_CONF_NAME_MAX];
    uint16_t clickhouse_port;
    char spool_dir[DP_CONF_PATH_MAX];
    char detect_rules[DP_CONF_PATH_MAX];
    char ioc_dir[DP_CONF_PATH_MAX];
    /* T20 第 3 部分：管理线程 / Part 3: management thread. */
    /* Unix Socket 控制协议路径，空表示关闭 / Control socket path; empty disables it. */
    char ctl_socket[DP_CONF_SOCK_PATH_MAX];
    /* 统计共享内存文件路径，空表示关闭 / Stats shared-memory file; empty disables it. */
    char stats_shm[DP_CONF_PATH_MAX];
    /* 统计汇总与心跳周期 / Stats aggregation and heartbeat period. */
    uint32_t stats_interval_ms;
    /* 配置切换等待宽限期的上限 / Max wait for the grace period of a config switch. */
    uint32_t cfg_wait_ms;
    /* 可热切换的运行期配置（runtime.* 键）/ Hot-swappable runtime config (runtime.* keys). */
    struct dp_config runtime;
};

struct dp_conf_error {
    uint32_t line;
    char message[DP_CONF_ERR_MAX];
};

void dp_conf_defaults(struct dp_conf *conf);
/* 解析单行 "key = value"；空行与 # 注释返回 0。成功返回 0，失败返回 -1 并填写 err。 */
int dp_conf_apply_line(struct dp_conf *conf, const char *line, size_t length,
                       struct dp_conf_error *err);
/* 解析整段配置文本（最多 DP_CONF_MAX_LINES 行），随后执行 dp_conf_validate。 */
int dp_conf_parse_buffer(struct dp_conf *conf, const char *text, size_t length,
                         struct dp_conf_error *err);
/* 只读取并解析文件、不校验：供调用方叠加 -s 覆盖后再统一 dp_conf_validate。 */
int dp_conf_read_file(struct dp_conf *conf, const char *path, struct dp_conf_error *err);
/* dp_conf_read_file 后执行 dp_conf_validate。 */
int dp_conf_load_file(struct dp_conf *conf, const char *path, struct dp_conf_error *err);
int dp_conf_validate(const struct dp_conf *conf, struct dp_conf_error *err);
const char *dp_sched_mode_name(enum dp_sched_mode mode);
int dp_sched_mode_parse(const char *text, enum dp_sched_mode *mode);
/* 策略名 / Policy name. */
const char *dp_ring_full_policy_name(enum dp_ring_full_policy policy);
/* 解析 "17-47,65" 形式的 lcore 列表，按出现顺序去重写入 out。 */
int dp_conf_parse_lcore_list(const char *text, uint16_t *out, uint16_t capacity, uint16_t *count);

#endif
