/* author : devin_ai */
#ifndef PROBE_BASIC_H
#define PROBE_BASIC_H

#include "dp_stage.h"
#include "proto_parser.h"

#define BASIC_TEXT 256U
#define BASIC_OIDS 16U
#define BASIC_OID_TEXT 128U
#define BASIC_MAX_PACKET 16384U
#define BASIC_MAX_VLANS 8U

enum basic_proto { BASIC_DHCP, BASIC_ARP, BASIC_ICMP, BASIC_NTP, BASIC_SNMP, BASIC_COUNT };
enum basic_field {
    BASIC_HOSTNAME,
    BASIC_VENDOR_CLASS,
    BASIC_COMMUNITY,
    BASIC_USERNAME,
    BASIC_FIELDS
};

/* 同步视图在回调返回后失效 / Synchronous views expire when the callback returns. */
struct basic_text {
    uint16_t len;
    bool truncated;
    uint8_t bytes[BASIC_TEXT];
};

struct basic_record {
    enum basic_proto proto;
    uint64_t tsc, session_id, resp_time_ms;
    uint32_t txn_seq;
    uint16_t port, src_port, dst_port, vlan_ids[BASIC_MAX_VLANS];
    uint8_t vlan_count;
    uint8_t l4, addr_len, src[16], dst[16];
    uint8_t type, code, version, mode, stratum;
    uint8_t mac[6], prev_mac[6], ip[4];
    bool has_prev_mac, has_ip, has_lease, has_latency;
    uint32_t lease;
    struct basic_text text[BASIC_FIELDS];
    uint8_t oid_count;
    bool oids_truncated;
    char oids[BASIC_OIDS][BASIC_OID_TEXT];
};

struct basic_config {
    uint64_t tsc_hz, timeout_ticks;
    uint32_t buckets;
    uint16_t field_max[BASIC_FIELDS];
    uint8_t oid_max;
    void (*emit)(void *, const struct basic_record *);
    void (*inspect)(void *, enum basic_field, const struct basic_text *);
    void *arg;
};

struct basic_stats {
    uint64_t malformed, oversize, unmatched, expired, displaced, arp_displaced, dhcp_full;
};

struct basic_worker;

/* 每工作核预分配 / Preallocated once per worker; process on the owning core only. */
bool basic_config_default(struct basic_config *, uint64_t tsc_hz);
struct basic_worker *basic_worker_create(const struct basic_config *);
void basic_worker_destroy(struct basic_worker *);
const struct basic_stats *basic_worker_stats(const struct basic_worker *);
size_t basic_session_bytes(void);

/* 以整个报文为输入；不跨数据报拼接 / Complete messages only; never join datagrams. */
struct basic_input {
    struct basic_worker *worker;
    uint64_t session_id, scope, scope_high;
    uint16_t port, vlan_ids[BASIC_MAX_VLANS];
    uint8_t vlan_count;
    uint8_t l4, addr_len, src[16], dst[16];
    uint16_t src_port, dst_port;
    uint64_t tsc;
};

extern const struct proto_parser basic_registry[BASIC_COUNT];
extern const char *const basic_buffer_names[BASIC_FIELDS];
enum proto_parse_status basic_feed(const struct basic_input *, enum basic_proto, const uint8_t *,
                                   uint32_t);
void basic_close(struct basic_worker *, uint64_t session_id);
extern const struct dp_stage basic_stage;
extern const struct dp_stage basic_stage_without_dhcp;

/* 仅按入口序号提交的消费者调用；worker 是每 NUMA 的 DHCP 实例。 */
void basic_dhcp_commit(struct basic_worker *worker, const struct rte_mbuf *packet);

const char *basic_snmp_pdu(uint8_t type);
size_t basic_record_event(const struct basic_record *, uint64_t ts_ns, uint16_t core, uint8_t *,
                          size_t);

#endif
