#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FLOWS_INITIAL 64

struct endpoint {
    char address[INET6_ADDRSTRLEN];
    uint16_t port;
};

struct flow {
    struct endpoint source;
    struct endpoint destination;
    char protocol[8];
    uint64_t packets;
};

struct flow_table {
    struct flow *items;
    size_t length;
    size_t capacity;
};

/*************************************************************
 function name    : read_be16
 function         : 从字节缓冲区读取 2 字节网络序（大端）无符号整数并转为主机序
                    Read a 2-byte network-order (big-endian) unsigned integer from a byte buffer
                    into host order
 author           : devin_ai
 input parameters : data - 指向至少 2 字节可读数据的指针 / pointer to at least 2 readable bytes
 output parameters: none / 无
 return value     : 主机序的 16 位值 / 16-bit value in host byte order
 Note             : 调用方负责保证边界，函数不做长度检查；可重入 /
                    caller must ensure bounds, no length check; reentrant
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static uint16_t read_be16(const uint8_t *data)
{
    return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

/*************************************************************
 function name    : endpoint_compare
 function         : 比较两个端点：先按地址字符串字典序，再按端口数值
                    Compare two endpoints: first by address string lexicographically, then by port
                    number
 author           : devin_ai
 input parameters : left  - 左端点 / left endpoint
                    right - 右端点 / right endpoint
 output parameters: none / 无
 return value     : <0 - left 较小 / left is smaller
                    0  - 相等 / equal
                    >0 - left 较大 / left is greater
 Note             : 地址按文本比较而非数值比较，仅用于得到确定的排序与方向归一 /
                    addresses compare as text, not numerically; only used for deterministic ordering
                    and direction normalization
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static int endpoint_compare(const struct endpoint *left, const struct endpoint *right)
{
    int address_order = strcmp(left->address, right->address);

    if (address_order != 0) {
        return address_order;
    }
    return left->port < right->port ? -1 : left->port > right->port;
}

/*************************************************************
 function name    : flow_matches
 function         : 判断两条记录的五元组（源/目的地址、源/目的端口、协议）是否完全相同
                    Check whether two records have an identical 5-tuple (src/dst address, src/dst
                    port, protocol)
 author           : devin_ai
 input parameters : flow      - 表中已有记录 / existing record in the table
                    candidate - 待匹配的新记录 / new record to match
 output parameters: none / 无
 return value     : true  - 五元组相同 / 5-tuple equal
                    false - 不同 / different
 Note             : 不比较 packets 计数；先比端口以便快速失败 /
                    packets count is ignored; ports are compared first to fail fast
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static bool flow_matches(const struct flow *flow, const struct flow *candidate)
{
    return flow->source.port == candidate->source.port &&
           flow->destination.port == candidate->destination.port &&
           strcmp(flow->source.address, candidate->source.address) == 0 &&
           strcmp(flow->destination.address, candidate->destination.address) == 0 &&
           strcmp(flow->protocol, candidate->protocol) == 0;
}

/*************************************************************
 function name    : flow_add
 function         : 将五元组记录加入流表：已存在则包计数加 1，否则按需扩容后追加新记录
                    Add a 5-tuple record to the flow table: increment packet count if it exists,
                    otherwise grow the table if needed and append
 author           : devin_ai
 input parameters : table     - 目标流表 / target flow table
                    candidate - 已解码的五元组记录 / decoded 5-tuple record
 output parameters: table     - 记录计数或新增条目，可能重新分配 items /
                                count updated or entry appended, items may be reallocated
                    candidate - 新增时其 packets 被置为 1 / its packets is set to 1 when appended
 return value     : 0  - 成功 / success
                    -1 - 容量溢出或 realloc 失败 / capacity overflow or realloc failure
 Note             : 线性查找 O(n)，仅适合离线小规模 PCAP；非线程安全 /
                    linear search O(n), only for small offline PCAPs; not thread-safe
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static int flow_add(struct flow_table *table, struct flow *candidate)
{
    for (size_t index = 0; index < table->length; index++) {
        if (flow_matches(&table->items[index], candidate)) {
            table->items[index].packets++;
            return 0;
        }
    }

    /* 容量满时倍增扩容（初始 MAX_FLOWS_INITIAL），并防止乘法溢出 /
       on full capacity double it (initially MAX_FLOWS_INITIAL), guarding against multiplication
       overflow */
    if (table->length == table->capacity) {
        if (table->capacity > SIZE_MAX / 2) {
            return -1;
        }
        size_t next_capacity = table->capacity == 0 ? MAX_FLOWS_INITIAL : table->capacity * 2;
        if (next_capacity > SIZE_MAX / sizeof(*table->items)) {
            return -1;
        }
        struct flow *next_items = realloc(table->items, next_capacity * sizeof(*next_items));

        if (next_items == NULL) {
            return -1;
        }
        table->items = next_items;
        table->capacity = next_capacity;
    }

    candidate->packets = 1;
    table->items[table->length++] = *candidate;
    return 0;
}

/*************************************************************
 function name    : decode_packet
 function         : 解码单个 PCAP 报文（以太网或原始 IP 链路层），提取 IPv4/IPv6 地址、协议及
                    TCP/UDP 端口，并按端点排序归一方向
                    Decode one PCAP packet (Ethernet or raw IP link type), extract IPv4/IPv6
                    addresses, protocol and TCP/UDP ports, and normalize direction by endpoint order
 author           : devin_ai
 input parameters : header    - libpcap 报文头，使用 caplen 做边界检查 /
                                libpcap packet header, caplen used for bounds checks
                    packet    - 报文数据起始指针 / pointer to packet data
                    link_type - 链路层类型，仅支持 DLT_EN10MB 与 DLT_RAW /
                                link type, only DLT_EN10MB and DLT_RAW are supported
 output parameters: flow - 输出的五元组记录（先清零），packets 未设置 /
                           output 5-tuple record (zeroed first), packets not set
 return value     : true  - 解码成功 / decoded successfully
                    false - 链路类型不支持、非 IP 报文或报文截断 /
                            unsupported link type, non-IP or truncated packet
 Note             : 不解析 IPv6 扩展头与 IP 分片；非 TCP/UDP 或端口被截断时端口为 0 /
                    IPv6 extension headers and IP fragments are not handled; ports are 0 for
                    non-TCP/UDP or truncated L4
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static bool decode_packet(const struct pcap_pkthdr *header, const uint8_t *packet, int link_type,
                          struct flow *flow)
{
    size_t offset = 0;
    uint16_t ether_type = 0;
    uint8_t ip_protocol = 0;

    memset(flow, 0, sizeof(*flow));
    if (link_type == DLT_EN10MB) {
        if (header->caplen < 14) {
            return false;
        }
        ether_type = read_be16(packet + 12);
        offset = 14;
        /* 逐层剥离 802.1Q/802.1ad（QinQ）VLAN 标签 /
           strip stacked 802.1Q/802.1ad (QinQ) VLAN tags */
        while (ether_type == 0x8100 || ether_type == 0x88a8) {
            if (header->caplen < offset + 4) {
                return false;
            }
            ether_type = read_be16(packet + offset + 2);
            offset += 4;
        }
    } else if (link_type != DLT_RAW) {
        return false;
    }
    if (link_type == DLT_RAW && header->caplen == 0) {
        return false;
    }

    /* 以太网看 EtherType，原始 IP 看首字节版本号 /
       Ethernet dispatches on EtherType, raw IP on the version nibble of the first byte */
    if (ether_type == 0x0800 || (link_type == DLT_RAW && (packet[0] >> 4) == 4)) {
        size_t ip_offset = offset;
        size_t header_length;

        if (header->caplen < ip_offset + 20 || (packet[ip_offset] >> 4) != 4) {
            return false;
        }
        /* IHL 以 4 字节为单位，用于跳过 IPv4 选项 /
           IHL is in 4-byte units, used to skip IPv4 options */
        header_length = (size_t)(packet[ip_offset] & 0x0f) * 4;
        if (header_length < 20 || header->caplen < ip_offset + header_length) {
            return false;
        }
        if (inet_ntop(AF_INET, packet + ip_offset + 12, flow->source.address,
                      sizeof(flow->source.address)) == NULL ||
            inet_ntop(AF_INET, packet + ip_offset + 16, flow->destination.address,
                      sizeof(flow->destination.address)) == NULL) {
            return false;
        }
        ip_protocol = packet[ip_offset + 9];
        offset = ip_offset + header_length;
    } else if (ether_type == 0x86dd || (link_type == DLT_RAW && (packet[0] >> 4) == 6)) {
        size_t ip_offset = offset;

        if (header->caplen < ip_offset + 40 || (packet[ip_offset] >> 4) != 6) {
            return false;
        }
        if (inet_ntop(AF_INET6, packet + ip_offset + 8, flow->source.address,
                      sizeof(flow->source.address)) == NULL ||
            inet_ntop(AF_INET6, packet + ip_offset + 24, flow->destination.address,
                      sizeof(flow->destination.address)) == NULL) {
            return false;
        }
        ip_protocol = packet[ip_offset + 6];
        /* 仅跳过 40 字节固定头，下一头部按 L4 协议处理 /
           skip only the 40-byte fixed header; next header is treated as the L4 protocol */
        offset = ip_offset + 40;
    } else {
        return false;
    }

    switch (ip_protocol) {
    case 6:
        strcpy(flow->protocol, "TCP");
        break;
    case 17:
        strcpy(flow->protocol, "UDP");
        break;
    case 1:
        strcpy(flow->protocol, "ICMP");
        break;
    case 58:
        strcpy(flow->protocol, "ICMPv6");
        break;
    default:
        snprintf(flow->protocol, sizeof(flow->protocol), "IP-%u", ip_protocol);
        break;
    }

    if ((ip_protocol == 6 || ip_protocol == 17) && header->caplen >= offset + 4) {
        flow->source.port = read_be16(packet + offset);
        flow->destination.port = read_be16(packet + offset + 2);
    }
    /* 方向归一：较小端点作为 source，使双向报文归入同一条流 /
       direction normalization: smaller endpoint becomes source so both directions map to one flow
       */
    if (endpoint_compare(&flow->source, &flow->destination) > 0) {
        struct endpoint temporary = flow->source;
        flow->source = flow->destination;
        flow->destination = temporary;
    }
    return true;
}

/*************************************************************
 function name    : flow_compare
 function         : qsort 比较函数：按协议名、源端点、目的端点依次排序流记录
                    qsort comparator: order flow records by protocol name, then source endpoint,
                    then destination endpoint
 author           : devin_ai
 input parameters : left_pointer  - 指向左侧 struct flow / pointer to left struct flow
                    right_pointer - 指向右侧 struct flow / pointer to right struct flow
 output parameters: none / 无
 return value     : <0 / 0 / >0 - 小于 / 等于 / 大于 / less / equal / greater
 Note             : 保证输出顺序确定，便于回归比对 /
                    makes output order deterministic for regression comparison
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static int flow_compare(const void *left_pointer, const void *right_pointer)
{
    const struct flow *left = left_pointer;
    const struct flow *right = right_pointer;
    int order = strcmp(left->protocol, right->protocol);

    if (order == 0) {
        order = endpoint_compare(&left->source, &right->source);
    }
    if (order == 0) {
        order = endpoint_compare(&left->destination, &right->destination);
    }
    return order;
}

/*************************************************************
 function name    : dump_flows
 function         : 将流表中每条记录以 JSON Lines 格式（每行一个 JSON 对象）输出到 stdout
                    Write each record of the flow table to stdout as JSON Lines (one JSON object per
                    line)
 author           : devin_ai
 input parameters : table - 待输出的流表 / flow table to dump
 output parameters: none / 无
 return value     : 0  - 全部输出成功 / all records written
                    -1 - printf 失败 / printf failed
 Note             : 地址与协议字段均为内部生成，不做 JSON 转义 /
                    address and protocol fields are generated internally and not JSON-escaped
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
static int dump_flows(const struct flow_table *table)
{
    for (size_t index = 0; index < table->length; index++) {
        const struct flow *flow = &table->items[index];

        if (printf("{\"src_ip\":\"%s\",\"src_port\":%u,\"dst_ip\":\"%s\","
                   "\"dst_port\":%u,\"protocol\":\"%s\",\"packets\":%llu}\n",
                   flow->source.address, flow->source.port, flow->destination.address,
                   flow->destination.port, flow->protocol, (unsigned long long)flow->packets) < 0) {
            return -1;
        }
    }
    return 0;
}

/*************************************************************
 function name    : main
 function         : 离线 PCAP 五元组统计工具：读取 PCAP 文件，按双向五元组聚合包数，排序后以 JSON
                    Lines 输出
                    Offline PCAP 5-tuple dump tool: read a PCAP file, aggregate packet counts per
                    bidirectional 5-tuple, sort and print as JSON Lines
 author           : devin_ai
 input parameters : argc - 参数个数，必须为 2 / argument count, must be 2
                    argv - argv[1] 为 PCAP 文件路径 / argv[1] is the PCAP file path
 output parameters: none / 无
 return value     : EXIT_SUCCESS - 处理并输出成功 / processed and dumped successfully
                    EXIT_FAILURE - 参数错误、打开/读取失败、内存不足或输出失败 /
                                   bad arguments, open/read error, out of memory or output error
 Note             : 无法解码的报文被静默跳过 / undecodable packets are silently skipped
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
int main(int argc, char **argv)
{
    char error_buffer[PCAP_ERRBUF_SIZE];
    struct flow_table table = {0};
    pcap_t *capture;
    struct pcap_pkthdr *header;
    const u_char *packet;
    int result;
    int status = EXIT_FAILURE;

    if (argc != 2) {
        fprintf(stderr, "用法: %s <pcap 文件>\n", argv[0]);
        return EXIT_FAILURE;
    }

    capture = pcap_open_offline(argv[1], error_buffer);
    if (capture == NULL) {
        fprintf(stderr, "无法打开 PCAP: %s\n", error_buffer);
        return EXIT_FAILURE;
    }

    while ((result = pcap_next_ex(capture, &header, &packet)) >= 0) {
        struct flow flow;

        /* 返回 0 表示超时（仅在线抓包会出现），继续读取 /
           0 means timeout (live capture only), keep reading */
        if (result == 0) {
            continue;
        }
        if (!decode_packet(header, packet, pcap_datalink(capture), &flow)) {
            continue;
        }
        if (flow_add(&table, &flow) != 0) {
            fprintf(stderr, "无法扩展五元组记录表\n");
            goto cleanup;
        }
    }
    /* -2 为正常读到文件尾，-1 为读取错误 / -2 is normal end of file, -1 is a read error */
    if (result == -1) {
        fprintf(stderr, "读取 PCAP 失败: %s\n", pcap_geterr(capture));
        goto cleanup;
    }

    if (table.length > 1) {
        qsort(table.items, table.length, sizeof(*table.items), flow_compare);
    }
    if (dump_flows(&table) != 0) {
        fprintf(stderr, "输出 JSON Lines 失败\n");
        goto cleanup;
    }
    status = EXIT_SUCCESS;

cleanup:
    free(table.items);
    pcap_close(capture);
    return status;
}
