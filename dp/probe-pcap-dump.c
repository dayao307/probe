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

static uint16_t read_be16(const uint8_t *data)
{
    return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

static int endpoint_compare(const struct endpoint *left, const struct endpoint *right)
{
    int address_order = strcmp(left->address, right->address);

    if (address_order != 0) {
        return address_order;
    }
    return left->port < right->port ? -1 : left->port > right->port;
}

static bool flow_matches(const struct flow *flow, const struct flow *candidate)
{
    return flow->source.port == candidate->source.port &&
           flow->destination.port == candidate->destination.port &&
           strcmp(flow->source.address, candidate->source.address) == 0 &&
           strcmp(flow->destination.address, candidate->destination.address) == 0 &&
           strcmp(flow->protocol, candidate->protocol) == 0;
}

static int flow_add(struct flow_table *table, struct flow *candidate)
{
    for (size_t index = 0; index < table->length; index++) {
        if (flow_matches(&table->items[index], candidate)) {
            table->items[index].packets++;
            return 0;
        }
    }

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

    if (ether_type == 0x0800 || (link_type == DLT_RAW && (packet[0] >> 4) == 4)) {
        size_t ip_offset = offset;
        size_t header_length;

        if (header->caplen < ip_offset + 20 || (packet[ip_offset] >> 4) != 4) {
            return false;
        }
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
    if (endpoint_compare(&flow->source, &flow->destination) > 0) {
        struct endpoint temporary = flow->source;
        flow->source = flow->destination;
        flow->destination = temporary;
    }
    return true;
}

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
