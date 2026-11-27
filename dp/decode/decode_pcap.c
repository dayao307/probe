#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <stdio.h>

#include "test_mbuf.h"

static void print_packet(const struct pkt_meta *meta, const struct dp_decode_l2 *l2)
{
    char src[INET6_ADDRSTRLEN] = {0};
    char dst[INET6_ADDRSTRLEN] = {0};
    if (meta->key.ip_version == 4U) {
        (void)inet_ntop(AF_INET, &meta->key.address.ipv4.src, src, sizeof(src));
        (void)inet_ntop(AF_INET, &meta->key.address.ipv4.dst, dst, sizeof(dst));
    } else if (meta->key.ip_version == 6U) {
        (void)inet_ntop(AF_INET6, meta->key.address.ipv6.src, src, sizeof(src));
        (void)inet_ntop(AF_INET6, meta->key.address.ipv6.dst, dst, sizeof(dst));
    }
    printf("{\"ip_version\":%u,\"l4_proto\":%u,\"src\":\"%s\",\"dst\":\"%s\","
           "\"src_port\":%u,\"dst_port\":%u,\"l2\":%u,\"l3\":%u,\"l4\":%u,"
           "\"payload_offset\":%u,\"payload_length\":%u,\"flags\":%u,\"drop_reason\":%u,"
           "\"mpls_count\":%u,\"vlan_id\":[",
           meta->key.ip_version, meta->key.l4_proto, src, dst, ntohs(meta->key.src_port),
           ntohs(meta->key.dst_port), meta->offsets.outer_l2, meta->offsets.outer_l3,
           meta->offsets.outer_l4, meta->payload_offset, meta->payload_length, meta->flags,
           meta->drop_reason, l2->mpls_count);
    for (uint8_t i = 0; i < l2->vlan_count; ++i) {
        printf("%s%u", i == 0U ? "" : ",", l2->vlan_id[i]);
    }
    puts("]}");
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <ethernet.pcap>\n", argv[0]);
        return 1;
    }
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    if (capture == NULL) {
        fprintf(stderr, "Capture open failed: %s\n", error);
        return 1;
    }
    int status = PCAP_ERROR;
    if (pcap_datalink(capture) == DLT_EN10MB) {
        struct pcap_pkthdr *header;
        const u_char *data;
        while ((status = pcap_next_ex(capture, &header, &data)) == 1) {
            if (header->caplen > UINT16_MAX) {
                status = PCAP_ERROR;
                break;
            }
            struct rte_mbuf mbuf;
            struct pkt_meta meta = {0};
            struct dp_decode_l2 l2;
            decode_test_mbuf(&mbuf, data, (uint16_t)header->caplen);
            (void)dp_decode_packet(&mbuf, &meta, &l2);
            print_packet(&meta, &l2);
        }
    }
    if (status != PCAP_ERROR_BREAK) {
        fprintf(stderr, "Ethernet capture could not be read: %s\n", pcap_geterr(capture));
    }
    pcap_close(capture);
    return status == PCAP_ERROR_BREAK ? 0 : 1;
}
