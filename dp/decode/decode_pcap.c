#define _GNU_SOURCE

#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

#include <rte_eal.h>
#include <rte_mempool.h>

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

static void print_stage(const struct pkt_meta *meta)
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
           "\"src_port\":%u,\"dst_port\":%u,\"l3\":%u,\"l4\":%u,\"inner_l2\":%u,"
           "\"inner_l3\":%u,\"inner_l4\":%u,\"payload_offset\":%u,\"payload_length\":%u,"
           "\"flags\":%u,\"drop_reason\":%u,\"tunnel_type\":%u,\"tunnel_depth\":%u}\n",
           meta->key.ip_version, meta->key.l4_proto, src, dst, ntohs(meta->key.src_port),
           ntohs(meta->key.dst_port), meta->offsets.outer_l3, meta->offsets.outer_l4,
           meta->offsets.inner_l2, meta->offsets.inner_l3, meta->offsets.inner_l4,
           meta->payload_offset, meta->payload_length, meta->flags, meta->drop_reason,
           meta->tunnel_type, meta->tunnel_depth);
}

/* 按 mbuf 数据区大小拆段复制，支持超长帧。 / Copy into a segment chain for jumbo frames. */
static struct rte_mbuf *copy_chain(struct rte_mempool *pool, const uint8_t *data, uint32_t size)
{
    struct rte_mbuf *head = NULL;
    uint32_t done = 0U;
    while (size <= UINT16_MAX && (done < size || head == NULL)) {
        struct rte_mbuf *seg = rte_pktmbuf_alloc(pool);
        uint16_t room = seg == NULL ? 0U : rte_pktmbuf_tailroom(seg);
        uint16_t chunk = (uint16_t)(size - done < room ? size - done : room);
        if (seg == NULL || (head != NULL && rte_pktmbuf_chain(head, seg) != 0)) {
            rte_pktmbuf_free(seg);
            rte_pktmbuf_free(head);
            return NULL;
        }
        head = head == NULL ? seg : head;
        memcpy(rte_pktmbuf_append(seg, chunk), data + done, chunk);
        if (seg != head) {
            head->pkt_len += chunk;
        }
        done += chunk;
    }
    return done == size ? head : (rte_pktmbuf_free(head), NULL);
}

#define STAGE_POOL 8191U
#define STAGE_ENTRIES 64U
#define STAGE_FRAGS 8U

/* 经 dp_decode_stage（含分片重组）逐包解码并输出逃逸事件。 /
 * Decode through dp_decode_stage with reassembly and print evasion events. */
static int run_stage(pcap_t *capture)
{
    static struct dp_decode_reasm_entry entries[STAGE_ENTRIES];
    static struct dp_decode_frag frags[STAGE_ENTRIES * STAGE_FRAGS];
    static struct dp_decode_escape escapes[16];
    static struct dp_decode_worker worker;
    struct rte_mempool *pool =
        rte_pktmbuf_pool_create("decode_pcap", STAGE_POOL, 0U, PKT_META_PRIV_SIZE,
                                RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct dp_decode_reasm_config config = {
        .entries = entries,
        .frags = frags,
        .entry_count = STAGE_ENTRIES,
        .max_frags = STAGE_FRAGS,
        .timeout_ms = 1000U,
        .escapes = escapes,
        .escape_capacity = 16U,
    };
    if (pool == NULL || !dp_decode_worker_init(&worker, NULL, 0U, 0U, 0U, false) ||
        !dp_decode_reasm_attach(&worker, &config, UINT64_C(1000000000))) {
        fprintf(stderr, "Stage setup failed\n");
        return PCAP_ERROR;
    }
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct pcap_pkthdr *header;
    const u_char *data;
    int status;
    while ((status = pcap_next_ex(capture, &header, &data)) == 1) {
        struct rte_mbuf *packet = copy_chain(pool, data, header->caplen);
        if (packet == NULL) {
            status = PCAP_ERROR;
            break;
        }
        struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
        pkt_meta_init(meta);
        meta->timestamp_tsc =
            ((uint64_t)header->ts.tv_sec * 1000000U + (uint64_t)header->ts.tv_usec) * 1000U;
        struct rte_mbuf *slot[1] = {packet};
        uint8_t next[1];
        (void)dp_decode_stage.process(&ctx, slot, 1U, next);
        print_stage(pkt_meta_from_mbuf(slot[0] != NULL ? slot[0] : packet));
        rte_pktmbuf_free(slot[0]);
        struct dp_decode_escape event;
        while (dp_decode_escape_pop(&worker, &event)) {
            printf("{\"escape\":%u,\"ident\":%u,\"offset\":%u,\"length\":%u,"
                   "\"overlap_offset\":%u,\"overlap_length\":%u}\n",
                   event.kind, event.ident, event.offset, event.length, event.overlap_offset,
                   event.overlap_length);
        }
    }
    dp_decode_worker_flush(&worker);
    if (rte_mempool_avail_count(pool) != STAGE_POOL) {
        fprintf(stderr, "Mbuf leak: %u of %u available\n", rte_mempool_avail_count(pool),
                STAGE_POOL);
        status = PCAP_ERROR;
    }
    rte_mempool_free(pool);
    return status;
}

int main(int argc, char **argv)
{
    bool stage = argc == 3 && strcmp(argv[1], "--stage") == 0;
    if (argc != 2 && !stage) {
        fprintf(stderr, "Usage: %s [--stage] <ethernet.pcap>\n", argv[0]);
        return 1;
    }
    if (stage) {
        char cores[32];
        (void)snprintf(cores, sizeof(cores), "0@%d", sched_getcpu());
        char *eal[] = {argv[0],       "--lcores",       cores,           "--no-huge", "--no-pci",
                       "--no-shconf", "--no-telemetry", "--log-level=3", NULL};
        if (rte_eal_init((int)(sizeof(eal) / sizeof(eal[0]) - 1U), eal) < 0) {
            fprintf(stderr, "EAL init failed\n");
            return 1;
        }
    }
    const char *path = argv[argc - 1];
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, error);
    if (capture == NULL) {
        fprintf(stderr, "Capture open failed: %s\n", error);
        return 1;
    }
    int status = PCAP_ERROR;
    if (pcap_datalink(capture) == DLT_EN10MB && stage) {
        status = run_stage(capture);
    } else if (pcap_datalink(capture) == DLT_EN10MB) {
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
    if (stage) {
        (void)rte_eal_cleanup();
    }
    return status == PCAP_ERROR_BREAK ? 0 : 1;
}
