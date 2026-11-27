#define _GNU_SOURCE

#include <inttypes.h>
#include <string.h>

#include <pcap/pcap.h>

#include "test_support.h"

/* T21 未合入时使用仅处理固定样本的测试桩。 / Test stub for the fixture until T21 lands. */
static bool decode_fixture(const uint8_t *bytes, uint32_t captured, struct pkt_meta *meta)
{
    if (captured < 54U || bytes[12] != 8U || bytes[13] != 0U || bytes[14] != 0x45U ||
        bytes[23] != 6U || (bytes[20] & 0x3fU) != 0U || bytes[21] != 0U) {
        return false;
    }
    meta->key.ip_version = 4U;
    meta->key.l4_proto = 6U;
    memcpy(&meta->key.address.ipv4.src, bytes + 26U, 4U);
    memcpy(&meta->key.address.ipv4.dst, bytes + 30U, 4U);
    memcpy(&meta->key.src_port, bytes + 34U, 2U);
    memcpy(&meta->key.dst_port, bytes + 36U, 2U);
    return true;
}

static bool print_record(void *arg, const struct flow_session_record *r)
{
    static const char *const reasons[] = {"fin",       "rst",      "timeout",
                                          "flow_full", "shutdown", "interim"};
    static const char *const states[] = {"established", "half_open", "syn_only",
                                         "closed",      "midstream", "none"};

    (void)arg;
    printf("{\"end_reason\":\"%s\",\"is_final\":%u,\"interim_seq\":%" PRIu32
           ",\"tcp_state\":\"%s\",\"up_pkts\":%" PRIu64 ",\"down_pkts\":%" PRIu64
           ",\"up_bytes\":%" PRIu64 ",\"down_bytes\":%" PRIu64 ",\"up_payload\":%" PRIu64
           ",\"down_payload\":%" PRIu64 ",\"tcp_flags\":%u,\"retrans_pkts\":%" PRIu32
           ",\"ooo_pkts\":%" PRIu32 ",\"src_port\":%u,\"dst_port\":%u,\"start_tsc\":%" PRIu64
           ",\"end_tsc\":%" PRIu64 ",\"session_id_nonzero\":%u}\n",
           reasons[r->end_reason], r->is_final, r->interim_seq, states[r->tcp_state], r->pkts[0],
           r->pkts[1], r->bytes[0], r->bytes[1], r->payload[0], r->payload[1], r->tcp_flags,
           r->retrans_pkts, r->ooo_pkts, rte_be_to_cpu_16(r->key.src_port),
           rte_be_to_cpu_16(r->key.dst_port), r->start_tsc, r->end_tsc, r->session_id != 0U);
    return true;
}

static bool replay(pcap_t *pcap, struct flow_worker *worker)
{
    struct dp_flow *flow = NULL;

    for (unsigned i = 0U; i < 64U; i++) {
        struct pcap_pkthdr *header = NULL;
        const uint8_t *bytes = NULL;
        struct pkt_meta meta = {0};
        struct pkt_meta *q = &meta;
        struct flow_packet pkt = {0};
        int status = pcap_next_ex(pcap, &header, &bytes);

        if (status == PCAP_ERROR_BREAK && flow != NULL) {
            return true;
        }
        if (status != 1 || header == NULL || bytes == NULL ||
            !decode_fixture(bytes, header->caplen, &meta)) {
            return false;
        }
        /* 固定样本：IPv4 无选项，TCP 头从 34 字节开始。 / Fixture: TCP header at byte 34. */
        uint32_t ip_len = (uint32_t)bytes[16] << 8U | bytes[17];
        uint32_t tcp_len = (bytes[46] >> 4U) * 4U;

        if (ip_len < 20U + tcp_len || tcp_len < 20U || header->caplen < 34U + tcp_len) {
            return false;
        }
        pkt = (struct flow_packet){
            .wire_len = header->len,
            .seq = (uint32_t)bytes[38] << 24U | (uint32_t)bytes[39] << 16U |
                   (uint32_t)bytes[40] << 8U | bytes[41],
            .window = (uint16_t)((uint16_t)bytes[48] << 8U | bytes[49]),
            .tcp_flags = bytes[47],
            .tcp_valid = 1U,
        };
        meta.payload_length = ip_len - 20U - tcp_len;
        meta.timestamp_tsc = (uint64_t)header->ts.tv_sec;
        flow_worker_process_ex(worker, &q, &pkt, 1U);
        if (meta.flow == NULL || (flow != NULL && meta.flow != flow)) {
            return false;
        }
        flow = meta.flow;
    }
    return false;
}

int main(int argc, char **argv)
{
    struct flow_worker_params params = flow_test_params(16U);
    params.sink.emit = print_record;
    struct flow_worker *worker;
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *pcap;
    bool ok;

    if (argc != 2 || flow_test_eal("64") < 0) {
        return 1;
    }
    pcap = pcap_open_offline(argv[1], error);
    if (pcap == NULL) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }
    worker = flow_worker_create("flow-pcap", &params);
    ok = worker != NULL && pcap_datalink(pcap) == DLT_EN10MB && replay(pcap, worker);
    pcap_close(pcap);
    flow_worker_flush(worker);
    ok = ok && flow_worker_stats(worker)->final_records == 1U;
    return !flow_worker_destroy(worker) || rte_eal_cleanup() != 0 || !ok;
}
