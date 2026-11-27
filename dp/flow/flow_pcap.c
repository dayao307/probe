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

static bool replay(pcap_t *pcap, struct flow_worker *worker)
{
    struct dp_flow *flow = NULL;

    for (unsigned i = 0U; i < 64U; i++) {
        struct pcap_pkthdr *header = NULL;
        const uint8_t *bytes = NULL;
        struct pkt_meta meta = {0};
        struct pkt_meta *q = &meta;
        int status = pcap_next_ex(pcap, &header, &bytes);

        if (status == PCAP_ERROR_BREAK && flow != NULL) {
            printf("{\"up_pkts\":%" PRIu64 ",\"down_pkts\":%" PRIu64 ",\"up_bytes\":%" PRIu64
                   ",\"down_bytes\":%" PRIu64 ",\"start_tsc\":%" PRIu64 ",\"last_tsc\":%" PRIu64
                   ",\"created\":%" PRIu64 "}\n",
                   dp_flow_counter48_load(flow->cl0.packets[PKT_DIR_C2S]),
                   dp_flow_counter48_load(flow->cl0.packets[PKT_DIR_S2C]),
                   dp_flow_counter48_load(flow->cl0.bytes[PKT_DIR_C2S]),
                   dp_flow_counter48_load(flow->cl0.bytes[PKT_DIR_S2C]), flow->cl0.first_tsc,
                   flow->cl0.last_tsc, flow_worker_stats(worker)->created);
            return true;
        }
        if (status != 1 || header == NULL || bytes == NULL ||
            !decode_fixture(bytes, header->caplen, &meta)) {
            return false;
        }
        meta.timestamp_tsc = (uint64_t)header->ts.tv_sec;
        flow_worker_process(worker, &q, &header->len, 1U);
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
    return !flow_worker_destroy(worker) || rte_eal_cleanup() != 0 || !ok;
}
