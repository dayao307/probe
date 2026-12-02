/* T37 微基准：从固定 PCAP 提取分段，计时仅覆盖逐包解析。author : devin_ai */

#include "remote_test.h"
#include <pcap/pcap.h>
#include <rte_cycles.h>

struct packet {
    uint8_t data[256];
    uint32_t len;
    uint8_t dir;
};

#define LOOPS 200000U

static uint16_t be16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8U | p[1]); }

static unsigned load_packets(const char *root, enum remote_proto type, struct packet *out,
                             unsigned cap)
{
    static const uint16_t ports[] = {22U, 23U, 3389U, 5900U};
    char path[4096], error[PCAP_ERRBUF_SIZE];
    const int len = snprintf(path, sizeof(path), "%s/%s/t37-handshake.pcap", root,
                             remote_registry[type].parser->name);
    if (len < 0 || (size_t)len >= sizeof(path)) {
        return 0U;
    }
    pcap_t *file = pcap_open_offline(path, error);
    if (file == NULL) {
        fprintf(stderr, "Cannot open fixture %s: %s\n", path, error);
        return 0U;
    }
    unsigned count = 0U;
    for (unsigned i = 0U; i < cap && pcap_datalink(file) == DLT_EN10MB; ++i) {
        struct pcap_pkthdr *hdr;
        const u_char *bytes;
        const int status = pcap_next_ex(file, &hdr, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            pcap_close(file);
            return count;
        }
        if (status != 1 || hdr->caplen < 54U || be16(bytes + 12U) != 0x0800U ||
            bytes[14] != 0x45U || bytes[23] != 6U) {
            break;
        }
        const unsigned total = be16(bytes + 16U);
        const unsigned tcp = (bytes[46] >> 4U) * 4U;
        if (tcp < 20U || total < 20U + tcp || total > hdr->caplen - 14U) {
            break;
        }
        const unsigned n = total - 20U - tcp;
        if (n == 0U) {
            continue;
        }
        if (n > sizeof(out[count].data) ||
            (be16(bytes + 34U) != ports[type] && be16(bytes + 36U) != ports[type])) {
            break;
        }
        out[count].dir = be16(bytes + 36U) == ports[type] ? 0U : 1U;
        out[count].len = n;
        memcpy(out[count++].data, bytes + 34U + tcp, n);
    }
    pcap_close(file);
    return 0U;
}

int main(int argc, char **argv)
{
    if (argc != 2 || remote_test_eal() < 0) {
        return 1;
    }
    struct remote_config cfg;
    remote_config_default(&cfg, rte_get_timer_hz());
    cfg.sessions = 1U;
    struct remote_worker *w = remote_worker_create(&cfg);
    if (w == NULL) {
        return 1;
    }
    struct dp_flow flow;
    dp_flow_init(&flow, 0U, 1U);
    const struct pkt_meta meta = {.key = {.l4_proto = 6U}};
    for (unsigned proto = 0U; proto < REMOTE_COUNT; ++proto) {
        struct packet samples[256];
        const unsigned packets = load_packets(argv[1], proto, samples, RTE_DIM(samples));
        if (packets == 0U) {
            remote_worker_destroy(w);
            (void)rte_eal_cleanup();
            return 1;
        }
        uint64_t elapsed = 0U;
        for (unsigned i = 0U; i < LOOPS; ++i) {
            struct remote_session *s = remote_session_init(w, proto, &flow, &meta);
            if (s == NULL) {
                return 1;
            }
            const uint64_t before = rte_get_timer_cycles();
            for (unsigned j = 0U; j < packets; ++j) {
                const struct packet *p = &samples[j];
                (void)remote_feed(proto, &flow, p->dir, p->data, p->len, 1U);
            }
            elapsed += rte_get_timer_cycles() - before;
            remote_session_free(s, REMOTE_INCOMPLETE, 1U);
        }
        printf("%s: %zu bytes/session, %.2f ns/packet (%u packets)\n",
               remote_registry[proto].parser->name, remote_session_size(),
               1e9 * (double)elapsed / (double)rte_get_timer_hz() / (LOOPS * packets),
               LOOPS * packets);
    }
    remote_worker_destroy(w);
    (void)rte_eal_cleanup();
    return 0;
}
