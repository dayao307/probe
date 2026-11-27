/* libFuzzer：策略文本解析、PCAPNG 块链校验、EPB 编码回读。
 * libFuzzer harness for policy parsing, PCAPNG validation and EPB round trip. */
#include <stdlib.h>
#include <string.h>

#include "dp_pcap.h"
#include "pcap_archive.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t file[DP_PCAPNG_MAX_BLOCK + 512U];
    struct dp_pcap_policy policy;
    struct dp_pcapng_summary summary;
    struct pkt_flow_key key = {0};
    char error[96];
    size_t pos;
    size_t epb;
    uint32_t caplen;

    if (size == 0U) {
        return 0;
    }
    switch (data[0] % 4U) {
    case 0:
        if (dp_pcap_policy_parse((const char *)data + 1, size - 1U, &policy, error,
                                 sizeof(error))) {
            if (!dp_pcap_policy_valid(&policy, DP_PCAP_MAX_PRE_PACKETS)) {
                abort();
            }
            memcpy(&key, data + 1, RTE_MIN(size - 1U, sizeof(key)));
            key.ip_version = (data[0] & 0x80U) != 0U ? 6U : 4U;
            (void)dp_pcap_policy_match(&policy, &key);
        }
        break;
    case 1:
        (void)dp_pcapng_validate(data + 1, size - 1U, &summary);
        break;
    case 2:
        caplen = (uint32_t)RTE_MIN(size - 1U, (size_t)DP_PCAP_MAX_SNAPLEN);
        pos = dp_pcapng_shb(file, sizeof(file), "fuzz");
        pos += dp_pcapng_idb(file + pos, sizeof(file) - pos, DP_PCAP_MAX_SNAPLEN, "fuzz0");
        epb = dp_pcapng_epb(file + pos, sizeof(file) - pos, 0U, (uint64_t)size * 977U, data + 1,
                            caplen, caplen + data[0]);
        if (epb == 0U || !dp_pcapng_validate(file, pos + epb, &summary) || summary.packets != 1U ||
            summary.bytes != caplen) {
            abort();
        }
        break;
    default: {
        struct pcap_index_meta index;
        struct dp_pcap_index_record row;
        struct pcap_shard shard;
        char name[PCAP_SHARD_NAME_SIZE + 16U] = {0};
        memcpy(name, data + 1, RTE_MIN(size - 1U, sizeof(name) - 1U));
        (void)pcap_shard_parse(name, ".pcapng", &shard);
        if (size > DP_PCAP_INDEX_HEADER_SIZE) {
            (void)pcap_index_decode_header(data + 1, size - 1U, &index);
        }
        if (size > DP_PCAP_INDEX_RECORD_SIZE) {
            (void)pcap_index_decode_row(data + 1, (uint64_t)size << 12, 0, &row);
        }
        break;
    }
    }
    return 0;
}
