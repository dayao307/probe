#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_eal.h>
#include <rte_mbuf.h>

#include "decode.h"
#include "filter.h"

static char *read_file(const char *path, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0 || sz > 4 * 1024 * 1024) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = malloc((size_t)sz + 1U);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1U, (size_t)sz, fp);
    fclose(fp);
    if (n != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[n] = '\0';
    *len_out = n;
    return buf;
}

static const char *action_name(uint8_t act)
{
    switch (act) {
    case DP_FILTER_ACT_DETECT:
        return "detect";
    case DP_FILTER_ACT_DROP:
        return "drop";
    case DP_FILTER_ACT_STATS_ONLY:
        return "stats_only";
    case DP_FILTER_ACT_DETECT_STORE:
        return "detect_store";
    default:
        return "unknown";
    }
}

static const char *source_name(uint8_t src)
{
    switch (src) {
    case DP_FILTER_SRC_DEFAULT:
        return "default";
    case DP_FILTER_SRC_ACL:
        return "acl";
    case DP_FILTER_SRC_BPF:
        return "bpf";
    case DP_FILTER_SRC_ELEPHANT:
        return "elephant";
    default:
        return "unknown";
    }
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <pcap> <rules>\n", argv[0]);
        return 2;
    }

    char arg0[] = "probe-filter-pcap";
    char arg1[] = "--no-huge";
    char arg2[] = "--no-pci";
    char arg3[] = "--no-shconf";
    char arg4[] = "--log-level=lib.eal:error";
    char *eal_argv[] = {arg0, arg1, arg2, arg3, arg4};
    if (rte_eal_init(5, eal_argv) < 0) {
        fprintf(stderr, "rte_eal_init failed\n");
        return 1;
    }

    size_t text_len = 0U;
    char *text = read_file(argv[2], &text_len);
    if (text == NULL) {
        fprintf(stderr, "failed to read rules file: %s\n", argv[2]);
        rte_eal_cleanup();
        return 1;
    }

    struct dp_filter_rule acl_buf[256];
    struct dp_filter_bpf_rule bpf_buf[DP_FILTER_MAX_BPF_RULES];
    struct dp_filter_parsed_rules parsed;
    dp_filter_parsed_rules_init(&parsed, acl_buf, 256U, bpf_buf, DP_FILTER_MAX_BPF_RULES);

    char err[160] = {0};
    if (!dp_filter_parse_text(text, text_len, &parsed, err, sizeof(err))) {
        fprintf(stderr, "rule parse error: %s\n", err);
        free(text);
        rte_eal_cleanup();
        return 1;
    }
    free(text);

    struct dp_filter_ruleset_spec spec = {
        .acl_rules = parsed.acl_rules,
        .acl_rule_count = parsed.acl_count,
        .bpf_rules = parsed.bpf_rules,
        .bpf_rule_count = parsed.bpf_count,
        .default_action = parsed.default_action,
        .elephant_bytes_threshold = parsed.elephant_bytes_threshold,
        .socket_id = SOCKET_ID_ANY,
    };
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    if (rs == NULL) {
        fprintf(stderr, "ruleset build error: %s\n", err);
        rte_eal_cleanup();
        return 1;
    }

    struct dp_filter_manager mgr;
    if (!dp_filter_manager_init(&mgr, 1U) ||
        !dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err))) {
        fprintf(stderr, "manager init/swap error: %s\n", err);
        dp_filter_ruleset_destroy(rs);
        rte_eal_cleanup();
        return 1;
    }

    struct dp_filter_worker worker;
    if (!dp_filter_worker_init(&worker, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL)) {
        fprintf(stderr, "worker init error\n");
        dp_filter_manager_destroy(&mgr);
        rte_eal_cleanup();
        return 1;
    }
    struct dp_stage_ctx ctx = {.user_data = &worker};

    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "filter_pcap_pool", 127U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (pool == NULL) {
        fprintf(stderr, "mbuf pool creation failed\n");
        dp_filter_manager_destroy(&mgr);
        rte_eal_cleanup();
        return 1;
    }

    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_t *cap = pcap_open_offline(argv[1], pcap_err);
    if (cap == NULL) {
        fprintf(stderr, "pcap_open_offline failed: %s\n", pcap_err);
        dp_filter_manager_destroy(&mgr);
        rte_eal_cleanup();
        return 1;
    }

    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    int status = 0;
    uint32_t seq = 0U;
    while ((status = pcap_next_ex(cap, &hdr, &data)) == 1) {
        seq++;
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        if (m == NULL) {
            fprintf(stderr, "mbuf alloc failed\n");
            pcap_close(cap);
            dp_filter_manager_destroy(&mgr);
            rte_eal_cleanup();
            return 1;
        }
        if (hdr->caplen > UINT16_MAX || hdr->caplen > rte_pktmbuf_tailroom(m)) {
            rte_pktmbuf_free(m);
            fprintf(stderr, "packet caplen %u exceeds mbuf tailroom\n", hdr->caplen);
            pcap_close(cap);
            dp_filter_manager_destroy(&mgr);
            rte_eal_cleanup();
            return 1;
        }
        void *dst = rte_pktmbuf_append(m, (uint16_t)hdr->caplen);
        if (dst == NULL) {
            rte_pktmbuf_free(m);
            fprintf(stderr, "mbuf append failed\n");
            pcap_close(cap);
            dp_filter_manager_destroy(&mgr);
            rte_eal_cleanup();
            return 1;
        }
        memcpy(dst, data, hdr->caplen);
        struct pkt_meta *meta = pkt_meta_from_mbuf(m);
        pkt_meta_init(meta);
        enum dp_decode_drop dec_rc = dp_decode_packet(m, meta, NULL);
        if (dec_rc != DP_DECODE_OK) {
            printf("{\"seq\":%u,\"decode_drop\":%u,\"action\":\"decode_drop\",\"source\":\"none\","
                   "\"rule_id\":0,\"next\":%u,\"pcap_candidate\":false,\"drop_reason\":%u}\n",
                   seq, (unsigned int)dec_rc, DP_NEXT_DROP, (unsigned int)dec_rc);
            rte_pktmbuf_free(m);
            continue;
        }

        uint8_t next = DP_NEXT_CONTINUE;
        (void)dp_filter_stage.process(&ctx, &m, 1U, &next);
        struct dp_filter_pkt_decision dec;
        dp_filter_meta_get(meta, &dec);
        printf("{\"seq\":%u,\"decode_drop\":0,\"action\":\"%s\",\"source\":\"%s\","
               "\"rule_id\":%u,\"next\":%u,\"pcap_candidate\":%s,\"drop_reason\":%u}\n",
               seq, action_name(dec.action), source_name(dec.match_source), dec.matched_rule_id,
               (unsigned int)next, (meta->flags & PKT_META_F_PCAP_CANDIDATE) ? "true" : "false",
               (unsigned int)meta->drop_reason);
        rte_pktmbuf_free(m);
    }

    pcap_close(cap);
    dp_filter_manager_destroy(&mgr);
    rte_eal_cleanup();
    return status == PCAP_ERROR_BREAK ? 0 : 1;
}
