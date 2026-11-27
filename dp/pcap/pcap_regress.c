/* T26 回归工具：PCAP → 桩解码/会话/检测 → dp_pcap_stage（RTC 或 pipeline）→ 写盘线程 →
 * 读回 PCAPNG 与索引，按 JSONL 输出每个已存报文。
 * Regression tool: stub decode/flow/detect, run dp_pcap_stage in RTC or pipeline mode, write
 * shards, then read them back with libpcap and print one JSON line per stored packet. */
#include <arpa/inet.h>
#include <dirent.h>
#include <pthread.h>
#include <stdlib.h>

#include <pcap/pcap.h>

#include "test_pcap_support.h"

#define TOOL_FLOWS 64U
#define TOOL_PACKETS 4096U
#define TOOL_SHARDS 64U

static struct dp_flow flows[TOOL_FLOWS] __rte_cache_aligned;
static struct pkt_flow_key flow_keys[TOOL_FLOWS];
static uint32_t flow_count;

/* 桩解码：以太网 + IPv4/IPv6 + TCP/UDP 端口。 / Stub decoder. */
static bool stub_decode(const uint8_t *frame, uint32_t length, struct pkt_meta *meta)
{
    uint16_t type;
    uint32_t l4 = 0U;

    if (length < 14U) {
        return false;
    }
    type = (uint16_t)((frame[12] << 8) | frame[13]);
    if (type == 0x0800U && length >= 34U) {
        uint32_t ihl = (uint32_t)(frame[14] & 0x0FU) * 4U;

        meta->key.ip_version = 4U;
        meta->key.l4_proto = frame[23];
        memcpy(&meta->key.address.ipv4.src, frame + 26, 4U);
        memcpy(&meta->key.address.ipv4.dst, frame + 30, 4U);
        l4 = 14U + ihl;
    } else if (type == 0x86DDU && length >= 54U) {
        meta->key.ip_version = 6U;
        meta->key.l4_proto = frame[20];
        memcpy(meta->key.address.ipv6.src, frame + 22, 16U);
        memcpy(meta->key.address.ipv6.dst, frame + 38, 16U);
        l4 = 54U;
    } else {
        return false;
    }
    if ((meta->key.l4_proto == 6U || meta->key.l4_proto == 17U) && l4 + 4U <= length) {
        memcpy(&meta->key.src_port, frame + l4, 2U);
        memcpy(&meta->key.dst_port, frame + l4 + 2U, 2U);
    }
    return true;
}

/* 桩会话表：线性查找（样本流数很少）。 / Stub flow table with linear search. */
static struct dp_flow *stub_flow(const struct pkt_meta *meta, uint64_t tsc)
{
    for (uint32_t i = 0U; i < flow_count; i++) {
        if (memcmp(&flow_keys[i], &meta->key, sizeof(meta->key)) == 0) {
            uint64_t packets = 0U;

            for (unsigned int b = 0U; b < 6U; b++) {
                packets |= (uint64_t)flows[i].cl0.packets[0][b] << (8U * b);
            }
            pcap_test_store48(flows[i].cl0.packets[0], packets + 1U);
            flows[i].cl0.last_tsc = tsc;
            return &flows[i];
        }
    }
    if (flow_count >= TOOL_FLOWS) {
        return NULL;
    }
    struct dp_flow *flow = &flows[flow_count];

    flow_keys[flow_count] = meta->key;
    flow->cl0.first_tsc = tsc;
    flow->cl0.last_tsc = tsc;
    flow->cl0.session_id = flow_count + 1U;
    pcap_test_store48(flow->cl0.packets[0], 1U);
    flow_count++;
    return flow;
}

/* 桩检测：载荷含 ATTACK 置告警，含 IOC 置 IOC。 / Stub detect. */
static void stub_detect(struct pkt_meta *meta, const uint8_t *frame, uint32_t length)
{
    if (meta->flow == NULL) {
        return;
    }
    if (memmem(frame, length, "ATTACK", 6U) != NULL) {
        meta->flow->cl3.pcap_policy_flags |= DP_PCAP_FLOW_ALERT;
        meta->flags |= PKT_META_F_PCAP_CANDIDATE;
    }
    if (memmem(frame, length, "IOC", 3U) != NULL) {
        meta->flow->cl3.pcap_policy_flags |= DP_PCAP_FLOW_IOC;
        meta->flags |= PKT_META_F_PCAP_CANDIDATE;
    }
}

struct back_stage {
    struct rte_ring *handoff;
    struct dp_stage_ctx ctx;
    _Atomic bool done;
};

static void run_stage_and_free(struct dp_stage_ctx *ctx, struct rte_mbuf **burst, uint16_t n)
{
    uint8_t next[DP_MAX_BURST];

    (void)dp_pcap_stage.process(ctx, burst, n, next);
    rte_pktmbuf_free_bulk(burst, n);
}

static void *back_main(void *arg)
{
    struct back_stage *back = arg;

    for (uint64_t spins = 0U; spins < UINT64_C(4000000000); spins++) {
        struct rte_mbuf *burst[DP_MAX_BURST];
        bool finished = atomic_load_explicit(&back->done, memory_order_acquire);
        unsigned int n =
            rte_ring_sc_dequeue_burst(back->handoff, (void **)burst, DP_MAX_BURST, NULL);

        if (n > 0U) {
            run_stage_and_free(&back->ctx, burst, (uint16_t)n);
        } else if (finished) {
            break;
        }
    }
    return NULL;
}

static int compare_names(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static const char *reason_name(uint8_t reason)
{
    static const char *const names[DP_PCAP_REASON_COUNT] = {
        "none", "first_n", "alert", "ioc", "session", "rule", "pre_trigger"};

    return reason < DP_PCAP_REASON_COUNT ? names[reason] : "unknown";
}

static void format_addr(const struct dp_pcap_index_record *record, const uint8_t *addr, char *out,
                        size_t size)
{
    if (record->ip_version == 4U) {
        (void)inet_ntop(AF_INET, addr, out, (socklen_t)size);
    } else if (record->ip_version == 6U) {
        (void)inet_ntop(AF_INET6, addr, out, (socklen_t)size);
    } else {
        (void)snprintf(out, size, "-");
    }
}

/* 读回一个分片并输出 JSONL；与索引逐条核对。 / Read back one shard and cross-check its index. */
static bool dump_shard(const char *path)
{
    static uint8_t data[8U << 20];
    char errbuf[PCAP_ERRBUF_SIZE];
    char index_path[600];
    FILE *f = fopen(path, "rb");
    struct dp_pcapng_summary summary;
    struct pcap_pkthdr *header;
    const u_char *bytes;
    pcap_t *handle;
    FILE *index;
    size_t length;
    bool ok = true;

    if (f == NULL) {
        return false;
    }
    length = fread(data, 1U, sizeof(data), f);
    (void)fclose(f);
    if (!dp_pcapng_validate(data, length, &summary)) {
        fprintf(stderr, "PCAPNG 校验失败: %s\n", path);
        return false;
    }
    (void)snprintf(index_path, sizeof(index_path), "%.*s.idx", (int)(strlen(path) - 7U), path);
    index = fopen(index_path, "rb");
    handle = pcap_open_offline_with_tstamp_precision(path, PCAP_TSTAMP_PRECISION_NANO, errbuf);
    if (index == NULL || handle == NULL || fseek(index, DP_PCAP_INDEX_HEADER_SIZE, SEEK_SET) != 0) {
        fprintf(stderr, "打开失败: %s %s\n", path, errbuf);
        ok = false;
    }
    for (uint64_t i = 0U; ok && i < summary.packets; i++) {
        struct dp_pcap_index_record record;
        char src[INET6_ADDRSTRLEN];
        char dst[INET6_ADDRSTRLEN];
        uint64_t ts;

        if (pcap_next_ex(handle, &header, &bytes) != 1 ||
            fread(&record, sizeof(record), 1U, index) != 1U) {
            ok = false;
            break;
        }
        ts = (uint64_t)header->ts.tv_sec * 1000000000U + (uint64_t)header->ts.tv_usec;
        if (ts != record.ts_ns || header->caplen != record.caplen ||
            header->len != record.orig_len) {
            fprintf(stderr, "索引与报文不一致: %s #%llu\n", path, (unsigned long long)i);
            ok = false;
            break;
        }
        format_addr(&record, record.src, src, sizeof(src));
        format_addr(&record, record.dst, dst, sizeof(dst));
        printf("{\"ts_ns\":%llu,\"reason\":\"%s\",\"session\":%llu,\"proto\":%u,\"src\":\"%s\","
               "\"sport\":%u,\"dst\":\"%s\",\"dport\":%u,\"len\":%u,\"caplen\":%u}\n",
               (unsigned long long)record.ts_ns, reason_name(record.reason),
               (unsigned long long)record.session_id, record.l4_proto, src, record.src_port, dst,
               record.dst_port, record.orig_len, record.caplen);
    }
    if (handle != NULL) {
        pcap_close(handle);
    }
    if (index != NULL) {
        (void)fclose(index);
    }
    return ok;
}

static bool dump_dir(const char *dir)
{
    static char names[TOOL_SHARDS][512];
    unsigned int count = 0U;
    DIR *d = opendir(dir);
    struct dirent *entry;

    if (d == NULL) {
        return false;
    }
    while ((entry = readdir(d)) != NULL && count < TOOL_SHARDS) {
        size_t len = strlen(entry->d_name);

        if (len > 7U && strcmp(entry->d_name + len - 7U, ".pcapng") == 0) {
            (void)snprintf(names[count++], sizeof(names[0]), "%s/%s", dir, entry->d_name);
        }
    }
    (void)closedir(d);
    qsort(names, count, sizeof(names[0]), compare_names);
    for (unsigned int i = 0U; i < count; i++) {
        if (!dump_shard(names[i])) {
            return false;
        }
    }
    return count > 0U;
}

static bool load_policy(const char *path, struct dp_pcap_policy *policy)
{
    static char text[16384];
    char error[128];
    FILE *f = fopen(path, "rb");
    size_t length;

    if (f == NULL) {
        return false;
    }
    length = fread(text, 1U, sizeof(text), f);
    (void)fclose(f);
    if (!dp_pcap_policy_parse(text, length, policy, error, sizeof(error))) {
        fprintf(stderr, "策略解析失败：%s\n", error);
        return false;
    }
    return true;
}

static uint32_t load_packets(const char *path, struct rte_mempool *pool, struct rte_mbuf **out)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle =
        pcap_open_offline_with_tstamp_precision(path, PCAP_TSTAMP_PRECISION_NANO, errbuf);
    struct pcap_pkthdr *header;
    const u_char *bytes;
    uint32_t count = 0U;

    if (handle == NULL) {
        return 0U;
    }
    while (count < TOOL_PACKETS && pcap_next_ex(handle, &header, &bytes) == 1) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        struct pkt_meta *meta;
        char *data;

        if (m == NULL || header->caplen > rte_pktmbuf_tailroom(m) ||
            (data = rte_pktmbuf_append(m, (uint16_t)header->caplen)) == NULL) {
            rte_pktmbuf_free(m);
            break;
        }
        memcpy(data, bytes, header->caplen);
        meta = rte_mbuf_to_priv(m);
        memset(meta, 0, sizeof(*meta));
        meta->timestamp_tsc =
            (uint64_t)header->ts.tv_sec * 1000000000U + (uint64_t)header->ts.tv_usec;
        out[count++] = m;
    }
    pcap_close(handle);
    return count;
}

/* 前段（桩解码/会话/检测）：每批执行，与 RTC/pipeline 共用。 / Front stages per burst. */
static void front_stages(struct rte_mbuf **burst, uint16_t n)
{
    for (uint16_t i = 0U; i < n; i++) {
        struct pkt_meta *meta = rte_mbuf_to_priv(burst[i]);
        const uint8_t *frame = rte_pktmbuf_mtod(burst[i], const uint8_t *);
        uint32_t length = rte_pktmbuf_data_len(burst[i]);

        if (stub_decode(frame, length, meta)) {
            meta->flow = stub_flow(meta, meta->timestamp_tsc);
        }
        stub_detect(meta, frame, length);
    }
}

int main(int argc, char **argv)
{
    static struct rte_mbuf *packets[TOOL_PACKETS];
    static struct dp_pcap_worker worker;
    static struct dp_pcap_writer writer;
    struct dp_pcap_policy policy;
    struct dp_pcap_policy_store store;
    struct dp_pcap_writer_params wparams;
    struct dp_pcap_worker_params params = {.sessions = 1024U,
                                           .pre_capacity = DP_PCAP_MAX_PRE_PACKETS,
                                           .held_budget = 4096U,
                                           .idle_tsc = UINT64_MAX,
                                           .sweep_budget = 64U,
                                           .socket_id = SOCKET_ID_ANY};
    struct back_stage back = {0};
    struct rte_mempool *pool;
    pthread_t thread;
    uint32_t count;
    bool pipeline;
    int rc = 0;

    if (argc != 5 || (strcmp(argv[4], "rtc") != 0 && strcmp(argv[4], "pipeline") != 0)) {
        fprintf(stderr, "用法: %s <in.pcap> <policy> <outdir> rtc|pipeline\n", argv[0]);
        return 2;
    }
    pipeline = strcmp(argv[4], "pipeline") == 0;
    if (pcap_test_eal("probe-pcap-store", "256") < 0 || !load_policy(argv[2], &policy) ||
        (pool = pcap_test_pool("pcap_tool_pool", 8191U)) == NULL) {
        return 1;
    }
    dp_pcap_policy_store_init(&store, &policy);
    dp_pcap_writer_params_default(&wparams);
    wparams.directory = argv[3];
    wparams.ring_size = 8192U;
    if (!dp_pcap_writer_init(&writer, &wparams, 1U, SOCKET_ID_ANY) ||
        !dp_pcap_worker_init(&worker, "pcap_tool", &params, &store,
                             dp_pcap_writer_ring(&writer, 0U)) ||
        !dp_pcap_writer_start(&writer)) {
        fprintf(stderr, "初始化失败\n");
        return 1;
    }
    count = load_packets(argv[1], pool, packets);
    back.ctx.user_data = &worker;
    if (pipeline) {
        back.handoff =
            rte_ring_create("pcap_handoff", 8192U, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
        atomic_init(&back.done, false);
        if (back.handoff == NULL || pthread_create(&thread, NULL, back_main, &back) != 0) {
            return 1;
        }
    }
    for (uint32_t pos = 0U; pos < count; pos += DP_MAX_BURST) {
        uint16_t n = (uint16_t)RTE_MIN(count - pos, DP_MAX_BURST);

        front_stages(&packets[pos], n);
        if (pipeline) {
            /* 环容量大于样本总数，入队不会失败。 / Ring larger than the fixture. */
            if (rte_ring_sp_enqueue_burst(back.handoff, (void **)&packets[pos], n, NULL) != n) {
                rc = 1;
            }
        } else {
            run_stage_and_free(&back.ctx, &packets[pos], n);
        }
    }
    if (pipeline) {
        atomic_store_explicit(&back.done, true, memory_order_release);
        (void)pthread_join(thread, NULL);
        rte_ring_free(back.handoff);
    }
    dp_pcap_worker_destroy(&worker);
    dp_pcap_writer_stop(&writer);
    {
        struct dp_pcap_writer_stats stats;

        dp_pcap_writer_stats_read(&writer, &stats);
        fprintf(stderr, "输入 %u 包，写入 %llu 包，环满丢弃 %llu，O_DIRECT 回退 %llu\n", count,
                (unsigned long long)stats.packets, (unsigned long long)worker.stats.ring_full_drop,
                (unsigned long long)stats.direct_fallback);
        if (worker.stats.ring_full_drop != 0U || stats.write_errors != 0U) {
            rc = 1;
        }
    }
    dp_pcap_writer_destroy(&writer);
    if (!dump_dir(argv[3])) {
        rc = 1;
    }
    return rc;
}
