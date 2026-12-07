/* author : devin_ai */
/*
 * T43 IOC 加载时间与内存报告工具（默认支持 1000 万条规模与 --snapshot 端到端校验）。
 * IOC load time, RCU swap, lookup latency and memory report tool.
 */
#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <rte_eal.h>

#include "ioc.h"

static uint64_t now_ns(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint64_t rss_kib(void)
{
    unsigned long long size = 0ULL;
    unsigned long long resident = 0ULL;
    FILE *fp = fopen("/proc/self/statm", "r");
    long page = sysconf(_SC_PAGESIZE);

    if (fp == NULL) {
        return 0U;
    }
    if (fscanf(fp, "%llu %llu", &size, &resident) != 2) {
        resident = 0ULL;
    }
    (void)fclose(fp);
    return (uint64_t)resident * (uint64_t)(page > 0 ? page : 4096) / 1024U;
}

static uint64_t peak_rss_kib(void)
{
    struct rusage ru;

    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0U;
    }
    return (uint64_t)ru.ru_maxrss;
}

static int init_eal(char *prog, uint32_t mem_mb)
{
    const int cpu = sched_getcpu();
    if (cpu < 0) {
        return -1;
    }
    char cores[32];
    char mem[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    (void)snprintf(mem, sizeof(mem), "%" PRIu32, mem_mb);
    char *args[] = {prog, "--lcores", cores,         "--no-huge",      "-m",
                    mem,  "--no-pci", "--no-shconf", "--no-telemetry", "--log-level=3",
                    NULL};
    return rte_eal_init((int)(RTE_DIM(args) - 1U), args);
}

static void fill_hex(uint8_t *out, uint32_t hex_len, uint64_t seed)
{
    static const char hex[] = "0123456789abcdef";
    uint64_t x = seed ^ UINT64_C(0x9e3779b97f4a7c15);
    for (uint32_t i = 0U; i < hex_len; i++) {
        if ((i & 15U) == 0U) {
            x ^= x >> 12U;
            x ^= x << 25U;
            x ^= x >> 27U;
            x *= UINT64_C(0x2545f4914f6cdd1d);
        }
        out[i] = (uint8_t)hex[(x >> ((i & 15U) * 4U)) & 0xfU];
    }
}

static int run_snapshot_mode(const char *path)
{
    struct ioc_manager mgr;
    if (!ioc_manager_init(&mgr, 4U)) {
        fprintf(stderr, "ioc-report: failed to init rcu manager\n");
        return 1;
    }
    struct ioc_load_stats lstats;
    const int rc = ioc_manager_reload_file(&mgr, path, SOCKET_ID_ANY, &lstats);
    if (rc != 0) {
        fprintf(stderr, "ioc-report: reload %s failed: %d\n", path, rc);
        ioc_manager_destroy(&mgr);
        return 1;
    }

    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    const struct ioc_table *table = ioc_manager_acquire(&mgr, &reader, 0U);
    struct ioc_table_stats tstats;
    ioc_table_get_stats(table, &tstats);
    ioc_manager_release(&mgr, &reader);

    printf("mode=snapshot file=%s records=%" PRIu32 " loaded=%" PRIu32 " rejected=%" PRIu32
           " ipv4=%" PRIu32 " ipv6=%" PRIu32 " text=%" PRIu32 " load_ms=%.3f table_mib=%.2f\n",
           path, lstats.record_count, lstats.loaded, lstats.rejected, tstats.ipv4_rules,
           tstats.ipv6_rules, tstats.text_rules, (double)lstats.load_ns / 1e6,
           (double)tstats.memory_bytes / (1024.0 * 1024.0));

    ioc_manager_destroy(&mgr);
    return 0;
}

int main(int argc, char **argv)
{
    uint32_t total_count = 10000000U;
    uint32_t eal_mem_mb = 2048U;
    double max_seconds = 0.0;
    uint64_t max_rss_mb = 0U;
    const char *snapshot_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            total_count = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--eal-mem-mb") == 0 && i + 1 < argc) {
            eal_mem_mb = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-seconds") == 0 && i + 1 < argc) {
            max_seconds = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--max-rss-mb") == 0 && i + 1 < argc) {
            max_rss_mb = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--snapshot") == 0 && i + 1 < argc) {
            snapshot_path = argv[++i];
        } else {
            fprintf(stderr,
                    "usage: %s [--count N] [--eal-mem-mb M] [--max-seconds S] [--max-rss-mb M] "
                    "[--snapshot PATH]\n",
                    argv[0]);
            return 2;
        }
    }

    if (snapshot_path != NULL && eal_mem_mb == 2048U) {
        eal_mem_mb = 256U;
    } else if (total_count < 1000000U && eal_mem_mb == 2048U) {
        eal_mem_mb = 512U;
    }

    if (init_eal(argv[0], eal_mem_mb) < 0) {
        fprintf(stderr, "ioc-report: EAL init failed (mem=%u MB)\n", eal_mem_mb);
        return 1;
    }

    if (snapshot_path != NULL) {
        const int rc = run_snapshot_mode(snapshot_path);
        (void)rte_eal_cleanup();
        return rc;
    }

    if (total_count < 100U || total_count > IOC_ID_MAX) {
        fprintf(stderr, "ioc-report: --count must be 100..%u\n", IOC_ID_MAX);
        (void)rte_eal_cleanup();
        return 2;
    }

    /* 混合分布：IPv4/IPv6 CIDR + 域名/后缀 + URL + 文件摘要 + JA3/证书指纹。 */
    const uint32_t n_ipv4 = total_count >= 1000000U ? 50000U : (total_count / 20U);
    const uint32_t n_ipv6 = total_count >= 1000000U ? 50000U : (total_count / 20U);
    const uint32_t n_text = total_count - n_ipv4 - n_ipv6;
    const uint32_t n_domain = (n_text * 35U) / 100U;
    const uint32_t n_suffix = (n_text * 10U) / 100U;
    const uint32_t n_url = (n_text * 20U) / 100U;
    const uint32_t n_md5 = (n_text * 15U) / 100U;
    const uint32_t n_sha256 = (n_text * 10U) / 100U;
    const uint32_t n_ja3 = n_text - n_domain - n_suffix - n_url - n_md5 - n_sha256;

    /* 精确估算键区上限（每条记录含 3 B 头 + 规范键长度）。 */
    const uint64_t est_bytes = (uint64_t)n_domain * 28ULL + (uint64_t)n_suffix * 26ULL +
                               (uint64_t)n_url * 42ULL + (uint64_t)n_md5 * 20ULL +
                               (uint64_t)n_sha256 * 36ULL + (uint64_t)n_ja3 * 20ULL +
                               (16ULL * 1024ULL * 1024ULL);

    const struct ioc_limits limits = {
        .ipv4_rules = n_ipv4,
        .ipv4_tbl8 = n_ipv4 > 1024U ? 4096U : 256U,
        .ipv6_rules = n_ipv6,
        .ipv6_tbl8 = n_ipv6 * 4U > (1U << 21) ? (1U << 21) : (n_ipv6 * 4U + 64U),
        .text_rules = n_text,
        .text_bytes = est_bytes > UINT32_MAX ? UINT32_MAX : (uint32_t)est_bytes,
    };

    const uint64_t rss_before = rss_kib();
    const uint64_t t_start = now_ns();

    struct ioc_table *table = ioc_create(&limits, SOCKET_ID_ANY);
    if (table == NULL) {
        fprintf(stderr, "ioc-report: ioc_create failed\n");
        (void)rte_eal_cleanup();
        return 1;
    }
    const uint64_t t_alloc = now_ns() - t_start;

    uint32_t next_id = 1U;
    uint32_t added = 0U;

    /* 1. IPv4 /24 前缀（跨不同 /24，避免 tbl8 爆炸并测试 LPM 查找）。 */
    for (uint32_t i = 0U; i < n_ipv4; i++) {
        uint8_t ip4[4] = {
            (uint8_t)(10U + ((i >> 16U) & 0x3fU)),
            (uint8_t)((i >> 8U) & 0xffU),
            (uint8_t)(i & 0xffU),
            0U,
        };
        struct ioc_key key = {.data = ip4, .length = 4U, .kind = IOC_IPV4};
        if (ioc_add(table, &key, 24U, next_id++) == 0) {
            added++;
        }
    }

    /* 2. IPv6 /48 前缀。 */
    for (uint32_t i = 0U; i < n_ipv6; i++) {
        uint8_t ip6[16] = {
            0x20U, 0x01U, 0x0dU, 0xb8U, (uint8_t)((i >> 8U) & 0xffU), (uint8_t)(i & 0xffU)};
        struct ioc_key key = {.data = ip6, .length = 16U, .kind = IOC_IPV6};
        if (ioc_add(table, &key, 48U, next_id++) == 0) {
            added++;
        }
    }

    uint8_t buf[96];

    /* 3. 精确域名。 */
    for (uint32_t i = 0U; i < n_domain; i++) {
        const int n = snprintf((char *)buf, sizeof(buf), "h%08" PRIx32 ".d.example.test", i);
        struct ioc_key key = {.data = buf, .length = (uint32_t)n, .kind = IOC_DOMAIN};
        if (ioc_add(table, &key, 0U, next_id++) == 0) {
            added++;
        }
    }

    /* 4. 域名后缀。 */
    for (uint32_t i = 0U; i < n_suffix; i++) {
        const int n = snprintf((char *)buf, sizeof(buf), "s%08" PRIx32 ".evil.test", i);
        struct ioc_key key = {.data = buf, .length = (uint32_t)n, .kind = IOC_DOMAIN_SUFFIX};
        if (ioc_add(table, &key, 0U, next_id++) == 0) {
            added++;
        }
    }

    /* 5. URL。 */
    for (uint32_t i = 0U; i < n_url; i++) {
        const int n = snprintf((char *)buf, sizeof(buf), "http://u%08" PRIx32 ".test/p/%u", i,
                               (unsigned int)(i & 0xffU));
        struct ioc_key key = {.data = buf, .length = (uint32_t)n, .kind = IOC_URL};
        if (ioc_add(table, &key, 0U, next_id++) == 0) {
            added++;
        }
    }

    /* 6. 文件 MD5。 */
    for (uint32_t i = 0U; i < n_md5; i++) {
        fill_hex(buf, 32U, (uint64_t)i + 1ULL);
        struct ioc_key key = {.data = buf, .length = 32U, .kind = IOC_FILE_MD5};
        if (ioc_add(table, &key, 0U, next_id++) == 0) {
            added++;
        }
    }

    /* 7. 文件 SHA256。 */
    for (uint32_t i = 0U; i < n_sha256; i++) {
        fill_hex(buf, 64U, (uint64_t)i + UINT64_C(0x100000000));
        struct ioc_key key = {.data = buf, .length = 64U, .kind = IOC_FILE_SHA256};
        if (ioc_add(table, &key, 0U, next_id++) == 0) {
            added++;
        }
    }

    /* 8. TLS JA3。 */
    for (uint32_t i = 0U; i < n_ja3; i++) {
        fill_hex(buf, 32U, (uint64_t)i + UINT64_C(0x200000000));
        struct ioc_key key = {.data = buf, .length = 32U, .kind = IOC_TLS_JA3};
        if (ioc_add(table, &key, 0U, next_id++) == 0) {
            added++;
        }
    }

    ioc_seal(table);
    const uint64_t t_build = now_ns() - t_start;
    const uint64_t rss_after = rss_kib();
    const uint64_t rss_peak = peak_rss_kib();

    struct ioc_table_stats tstats;
    ioc_table_get_stats(table, &tstats);

    /* 整表 RCU 发布耗时测试。 */
    struct ioc_manager mgr;
    if (!ioc_manager_init(&mgr, 4U)) {
        fprintf(stderr, "ioc-report: manager init failed\n");
        ioc_destroy(table);
        (void)rte_eal_cleanup();
        return 1;
    }
    const uint64_t t_swap0 = now_ns();
    uint64_t gen = 0U;
    if (ioc_manager_publish(&mgr, table, &gen) != 0) {
        fprintf(stderr, "ioc-report: publish failed\n");
        ioc_destroy(table);
        ioc_manager_destroy(&mgr);
        (void)rte_eal_cleanup();
        return 1;
    }
    const uint64_t t_swap = now_ns() - t_swap0;

    /* 抽样验证命中与热路径查找延迟（10 万次混合查询）。 */
    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    const struct ioc_table *active = ioc_manager_acquire(&mgr, &reader, 0U);
    uint8_t sample_ip4[4] = {10U, 0U, 0U, 42U};
    struct ioc_key k_ip4 = {.data = sample_ip4, .length = 4U, .kind = IOC_IPV4};
    const uint8_t sample_dom[] = "h00000000.d.example.test";
    struct ioc_key k_dom = {
        .data = sample_dom, .length = sizeof(sample_dom) - 1U, .kind = IOC_DOMAIN};
    const uint8_t sample_suf[] = "sub.s00000000.evil.test";
    struct ioc_key k_suf = {
        .data = sample_suf, .length = sizeof(sample_suf) - 1U, .kind = IOC_DOMAIN};
    const uint8_t sample_url[] = "http://u00000000.test/p/0";
    struct ioc_key k_url = {.data = sample_url, .length = sizeof(sample_url) - 1U, .kind = IOC_URL};

    const uint32_t hit_ip4 = ioc_match(active, &k_ip4, NULL);
    const uint32_t hit_dom = ioc_match(active, &k_dom, NULL);
    const uint32_t hit_suf = ioc_match(active, &k_suf, NULL);
    const uint32_t hit_url = ioc_match(active, &k_url, NULL);

    const uint32_t lookups = 100000U;
    uint64_t checksum = 0U;
    const uint64_t t_lu0 = now_ns();
    for (uint32_t i = 0U; i < lookups; i++) {
        checksum += ioc_match(active, &k_ip4, NULL);
        checksum += ioc_match(active, &k_dom, NULL);
        checksum += ioc_match(active, &k_suf, NULL);
        checksum += ioc_match(active, &k_url, NULL);
    }
    const uint64_t t_lu = now_ns() - t_lu0;
    ioc_manager_release(&mgr, &reader);

    const double build_sec = (double)t_build / 1e9;
    const double peak_mib = (double)rss_peak / 1024.0;
    const double table_mib = (double)tstats.memory_bytes / (1024.0 * 1024.0);
    const double lookup_ns = (double)t_lu / (double)(lookups * 4U);

    printf("IOC Scale Report\n");
    printf("  target_entries : %" PRIu32 "\n", total_count);
    printf("  loaded_entries : %" PRIu32 " (ipv4=%" PRIu32 ", ipv6=%" PRIu32 ", text=%" PRIu32
           ", rejected=%" PRIu64 ")\n",
           added, tstats.ipv4_rules, tstats.ipv6_rules, tstats.text_rules, tstats.rejected);
    printf("  alloc_ms       : %.2f\n", (double)t_alloc / 1e6);
    printf("  total_build_s  : %.3f (%.0f entries/s)\n", build_sec,
           build_sec > 0.0 ? (double)added / build_sec : 0.0);
    printf("  rcu_swap_ns    : %" PRIu64 " (gen=%" PRIu64 ")\n", t_swap, gen);
    printf("  lookup_ns_op   : %.2f (hits=%u/%u/%u/%u checksum=%" PRIu64 ")\n", lookup_ns, hit_ip4,
           hit_dom, hit_suf, hit_url, checksum);
    printf("  table_mem_mib  : %.2f (arena_mib=%.2f)\n", table_mib,
           (double)tstats.text_bytes / (1024.0 * 1024.0));
    printf("  rss_before_mib : %.2f\n", (double)rss_before / 1024.0);
    printf("  rss_after_mib  : %.2f\n", (double)rss_after / 1024.0);
    printf("  peak_rss_mib   : %.2f\n", peak_mib);

    int exit_code = 0;
    if (hit_ip4 == 0U || hit_dom == 0U || hit_suf == 0U || hit_url == 0U || added != total_count) {
        fprintf(stderr, "ioc-report: verification failed (added=%u/%u hits=%u/%u/%u/%u)\n", added,
                total_count, hit_ip4, hit_dom, hit_suf, hit_url);
        exit_code = 1;
    }
    if (max_seconds > 0.0 && build_sec > max_seconds) {
        fprintf(stderr, "ioc-report: build time %.3fs exceeded limit %.3fs\n", build_sec,
                max_seconds);
        exit_code = 1;
    }
    if (max_rss_mb > 0U && peak_mib > (double)max_rss_mb) {
        fprintf(stderr, "ioc-report: peak RSS %.2f MiB exceeded limit %" PRIu64 " MiB\n", peak_mib,
                max_rss_mb);
        exit_code = 1;
    }

    ioc_manager_destroy(&mgr);
    (void)rte_eal_cleanup();
    return exit_code;
}
