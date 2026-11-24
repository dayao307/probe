/* T01 MPM 基准：从 Suricata 规则中按规则取最长 content 作为快速模式（近似 MPM fast_pattern），
 * 用 Hyperscan/Vectorscan 块模式逐包扫描 L4 载荷，单线程，报告吞吐。
 * 用法: mpm_bench <rules_dir_or_file_list> <pcap> <max_rules> [repeat] */
#define _GNU_SOURCE
#include <ctype.h>
#include <hs.h>
#include <pcap/pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAXPAT 200000
static char *pats[MAXPAT];
static unsigned flags[MAXPAT], ids[MAXPAT];
static int npat;

static int parse_content(const char *s, unsigned char *out, int max)
{
    int n = 0, hex = 0;
    for (; *s && *s != '"' && n < max; s++) {
        if (*s == '|') {
            hex = !hex;
            continue;
        }
        if (hex) {
            if (isxdigit((unsigned char)s[0]) && isxdigit((unsigned char)s[1])) {
                char b[3] = {s[0], s[1], 0};
                out[n++] = (unsigned char)strtol(b, 0, 16);
                s++;
            }
            continue;
        }
        if (*s == '\\' && s[1])
            s++;
        out[n++] = (unsigned char)*s;
    }
    return n;
}

static void add_rule(const char *line)
{
    unsigned char best[512], cur[512];
    int bl = 0, bnocase = 0;
    const char *p = line;
    while ((p = strstr(p, "content:")) && npat < MAXPAT) {
        p += 8;
        while (*p == ' ')
            p++;
        int neg = 0;
        if (*p == '!') {
            neg = 1;
            p++;
        }
        if (*p != '"')
            continue;
        int l = parse_content(p + 1, cur, sizeof cur);
        const char *semi = strchr(p + 1, ';');
        const char *nx = semi ? strstr(semi, "content:") : NULL;
        const char *nc = semi ? strstr(semi, "nocase") : NULL;
        int nocase = nc && (!nx || nc < nx);
        if (!neg && l > bl) {
            bl = l;
            memcpy(best, cur, l);
            bnocase = nocase;
        }
    }
    if (bl == 0 || npat >= MAXPAT)
        return;
    char *re = malloc(bl * 4 + 1), *q = re;
    for (int i = 0; i < bl; i++)
        q += sprintf(q, "\\x%02x", best[i]);
    pats[npat] = re;
    flags[npat] = HS_FLAG_SINGLEMATCH | (bnocase ? HS_FLAG_CASELESS : 0);
    ids[npat] = npat;
    npat++;
}

static int on_match(unsigned id, unsigned long long f, unsigned long long t, unsigned fl, void *ctx)
{
    (void)id;
    (void)f;
    (void)t;
    (void)fl;
    (*(uint64_t *)ctx)++;
    return 0;
}

struct pkt {
    const unsigned char *d;
    uint32_t len, wire;
};

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <rules-list-file> <pcap> <max_rules> [repeat]\n", argv[0]);
        return 2;
    }
    int maxr = atoi(argv[3]), rep = argc > 4 ? atoi(argv[4]) : 1;
    FILE *lf = fopen(argv[1], "r");
    char path[4096], *line = NULL;
    size_t cap = 0;
    int nrules = 0;
    while (lf && fgets(path, sizeof path, lf) && npat < maxr) {
        path[strcspn(path, "\n")] = 0;
        FILE *rf = fopen(path, "r");
        if (!rf)
            continue;
        while (getline(&line, &cap, rf) > 0 && npat < maxr)
            if (!strncmp(line, "alert", 5)) {
                nrules++;
                add_rule(line);
            }
        fclose(rf);
    }
    hs_database_t *db;
    hs_compile_error_t *ce;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    if (hs_compile_multi((const char *const *)pats, flags, ids, npat, HS_MODE_BLOCK, NULL, &db,
                         &ce) != HS_SUCCESS) {
        fprintf(stderr, "compile: %s (expr %d)\n", ce->message, ce->expression);
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ct = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    size_t dbsz;
    hs_database_size(db, &dbsz);
    hs_scratch_t *scr = NULL;
    hs_alloc_scratch(db, &scr);
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *pc = pcap_open_offline(argv[2], err);
    if (!pc) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    size_t np = 0, capn = 1 << 20;
    struct pkt *pk = malloc(capn * sizeof *pk);
    struct pcap_pkthdr *h;
    const unsigned char *d;
    uint64_t pay = 0, wire = 0;
    while (pcap_next_ex(pc, &h, &d) == 1) {
        if (h->caplen < 34 || d[12] != 0x08 || d[13] != 0)
            continue;
        const unsigned char *ip = d + 14;
        unsigned ihl = (ip[0] & 15) * 4, tot = (ip[2] << 8) | ip[3], off;
        if (ip[9] == 6)
            off = 14 + ihl + ((ip[14 + 12 - 14 + ihl] >> 4) * 4);
        else if (ip[9] == 17)
            off = 14 + ihl + 8;
        else
            continue;
        unsigned end = 14 + tot;
        if (end > h->caplen)
            end = h->caplen;
        wire += h->len;
        if (off >= end)
            continue;
        if (np == capn) {
            capn *= 2;
            pk = realloc(pk, capn * sizeof *pk);
        }
        unsigned char *c = malloc(end - off);
        memcpy(c, d + off, end - off);
        pk[np].d = c;
        pk[np].len = end - off;
        pk[np].wire = h->len;
        pay += end - off;
        np++;
    }
    uint64_t m = 0;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int r = 0; r < rep; r++)
        for (size_t i = 0; i < np; i++)
            hs_scan(db, (const char *)pk[i].d, pk[i].len, 0, scr, on_match, &m);
    clock_gettime(CLOCK_MONOTONIC, &b);
    double st = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    printf("{\"hs\":\"%s\",\"rules_read\":%d,\"patterns\":%d,\"compile_s\":%.2f,\"db_bytes\":%zu,"
           "\"payload_pkts\":%zu,"
           "\"payload_bytes\":%llu,\"wire_bytes\":%llu,\"repeat\":%d,\"scan_s\":%.3f,\"payload_"
           "gbps\":%.2f,\"wire_gbps\":%.2f,\"mpps\":%.2f,\"matches\":%llu}\n",
           hs_version(), nrules, npat, ct, dbsz, np, (unsigned long long)pay,
           (unsigned long long)wire, rep, st, pay * 8.0 * rep / st / 1e9,
           wire * 8.0 * rep / st / 1e9, np * (double)rep / st / 1e6, (unsigned long long)m);
    return 0;
}
