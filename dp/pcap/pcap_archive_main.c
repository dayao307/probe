#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>

#include "pcap_archive.h"

#define NS_PER_SEC UINT64_C(1000000000)
#define DEFAULT_HOT_BYTES (UINT64_C(150) << 30)

static volatile sig_atomic_t stopping;

static void stop_archive(int sig)
{
    (void)sig;
    stopping = 1;
}

static bool number(const char *text, uint64_t min, uint64_t max, uint64_t *out)
{
    char *end;
    if (text[0] < '0' || text[0] > '9') {
        return false;
    }
    errno = 0;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || *end != '\0' || value < min || value > max) {
        return false;
    }
    *out = (uint64_t)value;
    return true;
}

static bool parse_reasons(const char *text, uint32_t *mask)
{
    static const char *const names[] = {"",        "first_n", "alert",      "ioc",
                                        "session", "rule",    "pre_trigger"};
    _Static_assert(sizeof(names) / sizeof(names[0]) == DP_PCAP_REASON_COUNT, "missing reason");
    if (strcmp(text, "all") == 0) {
        *mask = (1U << DP_PCAP_REASON_COUNT) - 2U;
        return true;
    }
    *mask = 0;
    if (strcmp(text, "none") == 0) {
        return true;
    }
    for (;;) {
        size_t len = strcspn(text, ",");
        unsigned i;
        for (i = DP_PCAP_REASON_FIRST_N; i < DP_PCAP_REASON_COUNT; ++i) {
            if (strlen(names[i]) == len && strncmp(names[i], text, len) == 0) {
                break;
            }
        }
        if (i == DP_PCAP_REASON_COUNT) {
            return false;
        }
        *mask |= 1U << i;
        if (text[len] == '\0') {
            return true;
        }
        text += len + 1;
    }
}

static void usage(FILE *out)
{
    fputs("Usage: probe-pcap-archive --hot DIR --store ID --clickhouse URL [options]\n"
          "  --hot-bytes N            Capacity of closed hot shards (default 150 GiB)\n"
          "  --warm DIR --warm-bytes N  Network volume and capacity\n"
          "  --warm-after-seconds N   Minimum shard age at migration (default 0)\n"
          "  --warm-reasons LIST      alert,ioc,pre_trigger (default), first_n, session,\n"
          "                           rule, all, or none\n"
          "  --poll-seconds N         Scan interval (default 1)\n"
          "  --once                   Run a single pass and report failures via exit status\n"
          "ClickHouse credentials: PCAP_CH_USER and PCAP_CH_PASSWORD.\n",
          out);
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"hot", required_argument, NULL, 'h'},
        {"store", required_argument, NULL, 's'},
        {"clickhouse", required_argument, NULL, 'c'},
        {"hot-bytes", required_argument, NULL, 'H'},
        {"warm", required_argument, NULL, 'w'},
        {"warm-bytes", required_argument, NULL, 'W'},
        {"warm-after-seconds", required_argument, NULL, 'a'},
        {"warm-reasons", required_argument, NULL, 'r'},
        {"poll-seconds", required_argument, NULL, 'p'},
        {"once", no_argument, NULL, '1'},
        {"help", no_argument, NULL, 'u'},
        {0},
    };
    struct pcap_archive archive = {
        .hot_limit = DEFAULT_HOT_BYTES,
        .warm_reasons = (1U << DP_PCAP_REASON_ALERT) | (1U << DP_PCAP_REASON_IOC) |
                        (1U << DP_PCAP_REASON_PRE_TRIGGER),
    };
    const char *hot = NULL, *endpoint = NULL;
    uint64_t interval = 1, warm_age = 0;
    bool once = false;
    int opt;
    while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
        bool valid = true;
        switch (opt) {
        case 'h':
            hot = optarg;
            break;
        case 's':
            archive.store = optarg;
            break;
        case 'c':
            endpoint = optarg;
            break;
        case 'H':
            valid = number(optarg, 1, UINT64_MAX, &archive.hot_limit);
            break;
        case 'w':
            archive.warm_path = optarg;
            break;
        case 'W':
            valid = number(optarg, 1, UINT64_MAX, &archive.warm_limit);
            break;
        case 'a':
            valid = number(optarg, 0, UINT64_MAX / NS_PER_SEC, &warm_age);
            break;
        case 'r':
            valid = parse_reasons(optarg, &archive.warm_reasons);
            break;
        case 'p':
            valid = number(optarg, 1, 3600, &interval);
            break;
        case '1':
            once = true;
            break;
        case 'u':
            usage(stdout);
            return EXIT_SUCCESS;
        default:
            valid = false;
            break;
        }
        if (!valid) {
            usage(stderr);
            return EXIT_FAILURE;
        }
    }
    if (optind != argc || hot == NULL || archive.store == NULL ||
        !pcap_store_id_valid(archive.store) || endpoint == NULL || strlen(endpoint) > 2048 ||
        strchr(endpoint, '#') != NULL ||
        (strncmp(endpoint, "http://", 7) != 0 && strncmp(endpoint, "https://", 8) != 0) ||
        ((archive.warm_path == NULL) != (archive.warm_limit == 0))) {
        usage(stderr);
        return EXIT_FAILURE;
    }
    archive.warm_age_ns = warm_age * NS_PER_SEC;
    archive.hot = pcap_archive_open(hot);
    if (archive.hot < 0) {
        perror("Cannot open hot storage");
        return EXIT_FAILURE;
    }
    int lock = openat(archive.hot, ".pcap-archive.lock",
                      O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0640);
    int status = EXIT_FAILURE;
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) != 0) {
        perror("Cannot lock hot storage");
    } else if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        fputs("Cannot initialize libcurl\n", stderr);
    } else {
        archive.batch = malloc(PCAP_INDEX_BATCH * PCAP_INDEX_MAX_ROW);
        if (archive.batch != NULL && pcap_ch_init(&archive.ch, endpoint, getenv("PCAP_CH_USER"),
                                                  getenv("PCAP_CH_PASSWORD"))) {
            const struct sigaction action = {.sa_handler = stop_archive};
            if (sigaction(SIGTERM, &action, NULL) == 0 && sigaction(SIGINT, &action, NULL) == 0) {
                do {
                    bool ok = pcap_archive_step(&archive);
                    if (!ok) {
                        fputs("PCAP archive sweep incomplete\n", stderr);
                    }
                    status = ok || !once ? EXIT_SUCCESS : EXIT_FAILURE;
                    if (!once && !stopping) {
                        const struct timespec delay = {.tv_sec = (time_t)interval};
                        (void)nanosleep(&delay, NULL);
                    }
                } while (!once && !stopping);
            }
            pcap_ch_destroy(&archive.ch);
        } else {
            fputs("Cannot allocate PCAP archive resources\n", stderr);
        }
        free(archive.batch);
        curl_global_cleanup();
    }
    if (lock >= 0) {
        (void)close(lock);
    }
    (void)close(archive.hot);
    return status;
}
