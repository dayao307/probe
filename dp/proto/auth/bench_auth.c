#include "auth_test.h"

#include <rte_cycles.h>

#define ROUNDS 200000U
#define MAX_SEED 8192U

static bool count_record(void *opaque, const struct auth_record *r)
{
    uint64_t *total = opaque;
    *total += r->txn_seq != 0U;
    return true;
}

static bool run(enum auth_proto proto, const char *root, const char *file)
{
    char path[512];
    uint8_t data[MAX_SEED];
    const struct auth_entry *entry = &auth_registry[proto];
    const int path_len = snprintf(path, sizeof(path), "%s/%s/%s", root, entry->parser->name, file);
    if (path_len < 0 || (size_t)path_len >= sizeof(path)) {
        return false;
    }
    FILE *in = fopen(path, "rb");
    if (in == NULL) {
        return false;
    }
    const size_t len = fread(data, 1U, sizeof(data), in);
    fclose(in);
    if (len < 3U || len == sizeof(data)) {
        return false;
    }
    struct auth_config cfg;
    auth_config_default(&cfg, rte_get_tsc_hz());
    uint64_t records = 0U, packets = 0U;
    cfg.emit = count_record;
    cfg.arg = &records;
    cfg.sessions = 1U;
    struct auth_worker *w = auth_worker_create(&cfg);
    if (w == NULL) {
        return false;
    }
    struct pkt_meta meta = {.key = {.l4_proto = (data[0] & 4U) != 0U ? 17U : 6U}};
    struct dp_flow f;
    dp_flow_init(&f, 0U, 1U);
    struct auth_session *s = entry->session_init(w, proto, &f, &meta);
    if (s == NULL) {
        auth_worker_destroy(w);
        return false;
    }
    const uint64_t start = rte_get_tsc_cycles();
    for (unsigned i = 0U; i < ROUNDS; ++i) {
        for (size_t off = 0U; len - off >= 3U;) {
            const uint8_t dir = data[off] & 1U;
            uint32_t n = (uint32_t)data[off + 1U] * 256U + data[off + 2U];
            off += 3U;
            if (n > len - off) {
                break;
            }
            if (proto == AUTH_RADIUS && n >= 4U) {
                const uint32_t declared = (uint32_t)data[off + 2U] * 256U + data[off + 3U];
                (void)auth_feed(s, &meta, dir, data + off, RTE_MIN(n, declared));
            } else {
                (void)auth_feed(s, &meta, dir, data + off, n);
            }
            off += n;
            ++meta.timestamp_tsc;
            ++packets;
        }
    }
    const uint64_t cycles = rte_get_tsc_cycles() - start;
    entry->session_free(s, AUTH_INCOMPLETE, meta.timestamp_tsc);
    auth_worker_destroy(w);
    printf("%s: %zu B/会话，%.2f ns/包（%lu 包，%lu 话单）\n", entry->parser->name,
           auth_session_size(), (double)cycles * 1e9 / (double)cfg.tsc_hz / (double)packets,
           (unsigned long)packets, (unsigned long)records);
    return records >= ROUNDS;
}

int main(int argc, char **argv)
{
    if (argc != 2 || auth_test_eal() < 0) {
        return 1;
    }
    const bool ok = run(AUTH_LDAP, argv[1], "sasl-0") && run(AUTH_KERBEROS, argv[1], "tgs-udp-0") &&
                    run(AUTH_NTLM, argv[1], "smb-session-setup-0") &&
                    run(AUTH_RADIUS, argv[1], "access-0");
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
