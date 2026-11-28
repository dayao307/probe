/*
 * HTTP PCAP 回归工具：libpcap 读包，按 TCP 序号顺序喂给解析器（序号跳变转为 gap），
 * 事务经 http_txn_encode → dp_output_serialize 输出 JSONL；消息体结束时追加
 * record_type=http_body 调试行（长度与 FNV-1a），用于校验 chunked/解压结果。
 */
#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "event.h"
#include "http.h"
#include "output.h"
#include "pkt_meta.h"

#define MAX_FLOWS 64U

struct flow {
    uint8_t addr[2][16];
    uint16_t port[2];
    uint8_t alen;
    bool used;
    bool seq_valid[2];
    uint32_t next_seq[2];
    uint8_t fin;
    struct http_session session;
};

static struct flow flows[MAX_FLOWS];
static uint64_t body_hash[2];
static uint64_t body_size[2];

static void on_emit(void *arg, const struct http_txn_view *txn)
{
    (void)arg;
    static uint8_t ev[DP_EVENT_MAX_BYTES];
    uint32_t len = 0;
    struct dp_output_json json;
    if (!http_txn_encode(txn, txn->req_tsc, ev, sizeof(ev), &len) ||
        !dp_output_serialize(ev, len, &json)) {
        fprintf(stderr, "事务编码或序列化失败\n");
        exit(2);
    }
    printf("%.*s\n", (int)json.length, json.data);
    dp_output_json_clear(&json);
}

static void on_body(void *arg, const struct http_body_chunk *c)
{
    (void)arg;
    const uint8_t d = c->direction & 1U;
    if (c->offset == 0U && c->length != 0U) {
        body_hash[d] = UINT64_C(1469598103934665603);
        body_size[d] = 0U;
    }
    for (uint32_t i = 0; i < c->length; i++) {
        body_hash[d] = (body_hash[d] ^ c->data[i]) * UINT64_C(1099511628211);
    }
    body_size[d] += c->length;
    if ((c->flags & HTTP_BODY_F_END) != 0U) {
        if (c->offset == 0U && c->length == 0U) {
            body_hash[d] = UINT64_C(1469598103934665603);
            body_size[d] = 0U;
        }
        printf("{\"record_type\":\"http_body\",\"session_id\":\"%016llx\",\"txn_seq\":%u,"
               "\"direction\":\"%s\",\"decoded\":%s,\"limit\":%s,\"length\":%llu,"
               "\"fnv1a\":\"%016llx\"}\n",
               (unsigned long long)c->session_id, c->txn_seq, d == 0U ? "c2s" : "s2c",
               (c->flags & HTTP_BODY_F_DECODED) != 0U ? "true" : "false",
               (c->flags & HTTP_BODY_F_LIMIT) != 0U ? "true" : "false",
               (unsigned long long)body_size[d], (unsigned long long)body_hash[d]);
        body_size[d] = 0U;
        body_hash[d] = UINT64_C(1469598103934665603);
    }
}

static struct flow *lookup(const uint8_t *src, const uint8_t *dst, uint8_t alen, uint16_t sport,
                           uint16_t dport, bool syn_only, struct http_worker *w, uint8_t *dir)
{
    for (uint32_t i = 0; i < MAX_FLOWS; i++) {
        struct flow *f = &flows[i];
        if (!f->used || f->alen != alen) {
            continue;
        }
        for (uint8_t d = 0; d < 2U; d++) {
            if (memcmp(f->addr[d], src, alen) == 0 && memcmp(f->addr[1U - d], dst, alen) == 0 &&
                f->port[d] == sport && f->port[1U - d] == dport) {
                *dir = d;
                return f;
            }
        }
    }
    for (uint32_t i = 0; i < MAX_FLOWS; i++) {
        struct flow *f = &flows[i];
        if (!f->used) {
            memset(f, 0, offsetof(struct flow, session));
            f->used = true;
            f->alen = alen;
            /* 方向 0 为客户端：SYN 发起方，否则端口较大的一侧。 */
            const bool src_client = syn_only || sport > dport;
            memcpy(f->addr[src_client ? 0 : 1], src, alen);
            memcpy(f->addr[src_client ? 1 : 0], dst, alen);
            f->port[src_client ? 0 : 1] = sport;
            f->port[src_client ? 1 : 0] = dport;
            http_session_init(&f->session, w, NULL, i + 1U);
            *dir = src_client ? 0U : 1U;
            return f;
        }
    }
    return NULL;
}

static void packet(struct http_worker *w, const struct pcap_pkthdr *h, const uint8_t *p)
{
    uint32_t len = h->caplen;
    uint32_t off = 14U;
    if (len < off) {
        return;
    }
    uint16_t type = (uint16_t)(p[12] << 8 | p[13]);
    while ((type == 0x8100U || type == 0x88A8U) && len >= off + 4U) {
        type = (uint16_t)(p[off + 2U] << 8 | p[off + 3U]);
        off += 4U;
    }
    const uint8_t *src;
    const uint8_t *dst;
    uint8_t alen;
    uint32_t l4;
    uint32_t end;
    if (type == 0x0800U && len >= off + 20U && p[off + 9U] == 6U) {
        const uint32_t ihl = (p[off] & 0x0FU) * 4U;
        end = off + (uint32_t)(p[off + 2U] << 8 | p[off + 3U]);
        src = p + off + 12U;
        dst = p + off + 16U;
        alen = 4U;
        l4 = off + ihl;
    } else if (type == 0x86DDU && len >= off + 40U && p[off + 6U] == 6U) {
        end = off + 40U + (uint32_t)(p[off + 4U] << 8 | p[off + 5U]);
        src = p + off + 8U;
        dst = p + off + 24U;
        alen = 16U;
        l4 = off + 40U;
    } else {
        return;
    }
    end = end < len ? end : len;
    if (end < l4 + 20U) {
        return;
    }
    const uint8_t *t = p + l4;
    const uint16_t sport = (uint16_t)(t[0] << 8 | t[1]);
    const uint16_t dport = (uint16_t)(t[2] << 8 | t[3]);
    uint32_t seq = (uint32_t)t[4] << 24 | (uint32_t)t[5] << 16 | (uint32_t)t[6] << 8 | t[7];
    const uint32_t doff = (t[12] >> 4U) * 4U;
    const uint8_t flags = t[13];
    if (doff < 20U || l4 + doff > end) {
        return;
    }
    uint8_t dir = 0;
    struct flow *f = lookup(src, dst, alen, sport, dport, (flags & 0x12U) == 0x02U, w, &dir);
    if (f == NULL) {
        return;
    }
    const uint8_t *payload = t + doff;
    uint32_t plen = end - l4 - doff;
    if ((flags & 0x02U) != 0U) {
        f->seq_valid[dir] = true;
        f->next_seq[dir] = seq + 1U;
    }
    const uint64_t tsc = (uint64_t)h->ts.tv_sec * 1000000000U + (uint64_t)h->ts.tv_usec * 1000U;
    if (plen != 0U) {
        if (!f->seq_valid[dir]) {
            f->seq_valid[dir] = true;
            f->next_seq[dir] = seq;
        }
        const int32_t delta = (int32_t)(seq - f->next_seq[dir]);
        if (delta > 0) {
            http_session_gap(&f->session, dir, (uint32_t)delta);
        } else if (delta < 0) {
            const uint32_t skip = (uint32_t)-delta;
            if (skip >= plen) {
                plen = 0U;
            } else {
                payload += skip;
                plen -= skip;
                seq += skip;
            }
        }
        if (plen != 0U) {
            (void)http_session_parse(&f->session, payload, plen, dir, tsc);
            f->next_seq[dir] = seq + plen;
        }
    }
    if ((flags & 0x04U) != 0U) {
        f->fin = 3U;
    } else if ((flags & 0x01U) != 0U) {
        f->fin |= (uint8_t)(1U << dir);
    }
    if (f->fin == 3U) {
        http_session_end(&f->session);
        f->used = false;
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "用法: %s <pcap>\n", argv[0]);
        return 2;
    }
    char err[PCAP_ERRBUF_SIZE];
    pcap_t *pc = pcap_open_offline(argv[1], err);
    if (pc == NULL) {
        fprintf(stderr, "%s\n", err);
        return 2;
    }
    static struct http_worker worker;
    const struct http_config cfg = {.tsc_hz = 1000000000U, .emit = on_emit, .body = on_body};
    if (!http_worker_init(&worker, &cfg)) {
        return 2;
    }
    struct pcap_pkthdr *h;
    const uint8_t *data;
    while (pcap_next_ex(pc, &h, &data) == 1) {
        packet(&worker, h, data);
    }
    for (uint32_t i = 0; i < MAX_FLOWS; i++) {
        if (flows[i].used) {
            http_session_end(&flows[i].session);
        }
    }
    pcap_close(pc);
    http_worker_fini(&worker);
    return 0;
}
