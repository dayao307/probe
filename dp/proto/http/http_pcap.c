/*
 * HTTP PCAP 回归工具：libpcap 读包，按 TCP 序号顺序喂给解析器（序号跳变转为 gap），
 * 事务经 http_txn_encode → dp_output_serialize 输出 JSONL；消息体结束时追加
 * record_type=http_body 调试行（长度与 FNV-1a），用于校验 chunked/解压结果；请求头部结束时
 * 输出 record_type=http_detect（归一化 http.uri / http.uri_path / http.host 与逃逸标志）；
 * 文件还原钩子在文件结束时输出 record_type=http_file（元数据、长度、FNV-1a 与结束标志）。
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

#define FILE_SLOTS 64U

struct file_meta {
    uint64_t id;
    uint64_t hash;
    uint64_t next;
    char filename[HTTP_FILENAME_MAX * 6U + 1U];
    char content_type[256U * 6U + 1U];
    uint16_t status;
    uint16_t begin_flags;
    uint64_t range[3];
};

static struct file_meta files[FILE_SLOTS];
static uint64_t file_counter;

/* JSON 字符串转义：控制字符与非 ASCII 字节一律 \u00XX，保证输出稳定可比。 */
static void json_escape(char *out, size_t cap, const uint8_t *p, uint32_t n)
{
    size_t o = 0;
    for (uint32_t i = 0; i < n && o + 7U < cap; i++) {
        const uint8_t c = p[i];
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20U || c >= 0x7FU) {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static void on_detect(void *arg, const struct http_detect_ctx *ctx)
{
    (void)arg;
    if (ctx->kind != HTTP_DETECT_HEADERS || ctx->direction != PKT_DIR_C2S) {
        return;
    }
    static const struct {
        uint16_t id;
        const char *key;
    } keys[] = {{HTTP_BUF_URI, "uri"}, {HTTP_BUF_URI_PATH, "uri_path"}, {HTTP_BUF_HOST, "host"}};
    static char text[3][HTTP_LINE_MAX * 6U + 1U];
    for (uint32_t k = 0; k < 3U; k++) {
        text[k][0] = '\0';
        for (uint32_t i = 0; i < ctx->count; i++) {
            if (ctx->bufs[i].buffer_id == keys[k].id) {
                json_escape(text[k], sizeof(text[k]), ctx->bufs[i].data, ctx->bufs[i].length);
            }
        }
    }
    printf("{\"record_type\":\"http_detect\",\"session_id\":\"%016llx\",\"txn_seq\":%u,"
           "\"buffers\":%u,\"uri\":\"%s\",\"uri_path\":\"%s\",\"host\":\"%s\","
           "\"uri_flags\":\"%04x\"}\n",
           (unsigned long long)ctx->session_id, ctx->txn_seq, ctx->count, text[0], text[1], text[2],
           ctx->uri_flags);
}

static uint64_t on_file(void *arg, const struct http_file_event *ev)
{
    (void)arg;
    if (ev->type == HTTP_FILE_BEGIN) {
        const uint64_t id = ++file_counter;
        struct file_meta *m = &files[id % FILE_SLOTS];
        memset(m, 0, sizeof(*m));
        m->id = id;
        m->hash = UINT64_C(1469598103934665603);
        m->status = ev->status;
        m->begin_flags = ev->flags;
        m->range[0] = ev->range_start;
        m->range[1] = ev->range_end;
        m->range[2] = ev->range_total;
        json_escape(m->filename, sizeof(m->filename), ev->filename.data, ev->filename.length);
        json_escape(m->content_type, sizeof(m->content_type), ev->content_type.data,
                    ev->content_type.length);
        return id;
    }
    struct file_meta *m = &files[ev->file_id % FILE_SLOTS];
    if (m->id != ev->file_id) {
        fprintf(stderr, "文件 ID 不匹配\n");
        exit(2);
    }
    if (ev->type == HTTP_FILE_DATA) {
        if (ev->offset < m->next) {
            fprintf(stderr, "文件偏移回退\n");
            exit(2);
        }
        for (uint32_t i = 0; i < ev->length; i++) {
            m->hash = (m->hash ^ ev->data[i]) * UINT64_C(1099511628211);
        }
        m->next = ev->offset + ev->length;
        return 0;
    }
    printf("{\"record_type\":\"http_file\",\"session_id\":\"%016llx\",\"txn_seq\":%u,"
           "\"file_id\":\"%016llx\",\"direction\":\"%s\",\"status\":%u,\"filename\":\"%s\","
           "\"content_type\":\"%s\",\"begin_flags\":\"%04x\",\"end_flags\":\"%04x\","
           "\"range\":\"%llu-%llu/%lld\",\"size\":%llu,\"fnv1a\":\"%016llx\"}\n",
           (unsigned long long)ev->session_id, ev->txn_seq, (unsigned long long)ev->file_id,
           ev->direction == PKT_DIR_C2S ? "c2s" : "s2c", m->status, m->filename, m->content_type,
           m->begin_flags, ev->flags, (unsigned long long)m->range[0],
           (unsigned long long)m->range[1],
           m->range[2] == UINT64_MAX ? -1LL : (long long)m->range[2], (unsigned long long)ev->size,
           (unsigned long long)m->hash);
    m->id = 0;
    return 0;
}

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
    const struct http_config cfg = {.tsc_hz = 1000000000U,
                                    .emit = on_emit,
                                    .body = on_body,
                                    .detect = on_detect,
                                    .file = on_file};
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
