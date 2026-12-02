/* SMB2/3 Worker、会话生命周期与 NetBIOS 流式分帧。author : devin_ai */

#include "smb_int.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_malloc.h>

#define SMB_FRAME_MAX 0x00FFFFFFU

void smb_config_default(struct smb_config *cfg, uint64_t hz)
{
    *cfg = (struct smb_config){
        .sessions = 64U,
        .tsc_hz = hz,
        .user_limit = SMB_USER_MAX,
        .domain_limit = SMB_USER_MAX,
        .host_limit = SMB_USER_MAX,
        .share_limit = SMB_SHARE_MAX,
        .file_name_limit = SMB_NAME_MAX,
    };
}

struct smb_worker *smb_worker_create(const struct smb_config *cfg)
{
    if (cfg == NULL || cfg->sessions == 0U || cfg->sessions > 65536U || cfg->tsc_hz == 0U ||
        cfg->user_limit > SMB_USER_MAX || cfg->domain_limit > SMB_USER_MAX ||
        cfg->host_limit > SMB_USER_MAX || cfg->share_limit > SMB_SHARE_MAX ||
        cfg->file_name_limit > SMB_NAME_MAX) {
        return NULL;
    }
    struct smb_worker *w = rte_zmalloc("smb-worker", sizeof(*w), RTE_CACHE_LINE_SIZE);
    if (w == NULL) {
        return NULL;
    }
    w->cfg = *cfg;
    static _Atomic uint32_t pool_id;
    char name[RTE_MEMPOOL_NAMESIZE];
    const uint32_t id = atomic_fetch_add_explicit(&pool_id, 1U, memory_order_relaxed);
    (void)snprintf(name, sizeof(name), "smb_%u", id);
    w->pool =
        rte_mempool_create(name, cfg->sessions, sizeof(struct smb_session), 0U, 0U, NULL, NULL,
                           NULL, NULL, SOCKET_ID_ANY, RTE_MEMPOOL_F_SP_PUT | RTE_MEMPOOL_F_SC_GET);
    if (w->pool == NULL) {
        rte_free(w);
        return NULL;
    }
    return w;
}

void smb_worker_destroy(struct smb_worker *w)
{
    if (w != NULL) {
        rte_mempool_free(w->pool);
        rte_free(w);
    }
}

const struct smb_stats *smb_worker_stats(const struct smb_worker *w) { return &w->stats; }

size_t smb_session_size(void) { return sizeof(struct smb_session); }

static bool smb_magic(const uint8_t *p)
{
    return (p[0] == 0xFEU || p[0] == 0xFDU || p[0] == 0xFCU || p[0] == 0xFFU) && p[1] == 'S' &&
           p[2] == 'M' && p[3] == 'B';
}

bool smb_probe(const uint8_t *data, uint32_t len, uint8_t dir)
{
    (void)dir;
    if (data == NULL || len < 8U) {
        return false;
    }
    return data[0] == 0x00U && smb_magic(data + 4U);
}

struct smb_session *smb_session_init(struct smb_worker *w, struct dp_flow *flow,
                                     const struct pkt_meta *meta)
{
    if (w == NULL || flow == NULL || meta == NULL || meta->key.l4_proto != 6U ||
        meta->direction > 1U || flow->cl2.parser_state != NULL) {
        return NULL;
    }
    struct smb_session *s;
    if (rte_mempool_get(w->pool, (void **)&s) != 0) {
        w->stats.session_full++;
        return NULL;
    }
    /* 只清零头部与小结构，大缓冲按需写入。 */
    memset(s, 0, offsetof(struct smb_session, dir));
    for (unsigned d = 0U; d < 2U; ++d) {
        memset(&s->dir[d], 0, offsetof(struct smb_dir, buf));
    }
    for (unsigned i = 0U; i < SMB_TXN_MAX; ++i) {
        s->txn[i].used = false;
    }
    s->id.valid = false;
    for (unsigned i = 0U; i < SMB_FILE_MAX; ++i) {
        s->files[i].used = false;
    }
    s->worker = w;
    s->flow = flow;
    const uint8_t dir = meta->direction;
    s->client_port = dir == 0U ? meta->key.src_port : meta->key.dst_port;
    s->server_port = dir == 0U ? meta->key.dst_port : meta->key.src_port;
    flow->cl2.parser_state = s;
    flow->cl2.app_id = SMB_APP_ID;
    return s;
}

/* 在当前数据块内查找“NetBIOS 会话消息头 + SMB 魔数”以重新同步。 */
static uint32_t resync(struct smb_session *s, struct smb_dir *d, const uint8_t *p, uint32_t len)
{
    for (uint32_t i = 0U; i + 8U <= len; ++i) {
        if (p[i] == 0x00U && smb_magic(p + i + 4U)) {
            const uint32_t n = (uint32_t)p[i + 1U] << 16U | (uint32_t)p[i + 2U] << 8U | p[i + 3U];
            if (n >= SMB2_HDR) {
                d->resync = false;
                s->worker->stats.resync++;
                return i;
            }
        }
    }
    return len;
}

static bool valid_type(uint8_t t) { return t == 0x00U || (t >= 0x81U && t <= 0x85U); }

/* 每条复合命令单独保留前缀；大块文件数据不受前缀大小限制。 */
static uint32_t frame_command(struct smb_session *s, struct smb_dir *d, uint8_t dir,
                              const uint8_t *p, uint32_t n)
{
    if (d->count >= SMB_CHAIN_MAX) {
        d->need -= n;
        return n;
    }
    uint32_t take;
    if (d->command_len == 0U) {
        const uint32_t avail = d->need + d->used;
        take = RTE_MIN(n, RTE_MIN(avail, SMB2_HDR) - d->used);
        memcpy(d->buf + d->used, p, take);
        d->used = (uint16_t)(d->used + take);
        d->seen = d->used;
        d->need -= take;
        if (d->used != RTE_MIN(avail, SMB2_HDR)) {
            return take;
        }
        d->command_len = avail;
        if (d->used == SMB2_HDR && d->buf[0] == 0xFEU && smb_magic(d->buf)) {
            const uint32_t next = smb_le32(d->buf + 20U);
            if (next != 0U) {
                if (next < SMB2_HDR || (next & 7U) != 0U || next >= avail ||
                    avail - next < SMB2_HDR) {
                    s->worker->stats.bad_message++;
                    d->count = SMB_CHAIN_MAX;
                    return take;
                }
                d->command_len = next;
            }
        }
    } else if (!d->done) {
        take = RTE_MIN(n, RTE_MIN(d->command_len, SMB_MSG_MAX) - d->used);
        memcpy(d->buf + d->used, p, take);
        d->used = (uint16_t)(d->used + take);
        d->seen += take;
        d->need -= take;
    } else {
        take = RTE_MIN(n, d->command_len - d->seen);
        if (d->stream.end != 0U) {
            smb_stream_data(s, &d->stream, dir, p, d->seen, take);
        }
        d->seen += take;
        d->need -= take;
    }
    if (!d->done && d->used == RTE_MIN(d->command_len, SMB_MSG_MAX)) {
        d->done = true;
        if (d->command_len > SMB_MSG_MAX) {
            s->worker->stats.msg_oversize++;
        }
        smb_command(s, d, d->buf, d->start);
        if (d->stream.end != 0U) {
            smb_stream_data(s, &d->stream, dir, d->buf, 0U, d->used);
        }
    }
    if (d->seen == d->command_len) {
        ++d->count;
        d->command_len = 0U;
        d->used = 0U;
        d->done = false;
        d->stream.end = 0U;
    }
    return take;
}

static void frame(struct smb_session *s, uint8_t dir, const uint8_t *p, uint32_t len, uint64_t tsc)
{
    struct smb_dir *d = &s->dir[dir];
    uint32_t pos = 0U;
    /* 每轮至少消费 1 字节或结束，循环次数不超过 len + 1。 */
    while (pos < len && !s->stopped) {
        if (d->resync) {
            pos += resync(s, d, p + pos, len - pos);
            continue;
        }
        if (d->need == 0U) {
            if (d->hdr_used == 0U) {
                d->start = tsc;
            }
            d->hdr[d->hdr_used++] = p[pos++];
            if (d->hdr_used < 4U) {
                continue;
            }
            d->hdr_used = 0U;
            d->type = d->hdr[0];
            d->total = (uint32_t)d->hdr[1] << 16U | (uint32_t)d->hdr[2] << 8U | d->hdr[3];
            if (!valid_type(d->type) || d->total > SMB_FRAME_MAX) {
                s->worker->stats.bad_frame++;
                d->resync = true;
                continue;
            }
            d->need = d->total;
            d->used = 0U;
            d->done = false;
            d->command_len = 0U;
            d->count = 0U;
            d->stream.end = 0U;
            if (d->type == 0U && d->total >= SMB2_HDR && d->total <= SMB_MSG_MAX &&
                d->total <= len - pos && p[pos] == 0xfeU && smb_le32(p + pos + 20U) == 0U) {
                d->used = (uint16_t)d->total;
                d->command_len = d->total;
                smb_command(s, d, p + pos, d->start);
                if (d->stream.end != 0U) {
                    smb_stream_data(s, &d->stream, dir, p + pos, 0U, d->total);
                    d->stream.end = 0U;
                }
                pos += d->total;
                d->need = 0U;
            }
            continue;
        }
        const uint32_t n = RTE_MIN(d->need, len - pos);
        if (d->type == 0x00U) {
            pos += frame_command(s, d, dir, p + pos, n);
        } else {
            d->need -= n;
            pos += n;
        }
    }
}

enum proto_parse_status smb_process(struct smb_session *s, const uint8_t *data, uint32_t len,
                                    uint8_t dir, uint64_t tsc)
{
    if (s == NULL || dir > 1U || (data == NULL && len != 0U)) {
        return PROTO_PARSE_REJECT;
    }
    if (len > PROTO_PARSER_MAX_INPUT) {
        return PROTO_PARSE_LIMIT;
    }
    if (s->stopped) {
        return PROTO_PARSE_REJECT;
    }
    frame(s, dir, data, len, tsc);
    return PROTO_PARSE_OK;
}

void smb_gap(struct smb_session *s, uint64_t tsc)
{
    if (s == NULL || s->stopped) {
        return;
    }
    s->worker->stats.gaps++;
    smb_flush(s, SMB_GAP, tsc);
    /* 两个方向都丢弃未完成消息，从下一个可识别的消息头重新同步。 */
    for (unsigned i = 0U; i < 2U; ++i) {
        struct smb_dir *d = &s->dir[i];
        d->need = 0U;
        d->hdr_used = 0U;
        d->used = 0U;
        d->resync = true;
    }
}

void smb_session_free(struct smb_session *s, enum smb_state state, uint64_t tsc)
{
    if (s == NULL) {
        return;
    }
    smb_flush(s, state == SMB_COMPLETE ? SMB_INCOMPLETE : state, tsc);
    s->flow->cl2.parser_state = NULL;
    rte_mempool_put(s->worker->pool, s);
}

struct smb_session *smb_attach_packet(struct smb_worker *w, struct pkt_meta *meta)
{
    if (w == NULL || meta == NULL || meta->flow == NULL || meta->key.l4_proto != 6U) {
        return NULL;
    }
    struct dp_flow *flow = meta->flow;
    struct smb_session *s = flow->cl2.parser_state;
    const uint16_t src = rte_be_to_cpu_16(meta->key.src_port);
    const uint16_t dst = rte_be_to_cpu_16(meta->key.dst_port);
    const bool server_dst = dst == 445U || dst == 139U;
    const bool server_src = src == 445U || src == 139U;
    if (s == NULL) {
        if (!server_dst && !server_src && meta->app_proto_id != SMB_APP_ID) {
            return NULL;
        }
        if (server_dst || server_src) {
            meta->direction = server_dst ? 0U : 1U;
        }
        s = smb_session_init(w, flow, meta);
    }
    if (s == NULL || flow->cl2.app_id != SMB_APP_ID) {
        return NULL;
    }
    if (meta->key.src_port == s->client_port && meta->key.dst_port == s->server_port) {
        meta->direction = 0U;
    } else if (meta->key.src_port == s->server_port && meta->key.dst_port == s->client_port) {
        meta->direction = 1U;
    } else {
        return NULL;
    }
    meta->app_proto_id = SMB_APP_ID;
    return s;
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t dir)
{
    return smb_process(ctx->session_state, data, length, dir,
                       ctx->meta == NULL ? 0U : ctx->meta->timestamp_tsc);
}

static void reset(struct proto_parse_ctx *ctx)
{
    smb_gap(ctx->session_state, ctx->meta == NULL ? 0U : ctx->meta->timestamp_tsc);
}

static const struct proto_parser smb_parser = {
    .name = "smb", .app_proto_id = SMB_APP_ID, .parse = parse, .reset = reset};
static const uint16_t smb_buffers[] = {SMB_BUF_USER,  SMB_BUF_DOMAIN,   SMB_BUF_HOST,
                                       SMB_BUF_SHARE, SMB_BUF_FILENAME, SMB_BUF_DATA};

const struct smb_parser_entry smb_parser_registry[1] = {
    {&smb_parser, smb_probe, smb_session_init, smb_gap, smb_session_free, smb_buffers,
     RTE_DIM(smb_buffers)},
};
