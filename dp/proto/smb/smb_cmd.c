/* SMB2/3 协商、Session Setup（NTLMSSP）与 Tree Connect 解析。author : devin_ai */

#include "smb_int.h"

#include <string.h>

static const uint8_t ntlmssp_sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};

static uint64_t elapsed(const struct smb_worker *w, uint64_t start, uint64_t end)
{
    return end > start ? (uint64_t)((__uint128_t)(end - start) * 1000U / w->cfg.tsc_hz) : 0U;
}

/* OEM 字节按 Latin-1 转 UTF-8，保证输出总是合法 UTF-8；按完整字符截断。 */
struct smb_text smb_bytes(uint8_t *out, uint16_t cap, const uint8_t *in, uint32_t n)
{
    struct smb_text t = {0U, false};
    for (uint32_t i = 0U; i < n; ++i) {
        const unsigned k = in[i] < 0x80U ? 1U : 2U;
        if ((uint32_t)t.len + k > cap) {
            t.truncated = true;
            break;
        }
        if (k == 1U) {
            out[t.len] = in[i];
        } else {
            out[t.len] = (uint8_t)(0xC0U | in[i] >> 6U);
            out[t.len + 1U] = (uint8_t)(0x80U | (in[i] & 0x3FU));
        }
        t.len = (uint16_t)(t.len + k);
    }
    return t;
}

/* UTF-16LE → UTF-8；超出 cap 时按完整字符截断，非法代理对替换为 U+FFFD。 */
struct smb_text smb_utf16(uint8_t *out, uint16_t cap, const uint8_t *in, uint32_t n)
{
    struct smb_text t = {0U, false};
    uint32_t i = 0U;
    n &= ~1U;
    while (i < n) {
        uint32_t cp = smb_le16(in + i);
        uint32_t used = 2U;
        if (cp >= 0xD800U && cp <= 0xDBFFU && i + 4U <= n) {
            const uint32_t lo = smb_le16(in + i + 2U);
            if (lo >= 0xDC00U && lo <= 0xDFFFU) {
                cp = 0x10000U + ((cp - 0xD800U) << 10U) + (lo - 0xDC00U);
                used = 4U;
            } else {
                cp = 0xFFFDU;
            }
        } else if (cp >= 0xD800U && cp <= 0xDFFFU) {
            cp = 0xFFFDU;
        }
        uint8_t enc[4];
        unsigned k;
        if (cp < 0x80U) {
            enc[0] = (uint8_t)cp;
            k = 1U;
        } else if (cp < 0x800U) {
            enc[0] = (uint8_t)(0xC0U | cp >> 6U);
            enc[1] = (uint8_t)(0x80U | (cp & 0x3FU));
            k = 2U;
        } else if (cp < 0x10000U) {
            enc[0] = (uint8_t)(0xE0U | cp >> 12U);
            enc[1] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
            enc[2] = (uint8_t)(0x80U | (cp & 0x3FU));
            k = 3U;
        } else {
            enc[0] = (uint8_t)(0xF0U | cp >> 18U);
            enc[1] = (uint8_t)(0x80U | ((cp >> 12U) & 0x3FU));
            enc[2] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
            enc[3] = (uint8_t)(0x80U | (cp & 0x3FU));
            k = 4U;
        }
        if ((uint32_t)t.len + k > cap) {
            t.truncated = true;
            break;
        }
        memcpy(out + t.len, enc, k);
        t.len = (uint16_t)(t.len + k);
        i += used;
    }
    return t;
}

void smb_inspect(struct smb_session *s, uint16_t id, uint8_t dir, const uint8_t *p, uint32_t len,
                 bool truncated)
{
    struct detect_buf b;
    if (len != 0U && s->worker->cfg.inspect != NULL &&
        detect_buf_init(&b, id, p, len, truncated ? DETECT_BUF_F_TRUNCATED : 0U)) {
        s->worker->cfg.inspect(s->worker->cfg.arg, s->flow, dir, &b);
    }
}

static void inspect(struct smb_session *s, uint16_t id, const uint8_t *p, struct smb_text t)
{
    smb_inspect(s, id, 0U, p, t.len, t.truncated);
}

void smb_record_reset(struct smb_record *r)
{
    r->smb_session_id = 0U;
    r->status = 0U;
    r->has_status = false;
    r->encrypted = false;
    r->dialect = 0U;
    r->actions = 0U;
    r->read_bytes = r->write_bytes = r->resp_ms = 0U;
    r->user = r->domain = r->host = r->share = r->file_name = (struct smb_text){0};
}

void smb_emit(struct smb_session *s, struct smb_record *r, enum smb_state state, uint64_t tsc)
{
    struct smb_worker *w = s->worker;
    r->state = state;
    r->tsc = tsc;
    r->txn_seq = ++s->txn_seq;
    r->session_id = s->flow->cl0.session_id;
    r->dialect = r->dialect != 0U ? r->dialect : s->dialect;
    if (r->encrypted) {
        s->emitted_encrypted = true;
    }
    if (w->cfg.emit != NULL && !w->cfg.emit(w->cfg.arg, r)) {
        w->stats.event_drop++;
    }
}

/* 取得空闲事务槽；表满时提前输出最旧事务并计数。 */
static struct smb_txn *txn_alloc(struct smb_session *s, uint64_t tsc)
{
    struct smb_txn *oldest = &s->txn[0];
    for (unsigned i = 0U; i < SMB_TXN_MAX; ++i) {
        if (!s->txn[i].used) {
            return &s->txn[i];
        }
        if (s->txn[i].age < oldest->age) {
            oldest = &s->txn[i];
        }
    }
    s->worker->stats.txn_full++;
    smb_file_cancel(s, oldest, SMB_INCOMPLETE);
    smb_emit(s, &oldest->rec, SMB_INCOMPLETE, tsc);
    oldest->used = false;
    return oldest;
}

static struct smb_txn *txn_find(struct smb_session *s, uint64_t mid)
{
    for (unsigned i = 0U; i < SMB_TXN_MAX; ++i) {
        if (s->txn[i].used && s->txn[i].awaiting && s->txn[i].message_id == mid) {
            return &s->txn[i];
        }
    }
    return NULL;
}

struct smb_txn *smb_txn_open(struct smb_session *s, uint16_t cmd, uint64_t mid, uint64_t sid,
                             uint64_t start)
{
    struct smb_txn *t = NULL;
    if (cmd == SMB2_SESSION_SETUP) {
        /* 多轮 Session Setup 复用同一事务。 */
        for (unsigned i = 0U; i < SMB_TXN_MAX && t == NULL; ++i) {
            struct smb_txn *c = &s->txn[i];
            if (c->used && !c->awaiting && c->command == cmd && sid != 0U &&
                c->rec.smb_session_id == sid) {
                t = c;
            }
        }
    }
    if (t == NULL) {
        t = txn_alloc(s, start);
        smb_record_reset(&t->rec);
        t->rec.event = cmd == SMB2_SESSION_SETUP ? SMB_LOGIN : SMB_TREE_CONNECT;
        t->command = cmd;
        t->staged = false;
        t->used = true;
    }
    t->message_id = mid;
    t->awaiting = true;
    t->age = ++s->age;
    t->rec.start = start;
    if (sid != 0U) {
        t->rec.smb_session_id = sid;
    }
    return t;
}

static void str_field(const uint8_t *msg, uint32_t len, const uint8_t *f, bool unicode,
                      uint8_t *out, uint16_t cap, struct smb_text *t)
{
    const uint16_t n = smb_le16(f);
    const uint32_t off = smb_le32(f + 4U);
    if (n == 0U || off > len || n > len - off) {
        return;
    }
    *t = unicode ? smb_utf16(out, cap, msg + off, n) : smb_bytes(out, cap, msg + off, n);
}

/* 在安全缓冲区内定位 NTLMSSP AUTHENTICATE（SPNEGO 封装或裸 NTLMSSP）。 */
static void ntlmssp(struct smb_session *s, struct smb_record *r, const uint8_t *p, uint32_t n)
{
    const struct smb_config *cfg = &s->worker->cfg;
    for (uint32_t i = 0U; i + 64U <= n; ++i) {
        if (p[i] != 'N' || memcmp(p + i, ntlmssp_sig, sizeof(ntlmssp_sig)) != 0) {
            continue;
        }
        const uint8_t *m = p + i;
        const uint32_t len = n - i;
        if (smb_le32(m + 8U) != 3U) {
            continue;
        }
        const bool unicode = (smb_le32(m + 60U) & 1U) != 0U;
        str_field(m, len, m + 28U, unicode, r->domain_b, cfg->domain_limit, &r->domain);
        str_field(m, len, m + 36U, unicode, r->user_b, cfg->user_limit, &r->user);
        str_field(m, len, m + 44U, unicode, r->host_b, cfg->host_limit, &r->host);
        inspect(s, SMB_BUF_USER, r->user_b, r->user);
        inspect(s, SMB_BUF_DOMAIN, r->domain_b, r->domain);
        inspect(s, SMB_BUF_HOST, r->host_b, r->host);
        return;
    }
}

static void request(struct smb_session *s, struct smb_dir *d, const uint8_t *h, uint64_t start)
{
    const uint32_t len = d->used;
    const uint16_t cmd = smb_le16(h + 12U);
    const uint64_t mid = smb_le64(h + 24U);
    const uint64_t sid = d->chain.sid;
    const uint8_t *b = h + SMB2_HDR;
    const uint32_t blen = len - SMB2_HDR;
    const struct smb_config *cfg = &s->worker->cfg;
    if (cmd == SMB2_SESSION_SETUP && blen >= 24U) {
        struct smb_txn *t = smb_txn_open(s, cmd, mid, sid, start);
        const uint32_t off = smb_le16(b + 12U), n = smb_le16(b + 14U);
        if (off >= SMB2_HDR && off <= len && n <= len - off) {
            ntlmssp(s, &t->rec, h + off, n);
        }
    } else if (cmd == SMB2_TREE_CONNECT && blen >= 8U) {
        struct smb_txn *t = smb_txn_open(s, cmd, mid, sid, start);
        const uint32_t off = smb_le16(b + 4U), n = smb_le16(b + 6U);
        if (off >= SMB2_HDR && off <= len && n <= len - off) {
            t->rec.share = smb_utf16(t->rec.share_b, cfg->share_limit, h + off, n);
            inspect(s, SMB_BUF_SHARE, t->rec.share_b, t->rec.share);
        }
    } else if (smb_is_file_command(cmd)) {
        smb_file_request(s, d, h, cmd, mid, start);
    }
}

static void copy_identity(struct smb_record *r, const struct smb_identity *id)
{
    r->user = id->user;
    r->domain = id->domain;
    r->host = id->host;
    memcpy(r->user_b, id->user_b, id->user.len);
    memcpy(r->domain_b, id->domain_b, id->domain.len);
    memcpy(r->host_b, id->host_b, id->host.len);
}

void smb_record_identity(struct smb_session *s, struct smb_record *r)
{
    if (s->id.valid && s->id.smb_session_id == r->smb_session_id) {
        copy_identity(r, &s->id);
        r->encrypted = s->id.encrypted;
    }
}

static void login_done(struct smb_session *s, struct smb_txn *t, uint32_t status, uint64_t sid,
                       uint16_t flags)
{
    struct smb_record *r = &t->rec;
    r->encrypted = (flags & SMB_SESSION_ENCRYPT) != 0U;
    if (status == 0U && (r->user.len != 0U || !s->id.valid || s->id.smb_session_id != sid)) {
        struct smb_identity *id = &s->id;
        id->valid = true;
        id->smb_session_id = sid;
        id->encrypted = r->encrypted;
        id->user = r->user;
        id->domain = r->domain;
        id->host = r->host;
        memcpy(id->user_b, r->user_b, r->user.len);
        memcpy(id->domain_b, r->domain_b, r->domain.len);
        memcpy(id->host_b, r->host_b, r->host.len);
    }
}

static void response(struct smb_session *s, struct smb_dir *d, const uint8_t *h, uint64_t tsc)
{
    const uint32_t len = d->used;
    const uint32_t status = smb_le32(h + 8U);
    const uint16_t cmd = smb_le16(h + 12U);
    const uint32_t flags = smb_le32(h + 16U);
    const uint64_t mid = smb_le64(h + 24U);
    const uint64_t sid = d->chain.sid;
    const uint8_t *b = h + SMB2_HDR;
    const uint32_t blen = len - SMB2_HDR;
    if ((flags & SMB2_FLAG_ASYNC) != 0U && status == NT_STATUS_PENDING) {
        return;
    }
    if (cmd == SMB2_NEGOTIATE) {
        if (status == 0U && blen >= 28U) {
            s->dialect = smb_le16(b + 4U);
            s->cap_encrypt = (smb_le32(b + 24U) & SMB_CAP_ENCRYPTION) != 0U;
        }
        return;
    }
    struct smb_txn *t = txn_find(s, mid);
    if (t == NULL || t->command != cmd) {
        return;
    }
    struct smb_record *r = &t->rec;
    if (smb_is_file_command(cmd) && sid != 0U && sid != r->smb_session_id) {
        return;
    }
    if (sid != 0U) {
        r->smb_session_id = sid;
    }
    if (cmd == SMB2_SESSION_SETUP && status == NT_STATUS_MORE_PROCESSING) {
        t->awaiting = false;
        return;
    }
    r->status = status;
    r->has_status = true;
    r->resp_ms = elapsed(s->worker, r->start, tsc);
    if (cmd == SMB2_SESSION_SETUP) {
        login_done(s, t, status, r->smb_session_id, blen >= 4U ? smb_le16(b + 2U) : 0U);
    } else if (cmd == SMB2_TREE_CONNECT) {
        smb_record_identity(s, r);
        if (status == 0U && blen >= 8U && (smb_le32(b + 4U) & SMB_SHARE_ENCRYPT) != 0U) {
            r->encrypted = true;
        }
    } else if (!smb_file_response(s, d, b, t, tsc)) {
        t->used = false;
        return;
    }
    smb_emit(s, r, SMB_COMPLETE, tsc);
    t->used = false;
}

void smb_command(struct smb_session *s, struct smb_dir *d, const uint8_t *msg, uint64_t tsc)
{
    const uint32_t len = d->used;
    struct smb_stats *st = &s->worker->stats;
    if (len < 4U || memcmp(msg + 1U, "SMB", 3U) != 0) {
        st->bad_message++;
        return;
    }
    if (msg[0] == 0xFDU) {
        /* SMB3 Transform：只记录加密元数据，不解密。 */
        st->encrypted_msgs++;
        if (!s->saw_encrypted && len >= 52U) {
            s->encrypted_session = smb_le64(msg + 44U);
        }
        s->saw_encrypted = true;
        return;
    }
    if (msg[0] == 0xFCU) {
        st->compressed_msgs++;
        return;
    }
    if (msg[0] == 0xFFU) {
        st->smb1_msgs++;
        return;
    }
    if (len < SMB2_HDR || msg[0] != 0xFEU || smb_le16(msg + 4U) != SMB2_HDR) {
        st->bad_message++;
        d->count = SMB_CHAIN_MAX;
        return;
    }
    const uint32_t flags = smb_le32(msg + 16U);
    if (d->count == 0U || (flags & SMB2_FLAG_RELATED) == 0U) {
        d->chain = (struct smb_chain){
            .sid = smb_le64(msg + 40U),
            .tree = (flags & SMB2_FLAG_ASYNC) == 0U ? smb_le32(msg + 36U) : 0U,
        };
    }
    if ((flags & SMB2_FLAG_RESPONSE) != 0U) {
        response(s, d, msg, tsc);
    } else {
        request(s, d, msg, tsc);
    }
}

/* 冲刷未完成事务；加密会话没有登录话单时补一条只含元数据的记录。 */
void smb_flush(struct smb_session *s, enum smb_state state, uint64_t tsc)
{
    for (unsigned n = 0U; n < SMB_TXN_MAX; ++n) {
        struct smb_txn *oldest = NULL;
        for (unsigned i = 0U; i < SMB_TXN_MAX; ++i) {
            if (s->txn[i].used && (oldest == NULL || s->txn[i].age < oldest->age)) {
                oldest = &s->txn[i];
            }
        }
        if (oldest == NULL) {
            break;
        }
        if (oldest->rec.event == SMB_TREE_CONNECT && s->id.valid &&
            s->id.smb_session_id == oldest->rec.smb_session_id) {
            copy_identity(&oldest->rec, &s->id);
        }
        smb_file_cancel(s, oldest, state);
        smb_emit(s, &oldest->rec, state, tsc);
        oldest->used = false;
    }
    smb_files_flush(s, state, tsc);
    if (s->saw_encrypted && !s->emitted_encrypted) {
        struct smb_txn *t = &s->txn[0];
        smb_record_reset(&t->rec);
        t->rec.start = 0U;
        t->rec.event = SMB_LOGIN;
        t->rec.encrypted = true;
        t->rec.smb_session_id = s->encrypted_session;
        if (s->id.valid && s->id.smb_session_id == s->encrypted_session) {
            copy_identity(&t->rec, &s->id);
        }
        smb_emit(s, &t->rec, state, tsc);
    }
}
