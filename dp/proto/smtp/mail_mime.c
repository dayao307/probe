/* MIME 流式解析：多层 multipart、Base64/QP 解码、RFC 2231/2047 文件名与附件还原钩子。
 * author : devin_ai */

#include "mail_int.h"

#include <string.h>

static char lower_c(char c) { return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c; }

static char upper_c(char c) { return c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c; }

static bool is_wsp(char c) { return c == ' ' || c == '\t'; }

static int hex_val(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = (uint8_t)upper_c((char)c);
    return c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static int b64_val(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}

static void part_reset(struct mail_mime_part *p)
{
    memset(p, 0, sizeof(*p));
    p->attach_idx = -1;
    p->is_text = true;
}

void mail_mime_reset(struct mail_session *s)
{
    struct mail_mime *m = &s->mime;
    m->active = false;
    m->in_long_line = false;
    m->dir = 0U;
    m->txn = MAIL_NO_TXN;
    m->phase = MIME_IDLE;
    m->depth = 0U;
    m->partial_len = 0U;
    m->body_detected = 0U;
    part_reset(&m->part);
}

void mail_mime_begin(struct mail_session *s, uint8_t dir, int idx)
{
    struct mail_mime *m = &s->mime;
    if (m->active && m->txn != idx) {
        mail_mime_finish(s, m->txn, true);
    }
    mail_mime_reset(s);
    m->active = true;
    m->dir = dir & 1U;
    m->txn = (int8_t)idx;
    m->phase = MIME_HEADERS;
}

/* 百分号解码（RFC 2231），同时按需将 ISO-8859-1 转为 UTF-8。 */
static uint32_t pct_decode(const char *in, uint32_t len, bool latin1, char *out, uint32_t cap)
{
    uint32_t o = 0U;
    for (uint32_t i = 0U; i < len; i++) {
        uint8_t b = (uint8_t)in[i];
        if (b == '%' && i + 2U < len && hex_val((uint8_t)in[i + 1U]) >= 0 &&
            hex_val((uint8_t)in[i + 2U]) >= 0) {
            const unsigned hi = (unsigned)hex_val((uint8_t)in[i + 1U]);
            const unsigned lo = (unsigned)hex_val((uint8_t)in[i + 2U]);
            b = (uint8_t)((hi << 4U) | lo);
            i += 2U;
        }
        if (latin1 && b >= 0x80U) {
            if (o + 2U > cap) {
                break;
            }
            out[o++] = (char)(0xc0U | (b >> 6U));
            out[o++] = (char)(0x80U | (b & 0x3fU));
        } else {
            if (o >= cap) {
                break;
            }
            out[o++] = (char)b;
        }
    }
    return o;
}

/* 解析 RFC 2231 扩展值 "charset'lang'value"；返回解码后字节数。 */
static uint32_t decode_rfc2231(const char *in, uint32_t len, bool *is_latin1_out, char *out,
                               uint32_t cap)
{
    const char *q1 = len == 0U ? NULL : memchr(in, '\'', len);
    const char *q2 = NULL;
    bool latin1 = false;
    if (q1 != NULL) {
        const uint32_t cs_len = (uint32_t)(q1 - in);
        latin1 = mail_word_eq(in, cs_len, "ISO-8859-1") || mail_word_eq(in, cs_len, "LATIN1");
        const uint32_t rest = len - cs_len - 1U;
        q2 = rest == 0U ? NULL : memchr(q1 + 1, '\'', rest);
    }
    if (is_latin1_out != NULL) {
        *is_latin1_out = latin1;
    }
    if (q2 != NULL) {
        const char *val = q2 + 1;
        const uint32_t vlen = len - (uint32_t)(val - in);
        return pct_decode(val, vlen, latin1, out, cap);
    }
    return pct_decode(in, len, latin1, out, cap);
}

/* 跳过空白与 RFC 822 注释 "(...)"。 */
static uint32_t skip_cfws(const char *s, uint32_t len, uint32_t i)
{
    uint32_t depth = 0U;
    while (i < len) {
        const char c = s[i];
        if (depth != 0U) {
            if (c == '\\' && i + 1U < len) {
                i += 2U;
                continue;
            }
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
            }
            i++;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            i++;
        } else if (c == '(') {
            depth = 1U;
            i++;
        } else {
            break;
        }
    }
    return i;
}

#define MIME_CONT_MAX 16U

struct param_collector {
    const char *plain_val;
    uint32_t plain_len;
    bool has_plain;

    const char *ext_val;
    uint32_t ext_len;
    bool has_ext;

    const char *seg_val[MIME_CONT_MAX];
    uint32_t seg_len[MIME_CONT_MAX];
    bool seg_ext[MIME_CONT_MAX];
    bool seg_set[MIME_CONT_MAX];
    bool has_cont;
};

static void record_name_param(struct param_collector *pc, const char *base, const char *key,
                              uint32_t klen, const char *val, uint32_t vlen)
{
    const uint32_t blen = (uint32_t)strlen(base);
    if (klen < blen || !mail_word_eq(key, blen, base)) {
        return;
    }
    if (klen == blen) {
        if (!pc->has_plain) {
            pc->plain_val = val;
            pc->plain_len = vlen;
            pc->has_plain = true;
        }
        return;
    }
    if (key[blen] != '*') {
        return;
    }
    if (klen == blen + 1U) {
        if (!pc->has_ext) {
            pc->ext_val = val;
            pc->ext_len = vlen;
            pc->has_ext = true;
        }
        return;
    }
    /* RFC 2231 续段：base*N 或 base*N* */
    uint32_t i = blen + 1U;
    uint32_t idx = 0U;
    uint32_t digits = 0U;
    while (i < klen && key[i] >= '0' && key[i] <= '9' && digits < 3U) {
        idx = idx * 10U + (uint32_t)(key[i] - '0');
        digits++;
        i++;
    }
    if (digits == 0U || idx >= MIME_CONT_MAX) {
        return;
    }
    bool is_ext = false;
    if (i == klen - 1U && key[i] == '*') {
        is_ext = true;
    } else if (i != klen) {
        return;
    }
    if (!pc->seg_set[idx]) {
        pc->seg_val[idx] = val;
        pc->seg_len[idx] = vlen;
        pc->seg_ext[idx] = is_ext;
        pc->seg_set[idx] = true;
        pc->has_cont = true;
    }
}

/* 去掉引号与反斜杠转义，返回展开后的字节数。 */
static uint32_t unquote(const char *val, uint32_t vlen, char *out, uint32_t cap)
{
    if (vlen >= 2U && val[0] == '"' && val[vlen - 1U] == '"') {
        val++;
        vlen -= 2U;
        uint32_t o = 0U;
        for (uint32_t i = 0U; i < vlen && o < cap; i++) {
            if (val[i] == '\\' && i + 1U < vlen) {
                i++;
            }
            out[o++] = val[i];
        }
        return o;
    }
    const uint32_t n = vlen < cap ? vlen : cap;
    memcpy(out, val, n);
    return n;
}

static bool resolve_filename(const struct mail_session *s, const struct param_collector *pc,
                             char *out, uint16_t *out_len, bool *out_trunc)
{
    char raw[MAIL_HDR_MAX];
    char decoded[MAIL_HDR_MAX];
    uint32_t dlen = 0U;
    if (pc->has_ext) {
        const uint32_t u = unquote(pc->ext_val, pc->ext_len, raw, sizeof(raw));
        dlen = decode_rfc2231(raw, u, NULL, decoded, sizeof(decoded));
    } else if (pc->has_cont) {
        bool latin1 = false;
        for (uint32_t i = 0U; i < MIME_CONT_MAX && pc->seg_set[i]; i++) {
            const uint32_t u = unquote(pc->seg_val[i], pc->seg_len[i], raw, sizeof(raw));
            if (pc->seg_ext[i]) {
                if (i == 0U) {
                    dlen += decode_rfc2231(raw, u, &latin1, decoded + dlen, sizeof(decoded) - dlen);
                } else {
                    dlen += pct_decode(raw, u, latin1, decoded + dlen, sizeof(decoded) - dlen);
                }
            } else {
                const uint32_t n = u < sizeof(decoded) - dlen ? u : sizeof(decoded) - dlen;
                memcpy(decoded + dlen, raw, n);
                dlen += n;
            }
        }
    } else if (pc->has_plain) {
        const uint32_t u = unquote(pc->plain_val, pc->plain_len, raw, sizeof(raw));
        dlen = mail_decode_words((const uint8_t *)raw, u, (uint8_t *)decoded, sizeof(decoded));
    } else {
        return false;
    }
    uint32_t lim = s->worker->cfg.filename_limit;
    if (lim > MAIL_FILENAME_MAX) {
        lim = MAIL_FILENAME_MAX;
    }
    bool trunc = false;
    const uint32_t n = mail_utf8_copy(out, lim, decoded, dlen, &trunc);
    *out_len = (uint16_t)n;
    *out_trunc = trunc;
    return n > 0U || trunc;
}

/* 解析 "; key=value" 参数列表。 */
static void parse_params(const char *s, uint32_t len, uint32_t pos, bool want_boundary,
                         const char *name_key, struct mail_mime_part *p, struct param_collector *pc)
{
    while (pos < len) {
        pos = skip_cfws(s, len, pos);
        if (pos < len && s[pos] == ';') {
            pos++;
            continue;
        }
        const uint32_t kstart = pos;
        while (pos < len && s[pos] != '=' && s[pos] != ';') {
            pos++;
        }
        const char *k = s + kstart;
        const uint32_t klen = mail_trim(&k, pos - kstart);
        if (pos >= len || s[pos] != '=') {
            if (pos < len && s[pos] == ';') {
                pos++;
            }
            continue;
        }
        pos = skip_cfws(s, len, pos + 1U);
        const uint32_t vstart = pos;
        if (pos < len && s[pos] == '"') {
            pos++;
            while (pos < len) {
                if (s[pos] == '\\' && pos + 1U < len) {
                    pos += 2U;
                } else if (s[pos] == '"') {
                    pos++;
                    break;
                } else {
                    pos++;
                }
            }
        } else {
            while (pos < len && s[pos] != ';') {
                pos++;
            }
        }
        const char *v = s + vstart;
        const uint32_t vlen = mail_trim(&v, pos - vstart);
        if (want_boundary && mail_word_eq(k, klen, "boundary")) {
            char tmp[MAIL_BOUNDARY_MAX];
            uint32_t bn = unquote(v, vlen, tmp, sizeof(tmp));
            /* RFC 2046：boundary 尾部空白无意义。 */
            while (bn > 0U && is_wsp(tmp[bn - 1U])) {
                bn--;
            }
            if (bn > 0U) {
                memcpy(p->boundary, tmp, bn);
                p->boundary_len = (uint8_t)bn;
            }
        } else if (name_key != NULL) {
            record_name_param(pc, name_key, k, klen, v, vlen);
        }
        while (pos < len && s[pos] != ';') {
            pos++;
        }
        if (pos < len && s[pos] == ';') {
            pos++;
        }
    }
}

static void parse_content_type(const struct mail_session *s, struct mail_mime_part *p,
                               const char *v, uint32_t len)
{
    uint32_t pos = skip_cfws(v, len, 0U);
    uint32_t o = 0U;
    bool trunc = false;
    while (pos < len && v[pos] != ';') {
        if (v[pos] == '(') {
            pos = skip_cfws(v, len, pos);
            continue;
        }
        if (!is_wsp(v[pos]) && v[pos] != '\r' && v[pos] != '\n') {
            if (o < MAIL_MIME_TYPE_MAX) {
                p->mime[o++] = lower_c(v[pos]);
            } else {
                trunc = true;
            }
        }
        pos++;
    }
    p->mime_len = (uint8_t)o;
    p->mime_trunc = trunc;
    p->is_multipart = o >= 10U && memcmp(p->mime, "multipart/", 10U) == 0;
    p->is_rfc822 = o == 14U && memcmp(p->mime, "message/rfc822", 14U) == 0;
    p->is_text = o == 0U || (o == 10U && memcmp(p->mime, "text/plain", 10U) == 0) ||
                 (o == 9U && memcmp(p->mime, "text/html", 9U) == 0);
    struct param_collector pc = {0};
    parse_params(v, len, pos, p->is_multipart, "name", p, &pc);
    if (!p->has_filename) {
        char tmp[MAIL_FILENAME_MAX];
        uint16_t nlen = 0U;
        bool ntrunc = false;
        if (resolve_filename(s, &pc, tmp, &nlen, &ntrunc)) {
            memcpy(p->name, tmp, nlen);
            p->name_len = nlen;
            p->name_trunc = ntrunc;
            p->has_name = true;
        }
    }
}

static void parse_content_disposition(const struct mail_session *s, struct mail_mime_part *p,
                                      const char *v, uint32_t len)
{
    uint32_t pos = skip_cfws(v, len, 0U);
    const uint32_t dstart = pos;
    while (pos < len && v[pos] != ';') {
        pos++;
    }
    const char *disp = v + dstart;
    const uint32_t dlen = mail_trim(&disp, pos - dstart);
    if (mail_word_eq(disp, dlen, "attachment")) {
        p->disp_attachment = true;
    }
    struct param_collector pc = {0};
    parse_params(v, len, pos, false, "filename", p, &pc);
    char tmp[MAIL_FILENAME_MAX];
    uint16_t nlen = 0U;
    bool ntrunc = false;
    if (resolve_filename(s, &pc, tmp, &nlen, &ntrunc)) {
        memcpy(p->name, tmp, nlen);
        p->name_len = nlen;
        p->name_trunc = ntrunc;
        p->has_filename = true;
    }
}

static void parse_cte(struct mail_mime_part *p, const char *v, uint32_t len)
{
    uint32_t pos = skip_cfws(v, len, 0U);
    char tok[32];
    uint32_t o = 0U;
    while (pos < len && v[pos] != ';' && !is_wsp(v[pos]) && v[pos] != '(') {
        if (o < sizeof(tok)) {
            tok[o++] = v[pos];
        }
        pos++;
    }
    if (mail_word_eq(tok, o, "base64")) {
        p->cte = MAIL_CTE_BASE64;
    } else if (mail_word_eq(tok, o, "quoted-printable")) {
        p->cte = MAIL_CTE_QUOTED_PRINTABLE;
    } else if (mail_word_eq(tok, o, "7bit")) {
        p->cte = MAIL_CTE_7BIT;
    } else if (mail_word_eq(tok, o, "8bit")) {
        p->cte = MAIL_CTE_8BIT;
    } else if (mail_word_eq(tok, o, "binary")) {
        p->cte = MAIL_CTE_BINARY;
    } else if (o != 0U) {
        p->cte = MAIL_CTE_OTHER;
    }
}

void mail_mime_header(struct mail_session *s, int idx, enum mail_mime_hdr_kind kind,
                      const char *value, uint32_t length)
{
    struct mail_mime *m = &s->mime;
    if (!m->active || m->txn != idx || m->phase != MIME_HEADERS) {
        return;
    }
    switch (kind) {
    case MAIL_MIME_HDR_CT:
        parse_content_type(s, &m->part, value, length);
        break;
    case MAIL_MIME_HDR_CTE:
        parse_cte(&m->part, value, length);
        break;
    case MAIL_MIME_HDR_CD:
        parse_content_disposition(s, &m->part, value, length);
        break;
    default:
        break;
    }
}

static void part_open(struct mail_session *s)
{
    struct mail_mime *m = &s->mime;
    struct mail_mime_part *p = &m->part;
    struct mail_worker *w = s->worker;
    if (m->txn < 0 || m->txn >= (int)MAIL_TXN_MAX || !s->txn[m->txn].active) {
        return;
    }
    const struct mail_txn *t = &s->txn[m->txn];
    if (p->mime_len == 0U) {
        memcpy(p->mime, "text/plain", 10U);
        p->mime_len = 10U;
        p->is_text = true;
    }
    p->is_attachment = p->disp_attachment || p->has_filename || p->has_name || !p->is_text;
    if (!p->is_attachment) {
        return;
    }
    p->file_flags = 0U;
    if (p->cte == MAIL_CTE_BASE64 || p->cte == MAIL_CTE_QUOTED_PRINTABLE) {
        p->file_flags |= MAIL_FILE_F_DECODED;
    }
    if (t->gap) {
        p->file_flags |= MAIL_FILE_F_GAP;
    }
    w->stats.attachments++;
    if (w->cfg.file != NULL) {
        const struct mail_file_event ev = {
            .session_id = s->flow->cl0.session_id,
            .file_id = 0U,
            .txn_seq = t->seq,
            .proto = s->proto,
            .direction = m->dir,
            .type = MAIL_FILE_BEGIN,
            .encoding = p->cte,
            .flags = p->file_flags,
            .filename = {.data = p->name, .length = p->name_len, .truncated = p->name_trunc},
            .content_type = {.data = p->mime, .length = p->mime_len, .truncated = p->mime_trunc},
        };
        w->stats.file_begin++;
        p->file_id = w->cfg.file(w->cfg.arg, &ev);
        p->file_open = true;
        p->file_accepted = p->file_id != 0U;
    }
    p->attach_idx = (int8_t)mail_txn_attach_open(s, m->txn, p->name, p->name_len, p->name_trunc,
                                                 p->mime, p->mime_len, p->mime_trunc, p->file_id);
}

static void deliver_decoded(struct mail_session *s, const uint8_t *data, uint32_t len)
{
    if (len == 0U) {
        return;
    }
    struct mail_mime *m = &s->mime;
    struct mail_mime_part *p = &m->part;
    struct mail_worker *w = s->worker;
    if (p->is_attachment) {
        const uint64_t cap = w->cfg.attach_max_bytes;
        uint32_t take = len;
        if (p->decoded_bytes >= cap) {
            p->limit_hit = true;
            p->file_flags |= MAIL_FILE_F_LIMIT | MAIL_FILE_F_TRUNCATED;
            return;
        }
        if (cap - p->decoded_bytes < take) {
            take = (uint32_t)(cap - p->decoded_bytes);
            p->limit_hit = true;
            p->file_flags |= MAIL_FILE_F_LIMIT | MAIL_FILE_F_TRUNCATED;
        }
        if (p->file_accepted && w->cfg.file != NULL && take > 0U && m->txn >= 0) {
            const struct mail_txn *t = &s->txn[m->txn];
            const struct mail_file_event ev = {
                .session_id = s->flow->cl0.session_id,
                .file_id = p->file_id,
                .txn_seq = t->seq,
                .proto = s->proto,
                .direction = m->dir,
                .type = MAIL_FILE_DATA,
                .encoding = p->cte,
                .flags = p->file_flags,
                .filename = {.data = p->name, .length = p->name_len, .truncated = p->name_trunc},
                .content_type = {.data = p->mime,
                                 .length = p->mime_len,
                                 .truncated = p->mime_trunc},
                .data = data,
                .length = take,
                .offset = p->decoded_bytes,
            };
            (void)w->cfg.file(w->cfg.arg, &ev);
        }
        p->decoded_bytes += take;
        return;
    }
    p->decoded_bytes += len;
    if (w->cfg.inspect == NULL || w->cfg.body_detect_max == 0U ||
        m->body_detected >= w->cfg.body_detect_max) {
        return;
    }
    const uint32_t room = w->cfg.body_detect_max - m->body_detected;
    const uint32_t take = len < room ? len : room;
    const bool trunc = take < len;
    uint32_t off = 0U;
    while (off < take) {
        const uint32_t chunk = take - off > DETECT_BUF_MAX_SIZE ? DETECT_BUF_MAX_SIZE : take - off;
        const bool last = off + chunk == take;
        const uint16_t flags =
            (uint16_t)(DETECT_BUF_F_NORMALIZED | (last && trunc ? DETECT_BUF_F_TRUNCATED : 0U));
        mail_inspect_flags(s, m->dir, MAIL_BUF_BODY, data + off, chunk, flags);
        off += chunk;
    }
    m->body_detected += take;
    w->stats.body_detect_bytes += take;
}

static void flush_pending_crlf(struct mail_session *s)
{
    struct mail_mime_part *p = &s->mime.part;
    if (!p->pending_crlf) {
        return;
    }
    p->pending_crlf = false;
    static const uint8_t crlf[2] = {'\r', '\n'};
    if (p->prev_had_cr) {
        deliver_decoded(s, crlf, 2U);
    } else {
        deliver_decoded(s, crlf + 1, 1U);
    }
}

static void part_close(struct mail_session *s, bool truncated, bool flush_crlf)
{
    struct mail_mime *m = &s->mime;
    struct mail_mime_part *p = &m->part;
    if (m->phase != MIME_BODY) {
        return;
    }
    if (flush_crlf) {
        flush_pending_crlf(s);
    } else {
        p->pending_crlf = false;
    }
    if (!p->is_attachment) {
        part_reset(p);
        return;
    }
    struct mail_worker *w = s->worker;
    if (truncated) {
        p->file_flags |= MAIL_FILE_F_TRUNCATED;
    }
    if ((p->file_flags & MAIL_FILE_F_TRUNCATED) != 0U) {
        w->stats.file_truncated++;
    }
    struct mail_file_hashes hashes;
    memset(&hashes, 0, sizeof(hashes));
    if (p->file_open && p->file_accepted && w->cfg.file != NULL && m->txn >= 0 &&
        s->txn[m->txn].active) {
        const struct mail_txn *t = &s->txn[m->txn];
        const struct mail_file_event ev = {
            .session_id = s->flow->cl0.session_id,
            .file_id = p->file_id,
            .txn_seq = t->seq,
            .proto = s->proto,
            .direction = m->dir,
            .type = MAIL_FILE_END,
            .encoding = p->cte,
            .flags = p->file_flags,
            .filename = {.data = p->name, .length = p->name_len, .truncated = p->name_trunc},
            .content_type = {.data = p->mime, .length = p->mime_len, .truncated = p->mime_trunc},
            .size = p->decoded_bytes,
            .hashes = &hashes,
        };
        w->stats.file_end++;
        (void)w->cfg.file(w->cfg.arg, &ev);
    } else if (p->file_open) {
        w->stats.file_end++;
    }
    if (p->attach_idx >= 0 && m->txn >= 0) {
        mail_txn_attach_finish(s, m->txn, p->attach_idx, p->decoded_bytes, &hashes);
    }
    part_reset(p);
}

static void enter_body(struct mail_session *s)
{
    struct mail_mime *m = &s->mime;
    struct mail_mime_part *p = &m->part;
    if (p->is_multipart && p->boundary_len > 0U) {
        if (m->depth >= MAIL_MIME_DEPTH_MAX) {
            s->worker->stats.mime_depth_limit++;
            part_reset(p);
            m->phase = MIME_EPILOGUE;
            return;
        }
        struct mail_mime_level *lv = &m->stack[m->depth++];
        lv->boundary_len = p->boundary_len;
        lv->is_rfc822 = false;
        memcpy(lv->boundary, p->boundary, p->boundary_len);
        part_reset(p);
        m->phase = MIME_PREAMBLE;
        return;
    }
    if (p->is_rfc822 && !p->disp_attachment && !p->has_filename && !p->has_name) {
        if (m->depth >= MAIL_MIME_DEPTH_MAX) {
            s->worker->stats.mime_depth_limit++;
            part_reset(p);
            m->phase = MIME_EPILOGUE;
            return;
        }
        struct mail_mime_level *lv = &m->stack[m->depth++];
        lv->boundary_len = 0U;
        lv->is_rfc822 = true;
        part_reset(p);
        m->phase = MIME_HEADERS;
        s->hdr.id = 0U;
        s->hdr.len = 0U;
        s->hdr.overflow = false;
        return;
    }
    part_open(s);
    m->phase = MIME_BODY;
}

void mail_mime_headers_end(struct mail_session *s, uint8_t dir, int idx)
{
    struct mail_mime *m = &s->mime;
    if (!m->active || m->txn != idx) {
        mail_mime_begin(s, dir, idx);
    }
    m->dir = dir & 1U;
    s->worker->stats.mime_parts++;
    enter_body(s);
}

/* 检查当前行是否匹配栈中某层 multipart boundary（由内向外）；返回匹配层号，不匹配返回 -1。 */
static int match_boundary(const struct mail_mime *m, const char *line, uint32_t len, bool *is_close)
{
    if (m->depth == 0U || len < 3U || line[0] != '-' || line[1] != '-') {
        return -1;
    }
    for (int k = (int)m->depth - 1; k >= 0; k--) {
        const struct mail_mime_level *lv = &m->stack[k];
        if (lv->is_rfc822 || lv->boundary_len == 0U) {
            continue;
        }
        const uint32_t need = 2U + (uint32_t)lv->boundary_len;
        if (len < need || memcmp(line + 2, lv->boundary, lv->boundary_len) != 0) {
            continue;
        }
        uint32_t pos = need;
        bool close = false;
        if (pos + 2U <= len && line[pos] == '-' && line[pos + 1U] == '-') {
            close = true;
            pos += 2U;
        }
        while (pos < len && is_wsp(line[pos])) {
            pos++;
        }
        if (pos == len) {
            *is_close = close;
            return k;
        }
    }
    return -1;
}

static void note_decode_error(struct mail_session *s)
{
    struct mail_mime_part *p = &s->mime.part;
    if ((p->file_flags & MAIL_FILE_F_ERROR) == 0U) {
        p->file_flags |= MAIL_FILE_F_ERROR;
        s->worker->stats.mime_decode_errors++;
    }
}

static void decode_base64_chunk(struct mail_session *s, const char *data, uint32_t len)
{
    struct mail_mime_part *p = &s->mime.part;
    uint8_t out[512];
    uint32_t o = 0U;
    for (uint32_t i = 0U; i < len; i++) {
        const uint8_t c = (uint8_t)data[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }
        if (c == '=') {
            p->b64_pad = true;
            p->b64_bits = 0U;
            p->b64_acc = 0U;
            continue;
        }
        if (p->b64_pad) {
            note_decode_error(s);
            continue;
        }
        const int v = b64_val(c);
        if (v < 0) {
            note_decode_error(s);
            continue;
        }
        p->b64_acc = (p->b64_acc << 6U) | (uint32_t)v;
        p->b64_bits = (uint8_t)(p->b64_bits + 6U);
        if (p->b64_bits >= 8U) {
            p->b64_bits = (uint8_t)(p->b64_bits - 8U);
            out[o++] = (uint8_t)(p->b64_acc >> p->b64_bits);
            if (o == sizeof(out)) {
                deliver_decoded(s, out, o);
                o = 0U;
            }
        }
    }
    if (o != 0U) {
        deliver_decoded(s, out, o);
    }
}

static void decode_qp_line(struct mail_session *s, const char *line, uint32_t len, bool had_cr,
                           bool has_lf)
{
    struct mail_mime_part *p = &s->mime.part;
    uint32_t eff = len;
    bool soft = false;
    if (has_lf) {
        uint32_t t = len;
        while (t > 0U && is_wsp(line[t - 1U])) {
            t--;
        }
        if (t > 0U && line[t - 1U] == '=') {
            soft = true;
            eff = t - 1U;
        }
    }
    uint8_t out[MAIL_LINE_MAX];
    uint32_t o = 0U;
    for (uint32_t i = 0U; i < eff; i++) {
        if (line[i] == '=') {
            if (i + 2U < eff && hex_val((uint8_t)line[i + 1U]) >= 0 &&
                hex_val((uint8_t)line[i + 2U]) >= 0) {
                const unsigned hi = (unsigned)hex_val((uint8_t)line[i + 1U]);
                const unsigned lo = (unsigned)hex_val((uint8_t)line[i + 2U]);
                out[o++] = (uint8_t)((hi << 4U) | lo);
                i += 2U;
            } else {
                note_decode_error(s);
                out[o++] = '=';
            }
        } else {
            out[o++] = (uint8_t)line[i];
        }
        if (o == sizeof(out)) {
            deliver_decoded(s, out, o);
            o = 0U;
        }
    }
    if (o != 0U) {
        deliver_decoded(s, out, o);
    }
    if (has_lf && !soft) {
        p->pending_crlf = true;
        p->prev_had_cr = had_cr;
    }
}

static void sub_hdr_finish(struct mail_session *s)
{
    struct mail_hdr *h = &s->hdr;
    if (h->id != 0U) {
        const char *v = h->buf;
        const uint32_t n = mail_trim(&v, h->len);
        mail_mime_header(s, s->mime.txn, (enum mail_mime_hdr_kind)h->id, v, n);
    }
    h->id = 0U;
    h->len = 0U;
    h->overflow = false;
}

static void sub_hdr_append(struct mail_hdr *h, const char *data, uint32_t length)
{
    const uint32_t room = MAIL_HDR_MAX - h->len;
    const uint32_t n = length < room ? length : room;
    memcpy(h->buf + h->len, data, n);
    h->len = (uint16_t)(h->len + n);
    h->overflow |= n < length;
}

static void sub_hdr_line(struct mail_session *s, const char *line, uint32_t length)
{
    struct mail_hdr *h = &s->hdr;
    if (length == 0U) {
        sub_hdr_finish(s);
        enter_body(s);
        return;
    }
    if (line[0] == ' ' || line[0] == '\t') {
        if (h->id != 0U) {
            sub_hdr_append(h, line, length);
        }
        return;
    }
    sub_hdr_finish(s);
    const char *colon = memchr(line, ':', length);
    if (colon == NULL || colon == line || colon - line > 64) {
        return;
    }
    const uint32_t nlen = (uint32_t)(colon - line);
    uint8_t id = 0U;
    if (mail_word_eq(line, nlen, "Content-Type")) {
        id = MAIL_MIME_HDR_CT;
    } else if (mail_word_eq(line, nlen, "Content-Transfer-Encoding")) {
        id = MAIL_MIME_HDR_CTE;
    } else if (mail_word_eq(line, nlen, "Content-Disposition")) {
        id = MAIL_MIME_HDR_CD;
    }
    h->id = id;
    h->len = 0U;
    h->overflow = false;
    if (id != 0U) {
        sub_hdr_append(h, colon + 1, length - nlen - 1U);
    }
}

void mail_mime_chunk(struct mail_session *s, uint8_t dir, int idx, const char *data,
                     uint32_t length)
{
    struct mail_mime *m = &s->mime;
    if (!m->active || m->txn != idx || m->dir != (dir & 1U) || length == 0U) {
        return;
    }
    m->in_long_line = true;
    if (m->phase != MIME_BODY) {
        return;
    }
    flush_pending_crlf(s);
    switch (m->part.cte) {
    case MAIL_CTE_BASE64:
        decode_base64_chunk(s, data, length);
        break;
    case MAIL_CTE_QUOTED_PRINTABLE:
        decode_qp_line(s, data, length, false, false);
        break;
    default:
        deliver_decoded(s, (const uint8_t *)data, length);
        break;
    }
}

void mail_mime_line(struct mail_session *s, uint8_t dir, int idx, const char *line, uint32_t length,
                    bool had_cr, bool has_lf)
{
    struct mail_mime *m = &s->mime;
    if (!m->active || m->txn != idx || m->dir != (dir & 1U)) {
        return;
    }
    const bool cont_long = m->in_long_line;
    if (has_lf) {
        m->in_long_line = false;
    }
    /* 非超长行首时优先检测 multipart 边界（允许从内层跳回外层）。 */
    if (!cont_long && m->depth > 0U && m->phase != MIME_IDLE) {
        bool is_close = false;
        const int k = match_boundary(m, line, length, &is_close);
        if (k >= 0) {
            if (m->phase == MIME_HEADERS) {
                sub_hdr_finish(s);
            } else if (m->phase == MIME_BODY) {
                const bool jumped = (unsigned)k + 1U < m->depth;
                part_close(s, jumped, false);
            }
            m->depth = (uint8_t)(k + 1);
            if (is_close) {
                m->depth = (uint8_t)k;
                part_reset(&m->part);
                m->phase = MIME_EPILOGUE;
            } else {
                part_reset(&m->part);
                m->phase = MIME_HEADERS;
                s->hdr.id = 0U;
                s->hdr.len = 0U;
                s->hdr.overflow = false;
                s->worker->stats.mime_parts++;
            }
            return;
        }
    }
    if (m->phase == MIME_HEADERS) {
        if (!cont_long) {
            sub_hdr_line(s, line, length);
        }
        return;
    }
    if (m->phase != MIME_BODY) {
        return;
    }
    flush_pending_crlf(s);
    switch (m->part.cte) {
    case MAIL_CTE_BASE64:
        decode_base64_chunk(s, line, length);
        break;
    case MAIL_CTE_QUOTED_PRINTABLE:
        decode_qp_line(s, line, length, had_cr, has_lf);
        break;
    default:
        deliver_decoded(s, (const uint8_t *)line, length);
        if (has_lf) {
            m->part.pending_crlf = true;
            m->part.prev_had_cr = had_cr;
        }
        break;
    }
}

void mail_mime_gap(struct mail_session *s, uint8_t dir)
{
    struct mail_mime *m = &s->mime;
    if (!m->active || m->dir != (dir & 1U)) {
        return;
    }
    m->in_long_line = false;
    m->partial_len = 0U;
    if (m->phase == MIME_BODY) {
        m->part.file_flags |= MAIL_FILE_F_GAP | MAIL_FILE_F_TRUNCATED;
        m->part.pending_crlf = false;
    }
}

void mail_mime_finish(struct mail_session *s, int idx, bool truncated)
{
    struct mail_mime *m = &s->mime;
    if (!m->active || m->txn != idx) {
        return;
    }
    if (m->partial_len != 0U) {
        const uint16_t plen = m->partial_len;
        m->partial_len = 0U;
        mail_mime_line(s, m->dir, idx, m->partial, plen, false, false);
    }
    if (m->phase == MIME_BODY) {
        const bool unclosed_mp = m->depth > 0U && !m->stack[m->depth - 1U].is_rfc822;
        part_close(s, truncated || unclosed_mp, true);
    }
    mail_mime_reset(s);
}
