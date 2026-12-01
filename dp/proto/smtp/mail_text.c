/* 邮件文本工具：信头展开、地址列表、Base64 与 RFC 2047 编码字解码。author : devin_ai */

#include "mail_int.h"

#include <string.h>

enum hdr_id {
    HDR_NONE,
    HDR_FROM,
    HDR_TO,
    HDR_CC,
    HDR_SUBJECT,
    HDR_MESSAGE_ID,
    HDR_DATE,
    HDR_X_MAILER,
    HDR_CONTENT_TYPE,
    HDR_CONTENT_TRANSFER_ENCODING,
    HDR_CONTENT_DISPOSITION
};

static char upper(char c) { return c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c; }

static bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

bool mail_word_eq(const char *data, uint32_t length, const char *word)
{
    uint32_t i = 0U;
    for (; i < length && word[i] != '\0'; i++) {
        if (upper(data[i]) != upper(word[i])) {
            return false;
        }
    }
    return i == length && word[i] == '\0';
}

uint32_t mail_trim(const char **data, uint32_t length)
{
    const char *p = *data;
    while (length != 0U && is_space(p[0])) {
        p++;
        length--;
    }
    while (length != 0U && is_space(p[length - 1U])) {
        length--;
    }
    *data = p;
    return length;
}

uint32_t mail_token(const char *data, uint32_t length, uint32_t *pos, const char **token)
{
    uint32_t i = *pos;
    while (i < length && (data[i] == ' ' || data[i] == '\t')) {
        i++;
    }
    const uint32_t start = i;
    while (i < length && data[i] != ' ' && data[i] != '\t') {
        i++;
    }
    *pos = i;
    *token = data + start;
    return i - start;
}

uint32_t mail_angle_addr(const char *data, uint32_t length, const char **addr)
{
    const char *lt = length == 0U ? NULL : memchr(data, '<', length);
    if (lt != NULL) {
        const uint32_t left = length - (uint32_t)(lt - data) - 1U;
        const char *gt = left == 0U ? NULL : memchr(lt + 1, '>', left);
        *addr = lt + 1;
        return gt == NULL ? left : (uint32_t)(gt - lt - 1);
    }
    uint32_t pos = 0U;
    return mail_token(data, length, &pos, addr);
}

static int b64_value(uint8_t c)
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

uint32_t mail_base64_decode(const uint8_t *in, uint32_t length, uint8_t *out, uint32_t capacity)
{
    uint32_t acc = 0U, bits = 0U, o = 0U;
    for (uint32_t i = 0U; i < length; i++) {
        const uint8_t c = in[i];
        if (c == '=') {
            break;
        }
        if (is_space((char)c)) {
            continue;
        }
        const int v = b64_value(c);
        if (v < 0) {
            return 0U;
        }
        acc = (acc << 6U) | (uint32_t)v;
        bits += 6U;
        if (bits >= 8U) {
            bits -= 8U;
            if (o >= capacity) {
                return o;
            }
            out[o++] = (uint8_t)(acc >> bits);
        }
    }
    return o;
}

static int hex(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = (uint8_t)upper((char)c);
    return c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

enum charset { CS_UTF8, CS_LATIN1, CS_OTHER };

static enum charset charset_of(const uint8_t *name, uint32_t length)
{
    /* RFC 2231 语言后缀 "*lang" 忽略。 */
    const uint8_t *star = memchr(name, '*', length);
    if (star != NULL) {
        length = (uint32_t)(star - name);
    }
    const char *n = (const char *)name;
    if (mail_word_eq(n, length, "UTF-8") || mail_word_eq(n, length, "UTF8") ||
        mail_word_eq(n, length, "US-ASCII")) {
        return CS_UTF8;
    }
    if (mail_word_eq(n, length, "ISO-8859-1") || mail_word_eq(n, length, "LATIN1")) {
        return CS_LATIN1;
    }
    return CS_OTHER;
}

/* 解码一个编码字的文本部分；返回写入字节数，失败返回 UINT32_MAX。 */
static uint32_t decode_word(enum charset cs, uint8_t enc, const uint8_t *text, uint32_t length,
                            uint8_t *out, uint32_t capacity)
{
    uint8_t tmp[MAIL_HDR_MAX];
    uint32_t n = 0U;
    if (enc == 'B') {
        n = mail_base64_decode(text, length, tmp, sizeof(tmp));
        if (n == 0U && length != 0U) {
            return UINT32_MAX;
        }
    } else {
        for (uint32_t i = 0U; i < length && n < sizeof(tmp); i++) {
            if (text[i] == '_') {
                tmp[n++] = ' ';
            } else if (text[i] == '=' && i + 2U < length && hex(text[i + 1U]) >= 0 &&
                       hex(text[i + 2U]) >= 0) {
                const unsigned hi = (unsigned)hex(text[i + 1U]);
                const unsigned lo = (unsigned)hex(text[i + 2U]);
                tmp[n++] = (uint8_t)(hi << 4U | lo);
                i += 2U;
            } else {
                tmp[n++] = text[i];
            }
        }
    }
    uint32_t o = 0U;
    for (uint32_t i = 0U; i < n; i++) {
        if (cs == CS_LATIN1 && tmp[i] >= 0x80U) {
            if (o + 2U > capacity) {
                break;
            }
            out[o++] = (uint8_t)(0xc0U | tmp[i] >> 6U);
            out[o++] = (uint8_t)(0x80U | (tmp[i] & 0x3fU));
        } else {
            if (o >= capacity) {
                break;
            }
            out[o++] = tmp[i];
        }
    }
    return o;
}

/* 解析 "=?charset?B|Q?text?="；成功返回编码字总长度，否则 0。 */
static uint32_t match_word(const uint8_t *in, uint32_t length, const uint8_t **cs, uint32_t *cs_len,
                           uint8_t *enc, const uint8_t **text, uint32_t *text_len)
{
    if (length < 8U || in[0] != '=' || in[1] != '?') {
        return 0U;
    }
    uint32_t i = 2U;
    while (i < length && i < 66U && in[i] != '?' && !is_space((char)in[i])) {
        i++;
    }
    if (i == 2U || i + 3U >= length || in[i] != '?' || in[i + 2U] != '?') {
        return 0U;
    }
    *cs = in + 2;
    *cs_len = i - 2U;
    *enc = (uint8_t)upper((char)in[i + 1U]);
    if (*enc != 'B' && *enc != 'Q') {
        return 0U;
    }
    const uint32_t start = i + 3U;
    for (uint32_t k = start; k + 1U < length; k++) {
        if (is_space((char)in[k])) {
            return 0U;
        }
        if (in[k] == '?' && in[k + 1U] == '=') {
            *text = in + start;
            *text_len = k - start;
            return k + 2U;
        }
    }
    return 0U;
}

uint32_t mail_decode_words(const uint8_t *in, uint32_t length, uint8_t *out, uint32_t capacity)
{
    uint32_t i = 0U, o = 0U, ws_mark = 0U;
    bool after_word = false, in_ws = false;
    while (i < length && o < capacity) {
        const uint8_t *cs, *text;
        uint32_t cs_len, text_len;
        uint8_t enc;
        const uint32_t w = match_word(in + i, length - i, &cs, &cs_len, &enc, &text, &text_len);
        if (w != 0U) {
            const enum charset set = charset_of(cs, cs_len);
            uint32_t n = UINT32_MAX;
            if (set != CS_OTHER) {
                if (after_word && in_ws) {
                    /* 相邻编码字之间的空白不输出（RFC 2047 6.2）。 */
                    o = ws_mark;
                }
                n = decode_word(set, enc, text, text_len, out + o, capacity - o);
            }
            if (n == UINT32_MAX) {
                /* 不支持的字符集保留原文。 */
                n = w < capacity - o ? w : capacity - o;
                memcpy(out + o, in + i, n);
                after_word = false;
            } else {
                after_word = true;
            }
            o += n;
            i += w;
            in_ws = false;
            continue;
        }
        if (in[i] == ' ' || in[i] == '\t') {
            if (!in_ws) {
                ws_mark = o;
                in_ws = true;
            }
        } else {
            after_word = in_ws = false;
        }
        out[o++] = in[i++];
    }
    return o;
}

static enum hdr_id header_id(const char *name, uint32_t length)
{
    static const struct {
        const char *name;
        enum hdr_id id;
    } names[] = {
        {"From", HDR_FROM},
        {"To", HDR_TO},
        {"Cc", HDR_CC},
        {"Subject", HDR_SUBJECT},
        {"Message-ID", HDR_MESSAGE_ID},
        {"Date", HDR_DATE},
        {"X-Mailer", HDR_X_MAILER},
        {"Content-Type", HDR_CONTENT_TYPE},
        {"Content-Transfer-Encoding", HDR_CONTENT_TRANSFER_ENCODING},
        {"Content-Disposition", HDR_CONTENT_DISPOSITION},
    };
    for (unsigned i = 0U; i < RTE_DIM(names); i++) {
        if (mail_word_eq(name, length, names[i].name)) {
            return names[i].id;
        }
    }
    return HDR_NONE;
}

static void hdr_append(struct mail_hdr *h, const char *data, uint32_t length)
{
    const uint32_t room = MAIL_HDR_MAX - h->len;
    const uint32_t n = length < room ? length : room;
    memcpy(h->buf + h->len, data, n);
    h->len = (uint16_t)(h->len + n);
    h->overflow |= n < length;
}

void mail_hdr_line(struct mail_session *s, int idx, const char *line, uint32_t length)
{
    struct mail_hdr *h = &s->hdr;
    mail_inspect(s, s->proto == MAIL_SMTP ? 0U : 1U, MAIL_BUF_HEADER, line, length);
    if (line[0] == ' ' || line[0] == '\t') {
        /* 折行续行：去掉 CRLF 保留前导空白（RFC 5322 2.2.3）。 */
        if (h->id != HDR_NONE) {
            hdr_append(h, line, length);
        }
        return;
    }
    mail_hdr_finish(s, idx);
    const char *colon = memchr(line, ':', length);
    if (colon == NULL || colon == line || colon - line > 64) {
        return;
    }
    h->id = (uint8_t)header_id(line, (uint32_t)(colon - line));
    h->len = 0U;
    h->overflow = false;
    if (h->id != HDR_NONE) {
        hdr_append(h, colon + 1, length - (uint32_t)(colon - line) - 1U);
    }
}

/* 取地址项中的邮箱：优先尖括号内，否则去掉注释后的裸地址。 */
static void add_item(struct mail_session *s, int idx, enum hdr_id id, const char *p, uint32_t n)
{
    char addr[MAIL_HDR_MAX];
    uint32_t o = 0U, depth = 0U;
    bool quoted = false;
    const char *angle = NULL;
    uint32_t angle_len = 0U;
    for (uint32_t i = 0U; i < n; i++) {
        const char c = p[i];
        if (quoted) {
            if (c == '\\') {
                i++;
            } else if (c == '"') {
                quoted = false;
            }
        } else if (c == '"' && depth == 0U) {
            quoted = true;
        } else if (c == '(') {
            depth++;
        } else if (c == ')' && depth != 0U) {
            depth--;
        } else if (depth == 0U && c == '<') {
            const char *gt = memchr(p + i + 1U, '>', n - i - 1U);
            angle = p + i + 1U;
            angle_len = gt == NULL ? n - i - 1U : (uint32_t)(gt - angle);
            break;
        } else if (depth == 0U && o < sizeof(addr)) {
            addr[o++] = c;
        }
    }
    const char *a = angle != NULL ? angle : addr;
    uint32_t len = mail_trim(&a, angle != NULL ? angle_len : o);
    if (len == 0U) {
        return;
    }
    if (id == HDR_FROM) {
        mail_txn_set(s, idx, MAIL_F_FROM, a, len);
    } else {
        mail_txn_addr(s, idx, id == HDR_CC, a, len);
    }
}

/* 按逗号切分地址列表，跳过引号、注释、尖括号内的逗号与组名。 */
static void address_list(struct mail_session *s, int idx, enum hdr_id id, const char *v, uint32_t n)
{
    uint32_t start = 0U, depth = 0U;
    bool quoted = false, angle = false;
    for (uint32_t i = 0U; i <= n; i++) {
        const char c = i < n ? v[i] : ',';
        if (quoted) {
            if (c == '\\') {
                i++;
            } else if (c == '"' || i == n) {
                quoted = false;
            }
            if (i < n) {
                continue;
            }
        }
        if (c == '"' && depth == 0U && !angle) {
            quoted = true;
        } else if (c == '(') {
            depth++;
        } else if (c == ')' && depth != 0U) {
            depth--;
        } else if (c == '<' && depth == 0U) {
            angle = true;
        } else if (c == '>') {
            angle = false;
        } else if (c == ':' && depth == 0U && !angle) {
            start = i + 1U;
        } else if ((c == ',' || c == ';') && depth == 0U && !angle) {
            if (i > start) {
                add_item(s, idx, id, v + start, i - start);
            }
            start = i + 1U;
            if (id == HDR_FROM) {
                return;
            }
        }
    }
}

void mail_hdr_join(struct mail_session *s, const char *line, uint32_t length)
{
    struct mail_hdr *h = &s->hdr;
    h->partial = false;
    if (length != 0U && h->id != HDR_NONE) {
        hdr_append(h, line, length);
    }
}

void mail_hdr_finish(struct mail_session *s, int idx)
{
    struct mail_hdr *h = &s->hdr;
    const enum hdr_id id = (enum hdr_id)h->id;
    h->id = HDR_NONE;
    if (id == HDR_NONE || idx < 0 || idx >= (int)MAIL_TXN_MAX || !s->txn[idx].active) {
        h->len = 0U;
        return;
    }
    const char *v = h->buf;
    const uint32_t n = mail_trim(&v, h->len);
    uint8_t text[MAIL_HDR_MAX];
    switch (id) {
    case HDR_FROM:
    case HDR_CC:
        address_list(s, idx, id, v, n);
        break;
    case HDR_TO:
        /* SMTP 以信封 RCPT 为准，信头 To 仅在无信封收件人时使用。 */
        if (!s->txn[idx].to_env) {
            address_list(s, idx, id, v, n);
        }
        break;
    case HDR_SUBJECT:
    case HDR_X_MAILER: {
        const uint32_t m = mail_decode_words((const uint8_t *)v, n, text, sizeof(text));
        mail_txn_set(s, idx, id == HDR_SUBJECT ? MAIL_F_SUBJECT : MAIL_F_X_MAILER,
                     (const char *)text, m);
        if (h->overflow) {
            s->txn[idx].trunc[id == HDR_SUBJECT ? MAIL_F_SUBJECT : MAIL_F_X_MAILER] = true;
        }
        break;
    }
    case HDR_CONTENT_TYPE:
        mail_mime_header(s, idx, MAIL_MIME_HDR_CT, v, n);
        break;
    case HDR_CONTENT_TRANSFER_ENCODING:
        mail_mime_header(s, idx, MAIL_MIME_HDR_CTE, v, n);
        break;
    case HDR_CONTENT_DISPOSITION:
        mail_mime_header(s, idx, MAIL_MIME_HDR_CD, v, n);
        break;
    default:
        mail_txn_set(s, idx, id == HDR_DATE ? MAIL_F_DATE : MAIL_F_MESSAGE_ID, v, n);
        break;
    }
    h->len = 0U;
}
