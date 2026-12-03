/* author : devin_ai */
#include "http2_internal.h"

#include <stddef.h>
#include <string.h>

enum entry { ENTRY_START, ENTRY_UPGRADE, ENTRY_H2, ENTRY_STOP };
enum frame_type {
    FRAME_DATA,
    FRAME_HEADERS,
    FRAME_PRIORITY,
    FRAME_RST,
    FRAME_SETTINGS,
    FRAME_PUSH,
    FRAME_PING,
    FRAME_GOAWAY,
    FRAME_WINDOW,
    FRAME_CONT,
};

#define FLAG_END 0x01U
#define FLAG_HEADERS 0x04U
#define FLAG_PADDED 0x08U
#define FLAG_PRIORITY 0x20U
#define FRAME_DEFAULT 16384U
#define STREAM_ID_MASK UINT32_C(0x7fffffff)

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24U | (uint32_t)p[1] << 16U | (uint32_t)p[2] << 8U | p[3];
}

static struct http2_stream *find(struct http2_session *s, uint32_t id)
{
    if (id != 0U) {
        for (unsigned i = 0U; i < HTTP2_STREAM_MAX; ++i) {
            if (s->streams[i].id == id) {
                return &s->streams[i];
            }
        }
    }
    return NULL;
}

static struct http2_stream *open_stream(struct http2_session *s, uint32_t id, uint64_t tsc)
{
    const unsigned origin = id & 1U;
    if (id <= s->largest[origin]) {
        return NULL;
    }
    s->largest[origin] = id;
    struct http2_stream *slot = &s->streams[0];
    for (unsigned i = 0U; i < HTTP2_STREAM_MAX; ++i) {
        struct http2_stream *t = &s->streams[i];
        if (t->id == 0U) {
            slot = t;
            break;
        }
        if (t->seq < slot->seq) {
            slot = t;
        }
    }
    if (slot->id != 0U) {
        ++s->stats.evicted;
        http2_emit(s, slot, HTTP_TXN_INCOMPLETE);
    }
    for (unsigned d = 0U; d < 2U; ++d) {
        if (s->latest[d] == slot) {
            s->latest[d] = NULL;
        }
    }
    memset(slot, 0, offsetof(struct http2_stream, normalized_uri));
    slot->normalized_len = 0U;
    slot->hostname_len = 0U;
    slot->inflate[0] = -1;
    slot->inflate[1] = -1;
    slot->id = id;
    slot->seq = ++s->next_seq;
    slot->started = tsc;
    return slot;
}

static void close_side(struct http2_session *s, struct http2_stream *t, unsigned d)
{
    http2_body_end(s, t, d);
    t->ended |= (uint8_t)(1U << d);
    if (t->ended == 3U) {
        http2_emit(s, t,
                   (t->seen & 1U) != 0U && t->status != 0U ? HTTP_TXN_COMPLETE
                                                           : HTTP_TXN_INCOMPLETE);
    }
}

void http2_init(struct http2_session *s, const struct http2_config *cfg, uint64_t id)
{
    static const struct http2_config defaults;
    memset(s, 0, offsetof(struct http2_session, dir));
    s->cfg = cfg != NULL ? cfg : &defaults;
    s->session_id = id;
    for (unsigned d = 0U; d < 2U; ++d) {
        struct http2_direction *p = &s->dir[d];
        memset(p, 0, offsetof(struct http2_direction, hpack));
        hpack_init(&p->hpack);
        p->first = true;
        p->max_frame = FRAME_DEFAULT;
    }
    for (unsigned i = 0U; i < HTTP2_STREAM_MAX; ++i) {
        s->streams[i].id = 0U;
    }
}

void http2_end(struct http2_session *s, enum http_txn_state reason)
{
    if (s == NULL || s->entry == ENTRY_STOP) {
        return;
    }
    for (unsigned i = 0U; i < HTTP2_STREAM_MAX; ++i) {
        struct http2_stream *oldest = NULL;
        for (unsigned j = 0U; j < HTTP2_STREAM_MAX; ++j) {
            struct http2_stream *t = &s->streams[j];
            if (t->id != 0U && (oldest == NULL || t->seq < oldest->seq)) {
                oldest = t;
            }
        }
        if (oldest == NULL) {
            break;
        }
        http2_emit(s, oldest, reason);
    }
    s->entry = ENTRY_STOP;
    s->latest[0] = NULL;
    s->latest[1] = NULL;
}

void http2_gap(struct http2_session *s, uint32_t length)
{
    if (s != NULL && s->entry != ENTRY_STOP && length != 0U) {
        ++s->stats.gaps;
        http2_end(s, HTTP_TXN_GAP);
    }
}

bool http2_setting_read(struct http2_setting *s, const uint8_t *p)
{
    const uint16_t id = (uint16_t)((uint16_t)p[0] << 8U | p[1]);
    const uint32_t v = read32(p + 2U);
    switch (id) {
    case 1U:
        if (!s->has_table || v < s->table_min) {
            s->table_min = v;
        }
        s->has_table = true;
        s->table_size = v;
        break;
    case 2U:
    case 8U:
    case 9U:
        return v <= 1U;
    case 4U:
        return v <= STREAM_ID_MASK;
    case 5U:
        if (v < FRAME_DEFAULT || v > UINT32_C(0xffffff)) {
            return false;
        }
        s->frame_size = v;
        break;
    default:
        break;
    }
    return true;
}

static void apply_setting(struct http2_direction *d, const struct http2_setting *s)
{
    if (s->has_table) {
        hpack_allow(&d->hpack, s->table_min);
        hpack_allow(&d->hpack, s->table_size);
    }
    if (s->frame_size != 0U) {
        d->max_frame = s->frame_size;
    }
}

static enum proto_parse_status finish_block(struct http2_session *s, unsigned d, uint64_t now)
{
    struct http2_direction *p = &s->dir[d];
    const unsigned dir = p->push ? PKT_DIR_C2S : d;
    const unsigned bit = 1U << dir;
    struct http2_stream *t = find(s, p->target);
    const bool new_request = dir == PKT_DIR_C2S && (p->push || (p->target & 1U) != 0U);
    if (t == NULL && new_request) {
        t = open_stream(s, p->target, now);
    }
    struct http2_fields f = {
        .s = s, .stream = t, .dir = (uint8_t)dir, .trailer = t != NULL && (t->seen & bit) != 0U};
    if (!hpack_decode(&p->hpack, p->block, p->block_len, http2_field, &f)) {
        return p->hpack.allowed > HPACK_TABLE_CAP ? PROTO_PARSE_LIMIT : PROTO_PARSE_REJECT;
    }
    p->continuation = 0U;
    if (t == NULL) {
        return PROTO_PARSE_OK;
    }
    if (f.limited) {
        ++s->stats.limited;
        http2_emit(s, t, HTTP_TXN_INCOMPLETE);
    } else if (f.bad || (!f.trailer && (f.pseudo & (dir == PKT_DIR_C2S ? 1U : 16U)) == 0U) ||
               (f.trailer && (p->block_flags & FLAG_END) == 0U) || (t->ended & bit) != 0U ||
               (f.interim && (p->block_flags & FLAG_END) != 0U)) {
        ++s->stats.malformed;
        http2_emit(s, t, HTTP_TXN_INCOMPLETE);
    } else if (!f.interim) {
        if (!f.trailer) {
            t->seen |= (uint8_t)bit;
            if (dir == PKT_DIR_S2C) {
                t->response = now;
            }
            http2_headers(&f);
        }
        if ((p->block_flags & FLAG_END) != 0U || p->push) {
            close_side(s, t, dir);
        }
    }
    return PROTO_PARSE_OK;
}

static enum proto_parse_status frame_start(struct http2_direction *p)
{
    const uint8_t *h = p->frame;
    p->length = (uint32_t)h[0] << 16U | (uint32_t)h[1] << 8U | h[2];
    p->type = h[3];
    p->flags = h[4];
    p->stream = read32(h + 5U) & STREAM_ID_MASK;
    p->left = p->length;
    p->prefix_len = 0U;
    p->prefix_need = 0U;
    p->skip = 0U;
    p->padded = false;
    const bool connection = p->stream == 0U;
    const bool ack = (p->flags & FLAG_END) != 0U;
    if (p->length > p->max_frame || (p->first && (p->type != FRAME_SETTINGS || ack)) ||
        (p->continuation != 0U && p->type != FRAME_CONT)) {
        return PROTO_PARSE_REJECT;
    }
    p->first = false;
    switch (p->type) {
    case FRAME_DATA:
    case FRAME_HEADERS:
    case FRAME_PUSH:
        if (connection) {
            return PROTO_PARSE_REJECT;
        }
        p->padded = (p->flags & FLAG_PADDED) != 0U;
        p->prefix_need = p->padded ? 1U : 0U;
        if (p->type != FRAME_DATA) {
            p->block_len = 0U;
            p->target = p->stream;
            p->block_flags = p->flags;
            p->push = p->type == FRAME_PUSH;
            p->prefix_need += p->push ? 4U : (p->flags & FLAG_PRIORITY) != 0U ? 5U : 0U;
        }
        break;
    case FRAME_CONT:
        if (connection || p->stream != p->continuation) {
            return PROTO_PARSE_REJECT;
        }
        break;
    case FRAME_SETTINGS:
        if (!connection || (ack ? p->length != 0U : p->length % 6U != 0U)) {
            return PROTO_PARSE_REJECT;
        }
        p->received = (struct http2_setting){0};
        break;
    case FRAME_RST:
    case FRAME_PRIORITY:
        if (connection || p->length != (p->type == FRAME_RST ? 4U : 5U)) {
            return PROTO_PARSE_REJECT;
        }
        break;
    case FRAME_GOAWAY:
        if (!connection || p->length < 8U) {
            return PROTO_PARSE_REJECT;
        }
        p->prefix_need = 4U;
        break;
    case FRAME_PING:
        if (!connection || p->length != 8U) {
            return PROTO_PARSE_REJECT;
        }
        break;
    case FRAME_WINDOW:
        if (p->length != 4U) {
            return PROTO_PARSE_REJECT;
        }
        break;
    default:
        break;
    }
    return p->prefix_need <= p->left ? PROTO_PARSE_OK : PROTO_PARSE_REJECT;
}

static enum proto_parse_status frame_end(struct http2_session *s, unsigned d, uint64_t now)
{
    struct http2_direction *p = &s->dir[d];
    struct http2_direction *peer = &s->dir[d ^ 1U];
    p->used = 0U;
    switch (p->type) {
    case FRAME_SETTINGS:
        if ((p->flags & FLAG_END) != 0U) {
            if (peer->settings_count == 0U) {
                return PROTO_PARSE_REJECT;
            }
            apply_setting(p, &peer->pending[peer->settings_head]);
            peer->settings_head = (uint8_t)((peer->settings_head + 1U) % HTTP2_SETTINGS_MAX);
            --peer->settings_count;
        } else {
            if (p->settings_count >= HTTP2_SETTINGS_MAX) {
                return PROTO_PARSE_LIMIT;
            }
            const unsigned i = (p->settings_head + p->settings_count) % HTTP2_SETTINGS_MAX;
            p->pending[i] = p->received;
            ++p->settings_count;
        }
        break;
    case FRAME_HEADERS:
    case FRAME_PUSH:
    case FRAME_CONT:
        if ((p->flags & FLAG_HEADERS) != 0U) {
            return finish_block(s, d, now);
        }
        p->continuation = p->stream;
        break;
    case FRAME_DATA:
    case FRAME_RST: {
        struct http2_stream *t = find(s, p->stream);
        if (t != NULL) {
            if (p->type == FRAME_RST) {
                http2_emit(s, t, HTTP_TXN_INCOMPLETE);
            } else if ((p->flags & FLAG_END) != 0U) {
                close_side(s, t, d);
            }
        }
        break;
    }
    case FRAME_GOAWAY: {
        const uint32_t last = read32(p->frame) & STREAM_ID_MASK;
        for (unsigned i = 0U; i < HTTP2_STREAM_MAX; ++i) {
            struct http2_stream *t = &s->streams[i];
            if (t->id > last && (t->id & 1U) == d) {
                http2_emit(s, t, HTTP_TXN_INCOMPLETE);
            }
        }
        break;
    }
    default:
        break;
    }
    return PROTO_PARSE_OK;
}

static enum proto_parse_status payload(struct http2_session *s, const uint8_t *p, uint32_t *n,
                                       unsigned d)
{
    struct http2_direction *f = &s->dir[d];
    const uint32_t chunk = RTE_MIN(*n, f->left);
    uint32_t consumed = 0U;
    if (f->prefix_len < f->prefix_need) {
        consumed = RTE_MIN(chunk, (uint32_t)(f->prefix_need - f->prefix_len));
        memcpy(f->frame + f->prefix_len, p, consumed);
        f->prefix_len += (uint8_t)consumed;
        if (f->prefix_len == f->prefix_need) {
            f->skip = f->padded ? f->frame[0] : 0U;
            if (f->skip > f->left - consumed) {
                return PROTO_PARSE_REJECT;
            }
            if (f->type == FRAME_PUSH) {
                f->target = read32(f->frame + (f->padded ? 1U : 0U)) & STREAM_ID_MASK;
                if (d != PKT_DIR_S2C || f->target == 0U || (f->target & 1U) != 0U ||
                    f->target <= s->largest[0]) {
                    return PROTO_PARSE_REJECT;
                }
            }
        }
    }
    const uint32_t take = RTE_MIN(chunk - consumed, f->left - consumed - f->skip);
    p += consumed;
    switch (f->type) {
    case FRAME_HEADERS:
    case FRAME_CONT:
    case FRAME_PUSH:
        if (take > HPACK_BLOCK_CAP - (uint32_t)f->block_len) {
            return PROTO_PARSE_LIMIT;
        }
        memcpy(f->block + f->block_len, p, take);
        f->block_len += (uint16_t)take;
        break;
    case FRAME_DATA: {
        struct http2_stream *t = find(s, f->stream);
        if (t != NULL && take != 0U && (t->seen & (1U << d)) != 0U &&
            (t->ended & (1U << d)) == 0U) {
            http2_data(s, t, (uint8_t)d, p, take);
        }
        break;
    }
    case FRAME_SETTINGS:
        for (uint32_t i = 0U; i < take; ++i) {
            f->frame[f->prefix_len++] = p[i];
            if (f->prefix_len == 6U) {
                f->prefix_len = 0U;
                if (!http2_setting_read(&f->received, f->frame)) {
                    return PROTO_PARSE_REJECT;
                }
            }
        }
        break;
    default:
        break;
    }
    f->skip -= chunk - consumed - take;
    f->left -= chunk;
    *n = chunk;
    return PROTO_PARSE_OK;
}

static enum proto_parse_status frames(struct http2_session *s, const uint8_t *p, uint32_t n,
                                      unsigned d, uint64_t now)
{
    struct http2_direction *f = &s->dir[d];
    while (n != 0U) {
        if (f->used < sizeof(f->frame)) {
            const uint32_t take = RTE_MIN(n, (uint32_t)sizeof(f->frame) - f->used);
            memcpy(f->frame + f->used, p, take);
            f->used += (uint8_t)take;
            p += take;
            n -= take;
            if (f->used < sizeof(f->frame)) {
                break;
            }
            const enum proto_parse_status start = frame_start(f);
            if (start != PROTO_PARSE_OK) {
                return start;
            }
        }
        if (f->left != 0U && n != 0U) {
            uint32_t take = n;
            const enum proto_parse_status result = payload(s, p, &take, d);
            if (result != PROTO_PARSE_OK) {
                return result;
            }
            p += take;
            n -= take;
        }
        if (f->left == 0U) {
            const enum proto_parse_status result = frame_end(s, d, now);
            if (result != PROTO_PARSE_OK) {
                return result;
            }
        }
    }
    return f->used != 0U || f->continuation != 0U ? PROTO_PARSE_NEED_MORE : PROTO_PARSE_OK;
}

static enum proto_parse_status entry(struct http2_session *s, const uint8_t **input, uint32_t *len,
                                     unsigned d, uint64_t now)
{
    const uint8_t *p = *input;
    uint32_t n = *len;
    struct http2_direction *f = &s->dir[d];
    while (n != 0U) {
        if (s->entry == ENTRY_UPGRADE &&
            (d == PKT_DIR_C2S ? !s->upgrade_request : !s->upgrade_response)) {
            if (f->upgrade_len >= sizeof(f->upgrade)) {
                return PROTO_PARSE_LIMIT;
            }
            f->upgrade[f->upgrade_len++] = *p++;
            --n;
            if (f->upgrade_len < 4U ||
                memcmp(f->upgrade + f->upgrade_len - 4U, "\r\n\r\n", 4U) != 0) {
                continue;
            }
            if (d == PKT_DIR_S2C && s->upgrade_request &&
                http2_upgrade_interim(f->upgrade, f->upgrade_len)) {
                f->upgrade_len = 0U;
                continue;
            }
            struct http2_setting settings;
            uint32_t body;
            if (!http2_upgrade(f->upgrade, f->upgrade_len, NULL, &settings, &body, d != 0U)) {
                return PROTO_PARSE_REJECT;
            }
            if (d == PKT_DIR_C2S) {
                s->upgrade_request = true;
                s->upgrade_left = body;
                s->upgrade_settings = settings;
                struct http2_stream *t = open_stream(s, 1U, now);
                struct http2_fields fields = {.s = s, .stream = t, .dir = PKT_DIR_C2S};
                if (t == NULL ||
                    !http2_upgrade(f->upgrade, f->upgrade_len, &fields, &settings, &body, false)) {
                    return PROTO_PARSE_REJECT;
                }
                t->seen = 1U;
                http2_headers(&fields);
                if (body == 0U) {
                    close_side(s, t, PKT_DIR_C2S);
                }
            } else {
                if (!s->upgrade_request) {
                    return PROTO_PARSE_REJECT;
                }
                s->upgrade_response = true;
                apply_setting(f, &s->upgrade_settings);
            }
            continue;
        }
        if (d == PKT_DIR_C2S && s->upgrade_left != 0U) {
            const uint32_t take = RTE_MIN(s->upgrade_left, n);
            struct http2_stream *t = find(s, 1U);
            if (t != NULL) {
                http2_data(s, t, PKT_DIR_C2S, p, take);
            }
            s->upgrade_left -= take;
            p += take;
            n -= take;
            if (s->upgrade_left == 0U && t != NULL) {
                close_side(s, t, PKT_DIR_C2S);
            }
            continue;
        }
        if (d == PKT_DIR_C2S && s->preface < sizeof(http2_preface)) {
            if (*p == http2_preface[s->preface]) {
                ++s->preface;
                ++p;
                --n;
                if (s->preface == sizeof(http2_preface)) {
                    s->entry = ENTRY_H2;
                }
                continue;
            }
            if (s->entry != ENTRY_START) {
                return PROTO_PARSE_REJECT;
            }
            s->entry = ENTRY_UPGRADE;
            memcpy(f->upgrade, http2_preface, s->preface);
            f->upgrade_len = s->preface;
            s->preface = 0U;
            continue;
        }
        break;
    }
    *input = p;
    *len = n;
    return n == 0U ? PROTO_PARSE_NEED_MORE : PROTO_PARSE_OK;
}

enum proto_parse_status http2_parse(struct http2_session *s, const uint8_t *p, uint32_t n,
                                    uint8_t d, uint64_t now)
{
    if (s == NULL || (p == NULL && n != 0U) || d > PKT_DIR_S2C || s->entry == ENTRY_STOP) {
        return PROTO_PARSE_REJECT;
    }
    enum proto_parse_status rc = PROTO_PARSE_OK;
    if (n > PROTO_PARSER_MAX_INPUT) {
        rc = PROTO_PARSE_LIMIT;
    } else if (n != 0U) {
        if (s->entry != ENTRY_H2) {
            rc = entry(s, &p, &n, d, now);
        }
        if (rc == PROTO_PARSE_OK && n != 0U) {
            rc = frames(s, p, n, d, now);
        }
    }
    if (rc == PROTO_PARSE_REJECT || rc == PROTO_PARSE_LIMIT) {
        if (rc == PROTO_PARSE_REJECT) {
            ++s->stats.malformed;
        } else {
            ++s->stats.limited;
        }
        http2_end(s, HTTP_TXN_GAP);
    }
    return rc;
}
