/* SMB 文件事务、句柄表与还原钩子。author : devin_ai */

#include "smb_int.h"

#include <string.h>

bool smb_is_file_command(uint16_t cmd)
{
    return cmd == SMB2_CREATE || cmd == SMB2_CLOSE || cmd == SMB2_READ || cmd == SMB2_WRITE ||
           cmd == SMB2_SET_INFO;
}

static bool range(uint32_t off, uint32_t n, uint32_t min, uint32_t total)
{
    return off >= min && off <= total && n <= total - off;
}

static bool related_id(const uint8_t *id)
{
    for (unsigned i = 0U; i < SMB_FILE_ID_SIZE; ++i) {
        if (id[i] != 0xffU) {
            return false;
        }
    }
    return true;
}

static bool same_file(const struct smb_file_key *left, const struct smb_file_key *right,
                      bool instance)
{
    return left->smb_session_id == right->smb_session_id && left->tree_id == right->tree_id &&
           (!instance || left->create_message_id == right->create_message_id) &&
           memcmp(left->file_id, right->file_id, SMB_FILE_ID_SIZE) == 0;
}

static struct smb_open_file *find_file(struct smb_session *s, const struct smb_file_key *key,
                                       bool instance)
{
    for (unsigned i = 0U; i < SMB_FILE_MAX; ++i) {
        struct smb_open_file *f = &s->files[i];
        if (f->used && same_file(&f->key, key, instance)) {
            return f;
        }
    }
    return NULL;
}

static void file_hook(struct smb_session *s, const struct smb_file_chunk *chunk)
{
    if (s->worker->cfg.file != NULL) {
        s->worker->cfg.file(s->worker->cfg.arg, chunk);
    }
}

static void hook_lifecycle(struct smb_session *s, const struct smb_open_file *f,
                           enum smb_file_phase phase, enum smb_state state)
{
    const struct smb_file_chunk chunk = {
        .key = f->key,
        .phase = phase,
        .state = state,
        .name = f->name_b,
        .name_len = f->name.len,
        .has_key = true,
    };
    file_hook(s, &chunk);
}

static void write_result(struct smb_session *s, struct smb_txn *t, enum smb_state state, uint32_t n)
{
    if (t->staged) {
        const struct smb_file_chunk chunk = {
            .key = t->file_key,
            .message_id = t->message_id,
            .offset = t->offset,
            .phase = SMB_FILE_WRITE_RESULT,
            .state = state,
            .len = n,
            .write = true,
            .has_key = t->has_key,
        };
        file_hook(s, &chunk);
        t->staged = false;
        for (unsigned i = 0U; i < 2U; ++i) {
            struct smb_stream *stream = &s->dir[i].stream;
            if (stream->end != 0U && stream->chunk.write &&
                stream->chunk.message_id == t->message_id) {
                stream->end = 0U;
            }
        }
    }
}

void smb_file_cancel(struct smb_session *s, struct smb_txn *t, enum smb_state state)
{
    write_result(s, t, state, 0U);
}

static void stream_open(struct smb_stream *stream, const struct smb_txn *t, uint32_t off,
                        uint32_t n, bool write)
{
    stream->chunk = (struct smb_file_chunk){
        .key = t->file_key,
        .message_id = t->message_id,
        .offset = t->offset,
        .phase = SMB_FILE_DATA,
        .write = write,
        .has_key = t->has_key,
    };
    stream->first = off;
    stream->end = off + n;
}

void smb_stream_data(struct smb_session *s, const struct smb_stream *stream, uint8_t dir,
                     const uint8_t *data, uint32_t pos, uint32_t n)
{
    if (stream->end <= pos || stream->first >= pos + n) {
        return;
    }
    const uint32_t start = RTE_MAX(pos, stream->first);
    const uint32_t len = RTE_MIN(pos + n, stream->end) - start;
    struct smb_file_chunk chunk = stream->chunk;
    chunk.data = data + (start - pos);
    chunk.len = len;
    chunk.offset += start - stream->first;
    smb_inspect(s, SMB_BUF_DATA, dir, chunk.data, len, false);
    if (chunk.has_key || chunk.write) {
        file_hook(s, &chunk);
    }
}

static void file_name(struct smb_session *s, const uint8_t *msg, uint32_t len, struct smb_record *r,
                      uint32_t off, uint32_t n)
{
    const uint32_t cached = off < len ? RTE_MIN(n, (len - off) & ~1U) : 0U;
    if (cached != 0U) {
        r->file_name = smb_utf16(r->file_name_b, s->worker->cfg.file_name_limit, msg + off, cached);
    }
    r->file_name.truncated |= cached < n;
    smb_inspect(s, SMB_BUF_FILENAME, 0U, r->file_name_b, r->file_name.len, r->file_name.truncated);
}

/* 仅跟踪 SetInfo 中的重命名及删除标记。 */
static bool set_info(const struct smb_dir *d, const uint8_t *msg, uint8_t *action, uint32_t *off,
                     uint32_t *n, bool *deleting)
{
    const uint8_t *b = msg + SMB2_HDR;
    if (b[2] != 1U) {
        return false;
    }
    const uint32_t at = smb_le16(b + 8U), len = smb_le32(b + 4U);
    if (!range(at, len, SMB2_HDR + 32U, d->command_len) || at > d->used) {
        return false;
    }
    const uint8_t *info = msg + at;
    const uint32_t avail = RTE_MIN(len, d->used - at);
    if ((b[3] == 10U || b[3] == 65U) && avail >= 20U) {
        *n = smb_le32(info + 16U);
        *off = at + 20U;
        *action = SMB_ACT_RENAME;
        return *n != 0U && (*n & 1U) == 0U && *n <= len - 20U;
    }
    if ((b[3] == 13U && avail >= 1U) || (b[3] == 64U && avail >= 4U)) {
        *action = SMB_ACT_DELETE;
        *deleting = b[3] == 13U ? info[0] != 0U : (smb_le32(info) & 1U) != 0U;
        return true;
    }
    return false;
}

void smb_file_request(struct smb_session *s, struct smb_dir *d, const uint8_t *msg, uint16_t cmd,
                      uint64_t mid, uint64_t start)
{
    const uint8_t *b = msg + SMB2_HDR, *id = NULL;
    const uint32_t body = d->used - SMB2_HDR;
    uint8_t action;
    uint32_t off = 0U, n = 0U;
    uint64_t offset = 0U;
    bool deleting = false, inline_io = false;
    if (cmd == SMB2_CREATE && body >= 56U && smb_le16(b) == 57U) {
        action = SMB_ACT_CREATE;
        off = smb_le16(b + 44U);
        n = smb_le16(b + 46U);
        if (n != 0U && ((n & 1U) != 0U || !range(off, n, SMB2_HDR + 56U, d->command_len))) {
            goto invalid;
        }
        deleting = (smb_le32(b + 40U) & 0x1000U) != 0U;
    } else if (cmd == SMB2_CLOSE && body >= 24U && smb_le16(b) == 24U) {
        action = SMB_ACT_CLOSE;
        id = b + 8U;
    } else if ((cmd == SMB2_READ || cmd == SMB2_WRITE) && body >= 48U && smb_le16(b) == 49U) {
        action = cmd == SMB2_READ ? SMB_ACT_READ : SMB_ACT_WRITE;
        off = smb_le16(b + 2U);
        n = smb_le32(b + 4U);
        offset = smb_le64(b + 8U);
        id = b + 16U;
        inline_io = smb_le32(b + 32U) == 0U;
        if (offset > UINT64_MAX - n || (cmd == SMB2_WRITE && inline_io && n != 0U &&
                                        !range(off, n, SMB2_HDR + 48U, d->command_len))) {
            goto invalid;
        }
    } else if (cmd == SMB2_SET_INFO && body >= 32U && smb_le16(b) == 33U) {
        if (!set_info(d, msg, &action, &off, &n, &deleting)) {
            return;
        }
        id = b + 16U;
    } else {
        goto invalid;
    }
    struct smb_txn *t = smb_txn_open(s, cmd, mid, d->chain.sid, start);
    t->rec.event = SMB_FILE;
    t->rec.actions = action;
    t->offset = offset;
    t->io_len = n;
    t->has_key = t->related = false;
    t->delete_on_close = deleting;
    t->file_key = (struct smb_file_key){
        .session_id = s->flow->cl0.session_id,
        .smb_session_id = d->chain.sid,
        .tree_id = d->chain.tree,
    };
    if (id != NULL) {
        if (d->chain.has_create && related_id(id) &&
            (smb_le32(msg + 16U) & SMB2_FLAG_RELATED) != 0U) {
            t->related = true;
            t->create_mid = d->chain.create_mid;
        } else {
            memcpy(t->file_key.file_id, id, SMB_FILE_ID_SIZE);
            struct smb_open_file *f = find_file(s, &t->file_key, false);
            if (f != NULL) {
                t->file_key = f->key;
                t->has_key = true;
            }
        }
    }
    if (cmd == SMB2_CREATE) {
        d->chain.has_create = true;
        d->chain.create_mid = mid;
        file_name(s, msg, d->used, &t->rec, off, n);
    } else if (cmd == SMB2_WRITE && inline_io && n != 0U) {
        stream_open(&d->stream, t, off, n, true);
        t->staged = (t->has_key || t->related) && s->worker->cfg.file != NULL;
        if (!t->staged) {
            d->stream.chunk.write = false;
        }
    } else if (cmd == SMB2_SET_INFO) {
        t->rec.event = action == SMB_ACT_RENAME ? SMB_RENAME : SMB_DELETE;
        if (action == SMB_ACT_RENAME) {
            file_name(s, msg, d->used, &t->rec, off, n);
        }
    }
    return;

invalid:
    s->worker->stats.bad_message++;
}

static void record_name(struct smb_record *r, const struct smb_open_file *f)
{
    r->file_name = f->name;
    memcpy(r->file_name_b, f->name_b, f->name.len);
}

static void finish(struct smb_session *s, struct smb_open_file *f, const struct smb_record *close,
                   enum smb_state state, uint64_t tsc)
{
    struct smb_record r;
    smb_record_reset(&r);
    r.smb_session_id = f->key.smb_session_id;
    r.event = SMB_FILE;
    r.actions = f->actions;
    r.start = f->start;
    r.read_bytes = f->read_bytes;
    r.write_bytes = f->write_bytes;
    record_name(&r, f);
    smb_record_identity(s, &r);
    if (close != NULL) {
        r.has_status = true;
        r.status = close->status;
        r.resp_ms = close->resp_ms;
    }
    smb_emit(s, &r, state, tsc);
    if (close != NULL && f->delete_on_close) {
        r.event = SMB_DELETE;
        r.actions = SMB_ACT_DELETE;
        smb_emit(s, &r, state, tsc);
    }
    for (unsigned i = 0U; i < SMB_TXN_MAX; ++i) {
        struct smb_txn *t = &s->txn[i];
        if (t->used && t->has_key && same_file(&t->file_key, &f->key, true)) {
            write_result(s, t, SMB_INCOMPLETE, 0U);
        }
    }
    for (unsigned i = 0U; i < 2U; ++i) {
        struct smb_stream *stream = &s->dir[i].stream;
        if (stream->end != 0U && stream->chunk.has_key &&
            same_file(&stream->chunk.key, &f->key, true)) {
            stream->end = 0U;
        }
    }
    hook_lifecycle(s, f, SMB_FILE_END, state);
    f->used = false;
}

static struct smb_open_file *oldest_file(struct smb_session *s)
{
    struct smb_open_file *oldest = NULL;
    for (unsigned i = 0U; i < SMB_FILE_MAX; ++i) {
        if (s->files[i].used && (oldest == NULL || s->files[i].age < oldest->age)) {
            oldest = &s->files[i];
        }
    }
    return oldest;
}

static void create_file(struct smb_session *s, struct smb_txn *t, const uint8_t *id, uint32_t tree,
                        uint64_t tsc)
{
    struct smb_file_key key = t->file_key;
    if (key.tree_id == 0U && tree != UINT32_MAX) {
        key.tree_id = tree;
    }
    key.create_message_id = t->message_id;
    memcpy(key.file_id, id, SMB_FILE_ID_SIZE);
    struct smb_open_file *f = find_file(s, &key, false);
    if (f == NULL) {
        for (unsigned i = 0U; i < SMB_FILE_MAX && f == NULL; ++i) {
            if (!s->files[i].used) {
                f = &s->files[i];
            }
        }
        if (f == NULL) {
            s->worker->stats.file_full++;
            f = oldest_file(s);
        }
    }
    if (f->used) {
        finish(s, f, NULL, SMB_INCOMPLETE, tsc);
    }
    f->key = key;
    f->start = t->rec.start;
    f->age = t->age;
    f->read_bytes = f->write_bytes = 0U;
    f->name = t->rec.file_name;
    memcpy(f->name_b, t->rec.file_name_b, f->name.len);
    f->used = true;
    f->delete_on_close = t->delete_on_close;
    f->actions = SMB_ACT_CREATE;
    hook_lifecycle(s, f, SMB_FILE_BEGIN, SMB_COMPLETE);
    /* 绑定同一复合请求中使用全 1 FileId 的后续事务。 */
    for (unsigned i = 0U; i < SMB_TXN_MAX; ++i) {
        struct smb_txn *other = &s->txn[i];
        if (other->used && other->related && other->create_mid == t->message_id &&
            other->file_key.smb_session_id == key.smb_session_id &&
            other->file_key.tree_id == t->file_key.tree_id) {
            other->file_key = key;
            other->has_key = true;
        }
    }
}

static uint64_t add_bytes(uint64_t total, uint32_t n)
{
    return total > UINT64_MAX - n ? UINT64_MAX : total + n;
}

bool smb_file_response(struct smb_session *s, struct smb_dir *d, const uint8_t *b,
                       struct smb_txn *t, uint64_t tsc)
{
    struct smb_record *r = &t->rec;
    struct smb_open_file *f = t->has_key ? find_file(s, &t->file_key, true) : NULL;
    const uint32_t body = d->used - SMB2_HDR;
    const uint16_t structure = body >= 2U ? smb_le16(b) : 0U;
    const bool success = r->status == 0U;
    uint32_t n = 0U;
    smb_record_identity(s, r);
    if (f != NULL && r->event != SMB_RENAME) {
        record_name(r, f);
    }
    switch (t->command) {
    case SMB2_CREATE:
        if (success && body >= 88U && structure == 89U) {
            create_file(s, t, b + 64U, d->chain.tree, tsc);
            return false;
        }
        break;
    case SMB2_READ:
        if ((success || r->status == NT_STATUS_BUFFER_OVERFLOW) && body >= 16U &&
            structure == 17U) {
            const uint32_t off = b[2];
            n = smb_le32(b + 4U);
            if (n <= t->io_len && (n == 0U || range(off, n, SMB2_HDR + 16U, d->command_len))) {
                if (n != 0U) {
                    t->has_key = f != NULL;
                    stream_open(&d->stream, t, off, n, false);
                }
                r->read_bytes = n;
                if (f != NULL) {
                    f->actions |= SMB_ACT_READ;
                    f->read_bytes = add_bytes(f->read_bytes, n);
                    return false;
                }
            } else {
                s->worker->stats.bad_message++;
            }
        }
        break;
    case SMB2_WRITE:
        if (success && body >= 16U && structure == 17U) {
            n = smb_le32(b + 4U);
            if (n <= t->io_len) {
                write_result(s, t, f != NULL ? SMB_COMPLETE : SMB_INCOMPLETE, f != NULL ? n : 0U);
                r->write_bytes = n;
                if (f != NULL) {
                    f->actions |= SMB_ACT_WRITE;
                    f->write_bytes = add_bytes(f->write_bytes, n);
                    return false;
                }
            } else {
                s->worker->stats.bad_message++;
            }
        }
        write_result(s, t, SMB_INCOMPLETE, 0U);
        break;
    case SMB2_CLOSE:
        if (success && body >= 60U && structure == 60U && f != NULL) {
            f->actions |= SMB_ACT_CLOSE;
            if (f->delete_on_close) {
                f->actions |= SMB_ACT_DELETE;
            }
            finish(s, f, r, SMB_COMPLETE, tsc);
            return false;
        }
        break;
    case SMB2_SET_INFO:
        if (success && structure == 2U && f != NULL) {
            if (r->event == SMB_RENAME) {
                f->name = r->file_name;
                memcpy(f->name_b, r->file_name_b, f->name.len);
                f->actions |= SMB_ACT_RENAME;
            } else {
                f->delete_on_close = t->delete_on_close;
                return false;
            }
        }
        break;
    default:
        break;
    }
    return true;
}

void smb_files_flush(struct smb_session *s, enum smb_state state, uint64_t tsc)
{
    for (unsigned i = 0U; i < SMB_FILE_MAX; ++i) {
        struct smb_open_file *f = oldest_file(s);
        if (f == NULL) {
            break;
        }
        finish(s, f, NULL, state, tsc);
    }
}
