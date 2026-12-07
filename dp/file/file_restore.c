/* 文件事件上送及消费线程还原。author : devin_ai */

#include "file_internal.h"

#include <rte_malloc.h>
#include <rte_ring_elem.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(struct file_msg) % 4U == 0U, "DPDK ring element alignment");

static unsigned ring_serial;

struct file_restore *file_restore_create(const struct file_restore_config *cfg)
{
    if (cfg == NULL || cfg->max_bytes == 0U || cfg->max_bytes > FILE_RESTORE_MAX_BYTES ||
        cfg->active_files < 2U || cfg->active_files > FILE_MAX_ACTIVE ||
        (uint64_t)cfg->active_files * cfg->max_bytes > 512U * 1024U * 1024U ||
        cfg->queue_slots < 2U || cfg->queue_slots > FILE_MAX_QUEUE || cfg->idle_ns == 0U ||
        (cfg->magic_mask >> FILE_MAGIC_COUNT) != 0U ||
        (cfg->directory != NULL &&
         (cfg->repository_files == 0U || cfg->repository_files > FILE_MAX_REPO ||
          cfg->repository_bytes == 0U))) {
        return NULL;
    }
    struct file_restore *r =
        rte_zmalloc_socket(NULL, sizeof(*r), RTE_CACHE_LINE_SIZE, cfg->socket_id);
    if (r == NULL) {
        return NULL;
    }
    r->cfg = *cfg;
    r->max_bytes = cfg->max_bytes;
    r->repo.fd = -1;
    char name[24];
    const unsigned serial = __atomic_fetch_add(&ring_serial, 1U, __ATOMIC_RELAXED);
    (void)snprintf(name, sizeof(name), "file_restore_%u", serial);
    r->ring = rte_ring_create_elem(name, sizeof(struct file_msg), cfg->queue_slots, cfg->socket_id,
                                   RING_F_MP_RTS_ENQ | RING_F_SC_DEQ | RING_F_EXACT_SZ);
    r->slots = rte_zmalloc_socket(NULL, sizeof(*r->slots) * cfg->active_files, RTE_CACHE_LINE_SIZE,
                                  cfg->socket_id);
    r->buffers = rte_malloc_socket(NULL, (size_t)cfg->active_files * cfg->max_bytes,
                                   RTE_CACHE_LINE_SIZE, cfg->socket_id);
    if (r->ring == NULL || r->slots == NULL || r->buffers == NULL ||
        !file_repo_open(&r->repo, cfg)) {
        file_restore_destroy(r);
        return NULL;
    }
    for (uint32_t i = 0U; i < cfg->active_files; ++i) {
        r->slots[i].data = r->buffers + (size_t)i * cfg->max_bytes;
    }
    return r;
}

void file_restore_destroy(struct file_restore *r)
{
    if (r != NULL) {
        if (r->repo.fd >= 0) {
            (void)close(r->repo.fd);
        }
        rte_ring_free(r->ring);
        rte_free(r->buffers);
        rte_free(r->slots);
        rte_free(r);
    }
}

uint64_t file_new_id(struct file_restore *r)
{
    return __atomic_add_fetch(&r->next_id, 1U, __ATOMIC_ACQ_REL);
}

bool file_send(struct file_restore *r, struct file_msg *m)
{
    m->epoch = __atomic_load_n(&r->drops, __ATOMIC_ACQUIRE);
    if (rte_ring_enqueue_elem(r->ring, m, sizeof(*m)) == 0) {
        return true;
    }
    (void)__atomic_add_fetch(&r->drops, 1U, __ATOMIC_ACQ_REL);
    return false;
}

void file_send_data(struct file_restore *r, struct file_msg *m, const uint8_t *data, uint32_t len)
{
    if (len == 0U && (m->flags & FILE_BAD) == 0U) {
        return;
    }
    if (len > FILE_INPUT_MAX || m->offset > r->max_bytes || len > r->max_bytes - m->offset) {
        m->flags |= FILE_BAD | FILE_SIZE;
    }
    if ((m->flags & FILE_BAD) != 0U || data == NULL) {
        m->flags |= FILE_BAD;
        (void)file_send(r, m);
        return;
    }
    for (uint32_t at = 0U; at < len;) {
        m->len = RTE_MIN(FILE_CHUNK, len - at);
        memcpy(m->payload.data, data + at, m->len);
        if (!file_send(r, m)) {
            break;
        }
        m->offset += m->len;
        at += m->len;
    }
}

static bool smb_key(const struct smb_file_key *a, const struct smb_file_key *b)
{
    return a->session_id == b->session_id && a->smb_session_id == b->smb_session_id &&
           a->create_message_id == b->create_message_id && a->tree_id == b->tree_id &&
           memcmp(a->file_id, b->file_id, sizeof(a->file_id)) == 0;
}

static bool range_key(const struct file_msg *a, const struct file_msg *b)
{
    return (a->flags & FILE_RANGE) != 0U && a->total == b->total && a->host_len == b->host_len &&
           a->uri_len == b->uri_len &&
           memcmp(a->payload.begin.host, b->payload.begin.host, a->host_len) == 0 &&
           memcmp(a->payload.begin.uri, b->payload.begin.uri, a->uri_len) == 0;
}

static bool ftp_source(unsigned source) { return source == FILE_FTP || source == FILE_TFTP; }

static bool ftp_target(const struct file_msg *a, const struct file_msg *b)
{
    return ((a->flags ^ b->flags) & FILE_UPLOAD) == 0U && a->name_len != 0U &&
           a->name_len == b->name_len &&
           memcmp(a->payload.begin.name, b->payload.begin.name, a->name_len) == 0;
}

static struct file_slot *find_message(struct file_restore *r, const struct file_msg *m)
{
    for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
        struct file_slot *s = &r->slots[i];
        const struct file_msg *k = &s->key;
        if (s->kind == FILE_SLOT_FREE || s->kind == FILE_SLOT_WRITE || k->source != m->source ||
            k->session != m->session) {
            continue;
        }
        if (m->source == FILE_SMB) {
            if (smb_key(&k->smb, &m->smb)) {
                return s;
            }
        } else if (k->id == m->id && k->txn == m->txn && !s->ended && !s->open_parts) {
            return s;
        }
    }
    return NULL;
}

static struct file_slot *find_parent(struct file_restore *r, const struct file_msg *m)
{
    for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
        struct file_slot *s = &r->slots[i];
        const struct file_msg *k = &s->key;
        if (s->kind == FILE_SLOT_OBJECT && k->source == m->source && k->session == m->session &&
            (((m->flags & FILE_RANGE) != 0U && range_key(k, m)) ||
             (m->source == FILE_FTP && ftp_target(k, m)))) {
            return s;
        }
    }
    return NULL;
}

static struct file_slot *slot_new(struct file_restore *r, const struct file_msg *m,
                                  enum file_slot_kind kind, uint64_t now)
{
    for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
        struct file_slot *s = &r->slots[i];
        if (s->kind == FILE_SLOT_FREE) {
            s->key = *m;
            s->kind = kind;
            s->touched = now;
            s->result_id = 0U;
            s->bad = false;
            s->ended = false;
            s->high = 0U;
            s->spans = 0U;
            s->open_parts = 0U;
            return s;
        }
    }
    r->stats.active_full++;
    return NULL;
}

static struct file_result describe(const struct file_slot *s, uint32_t size, enum file_magic magic,
                                   bool complete)
{
    struct file_result result = {
        .id = s->result_id,
        .session_id = s->key.session,
        .declared_size = s->key.declared,
        .smb_session_id = s->key.smb.smb_session_id,
        .smb_create_message_id = s->key.smb.create_message_id,
        .txn_seq = s->key.txn,
        .size = size,
        .source = s->key.source,
        .magic = magic,
        .complete = complete,
        .name_len = s->key.name_len,
        .mime_len = s->key.mime_len,
        .upload = (s->key.flags & FILE_UPLOAD) != 0U,
    };
    memcpy(result.name, s->key.payload.begin.name, result.name_len);
    memcpy(result.mime, s->key.payload.begin.mime, result.mime_len);
    return result;
}

static void terminal(struct file_restore *r, const struct file_result *result)
{
    if (r->cfg.terminal != NULL) {
        r->cfg.terminal(r->cfg.terminal_arg, result);
    }
}

static void slot_free(struct file_restore *r, struct file_slot *s, bool incomplete)
{
    if (s->kind == FILE_SLOT_OBJECT) {
        if (incomplete) {
            r->stats.incomplete++;
            if (r->cfg.terminal != NULL) {
                uint32_t size = 0U;
                for (uint32_t i = 0U; i < s->spans; ++i) {
                    size += s->span[i].end - s->span[i].start;
                }
                const enum file_magic magic = s->spans != 0U && s->span[0].start == 0U
                                                  ? file_restore_magic(s->data, s->span[0].end)
                                                  : FILE_UNKNOWN;
                const struct file_result result = describe(s, size, magic, false);
                terminal(r, &result);
            }
        }
        const uint32_t parent = (uint32_t)(s - r->slots);
        for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
            if (r->slots[i].kind == FILE_SLOT_PART && r->slots[i].parent == parent) {
                r->slots[i].kind = FILE_SLOT_FREE;
            }
        }
    }
    s->kind = FILE_SLOT_FREE;
}

static void begin(struct file_restore *r, const struct file_msg *m, uint64_t now)
{
    if ((m->flags & FILE_BAD) != 0U || (m->source == FILE_SMB && !(m->flags & FILE_KEY))) {
        r->stats.rejected++;
        return;
    }
    if (m->offset >= r->max_bytes || (m->total != UINT64_MAX && m->total > r->max_bytes)) {
        r->stats.size_limit++;
        return;
    }
    if (find_message(r, m) != NULL) {
        r->stats.rejected++;
        return;
    }
    const bool absolute_ftp =
        m->source == FILE_FTP && m->name_len != 0U && m->payload.begin.name[0] == '/';
    if (m->source == FILE_FTP && m->offset != 0U && !absolute_ftp) {
        r->stats.ftp_relative_resume_skipped++;
        return;
    }
    const bool grouped = (m->flags & FILE_RANGE) != 0U || absolute_ftp;
    struct file_slot *object = grouped ? find_parent(r, m) : NULL;
    if (object != NULL && m->source == FILE_FTP && m->offset == 0U) {
        if (object->open_parts != 0U) {
            r->stats.rejected++;
            return;
        }
        slot_free(r, object, true);
        object = NULL;
    }
    const bool fresh = object == NULL;
    if (fresh) {
        object = slot_new(r, m, FILE_SLOT_OBJECT, now);
        if (object == NULL) {
            return;
        }
        object->result_id = ftp_source(m->source) || m->source == FILE_SMB ? file_new_id(r) : m->id;
    }
    if (grouped) {
        struct file_slot *part = slot_new(r, m, FILE_SLOT_PART, now);
        if (part == NULL) {
            if (fresh) {
                slot_free(r, object, true);
            }
            return;
        }
        part->parent = (uint32_t)(object - r->slots);
        part->high = m->source == FILE_FTP ? (uint32_t)m->offset : 0U;
        object->open_parts++;
        object->ended = true;
        object->touched = now;
    }
}

static bool insert(struct file_slot *s, const uint8_t *data, uint32_t start, uint32_t len)
{
    if (len == 0U) {
        return true;
    }
    uint32_t end = start + len;
    uint32_t lo = 0U;
    for (; lo < s->spans && s->span[lo].end < start; ++lo) {
    }
    uint32_t hi = lo, first = start, last = end;
    for (; hi < s->spans && s->span[hi].start <= end; ++hi) {
        const struct file_span *p = &s->span[hi];
        const uint32_t a = RTE_MAX(start, p->start), b = RTE_MIN(end, p->end);
        if (a < b && memcmp(s->data + a, data + (a - start), b - a) != 0) {
            return false;
        }
        first = RTE_MIN(first, p->start);
        last = RTE_MAX(last, p->end);
    }
    if (lo == hi && s->spans == FILE_SPANS) {
        return false;
    }
    memmove(&s->span[lo + 1U], &s->span[hi], (s->spans - hi) * sizeof(s->span[0]));
    s->span[lo] = (struct file_span){.start = first, .end = last};
    s->spans = s->spans + 1U - (hi - lo);
    memcpy(s->data + start, data, len);
    s->high = RTE_MAX(s->high, end);
    return true;
}

static bool contiguous(const struct file_slot *s, uint32_t start, uint32_t end)
{
    if (start == end) {
        return true;
    }
    for (uint32_t i = 0U; i < s->spans; ++i) {
        if (s->span[i].start <= start && end <= s->span[i].end) {
            return true;
        }
    }
    return false;
}

static void publish(struct file_restore *r, struct file_slot *s, uint32_t n)
{
    const enum file_magic magic = file_restore_magic(s->data, n);
    if (r->cfg.magic_mask != 0U && (r->cfg.magic_mask & (1U << magic)) == 0U) {
        r->stats.filtered++;
        slot_free(r, s, false);
        return;
    }
    struct file_result result = describe(s, n, magic, true);
    if (file_hash(s->data, n, &result)) {
        const enum file_repo_status rc = file_repo_put(&r->repo, s->data, n, result.sha256);
        r->stats.repository_full += rc == FILE_REPO_FULL;
        r->stats.io_error += rc == FILE_REPO_ERROR;
        result.stored = rc == FILE_REPO_STORED;
        r->stats.completed++;
        if (r->cfg.complete != NULL) {
            r->cfg.complete(r->cfg.arg, &result);
        }
    } else {
        r->stats.io_error++;
    }
    terminal(r, &result);
    slot_free(r, s, false);
}

static void consume_data(struct file_restore *r, struct file_slot *s, const struct file_msg *m,
                         uint64_t now)
{
    struct file_slot *target = s->kind == FILE_SLOT_PART ? &r->slots[s->parent] : s;
    uint64_t start = m->offset, limit = r->max_bytes;
    if (s->kind == FILE_SLOT_PART && (s->key.flags & FILE_RANGE) != 0U) {
        if (start > s->key.end - s->key.offset) {
            target->bad = true;
            return;
        }
        start += s->key.offset;
        limit = s->key.end;
    }
    if ((m->flags & FILE_BAD) != 0U || start > limit || m->len > limit - start ||
        !insert(target, m->payload.data, (uint32_t)start, m->len)) {
        target->bad = true;
        if ((m->flags & FILE_SIZE) != 0U) {
            r->stats.size_limit++;
        } else {
            r->stats.rejected++;
        }
        return;
    }
    if (s->kind == FILE_SLOT_PART) {
        if (m->offset != s->high) {
            target->bad = true;
        }
        s->high = (uint32_t)m->offset + m->len;
    }
    s->touched = target->touched = now;
}

static void end_part(struct file_restore *r, struct file_slot *part, const struct file_msg *m,
                     uint64_t now)
{
    struct file_slot *s = &r->slots[part->parent];
    const bool range = (part->key.flags & FILE_RANGE) != 0U;
    if (m->end > r->max_bytes || part->high != m->end ||
        (range && ((m->flags & FILE_BAD) != 0U || m->end != part->key.end - part->key.offset))) {
        s->bad = true;
    }
    s->touched = now;
    s->open_parts--;
    part->kind = FILE_SLOT_FREE;
    if (s->bad) {
        slot_free(r, s, true);
        return;
    }
    if (s->open_parts != 0U || (m->flags & FILE_BAD) != 0U) {
        return;
    }
    const uint32_t n = range ? (uint32_t)s->key.total : (uint32_t)m->end;
    if (s->high == n && contiguous(s, 0U, n)) {
        publish(r, s, n);
    }
}

static void end_object(struct file_restore *r, struct file_slot *s, const struct file_msg *m)
{
    const uint64_t n = m->source == FILE_SMB ? s->high : m->end;
    if (s->bad || (m->flags & FILE_BAD) != 0U || n != s->high ||
        (s->key.total != UINT64_MAX && n != s->key.total) || (m->source == FILE_SMB && n == 0U) ||
        !contiguous(s, 0U, s->high)) {
        slot_free(r, s, true);
    } else {
        publish(r, s, s->high);
    }
}

static struct file_slot *pending(struct file_restore *r, const struct file_msg *m)
{
    for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
        struct file_slot *s = &r->slots[i];
        if (s->kind == FILE_SLOT_WRITE && s->key.session == m->session &&
            s->key.smb.smb_session_id == m->smb.smb_session_id && s->key.message == m->message) {
            return s;
        }
    }
    return NULL;
}

static void smb_write(struct file_restore *r, const struct file_msg *m, uint64_t now)
{
    struct file_slot *p = pending(r, m);
    if (m->action == FILE_DATA) {
        if (p == NULL) {
            p = slot_new(r, m, FILE_SLOT_WRITE, now);
        }
        if (p != NULL) {
            consume_data(r, p, m, now);
        }
        return;
    }
    if (m->action == FILE_ACK && (m->flags & (FILE_KEY | FILE_BAD)) == FILE_KEY && m->len != 0U) {
        struct file_slot *s = find_message(r, m);
        if (s != NULL) {
            if (p == NULL || p->bad || m->offset > r->max_bytes ||
                m->len > r->max_bytes - m->offset ||
                !contiguous(p, (uint32_t)m->offset, (uint32_t)m->offset + m->len) ||
                !insert(s, p->data + m->offset, (uint32_t)m->offset, m->len)) {
                s->bad = true;
                r->stats.rejected++;
            } else {
                s->key.flags |= FILE_UPLOAD;
                s->touched = now;
            }
        }
    }
    if (p != NULL) {
        p->kind = FILE_SLOT_FREE;
    }
}

static void consume(struct file_restore *r, const struct file_msg *m, uint64_t now)
{
    if (m->action == FILE_BEGIN) {
        begin(r, m, now);
    } else if (m->source == FILE_SMB && (m->flags & FILE_WRITE) != 0U) {
        smb_write(r, m, now);
    } else {
        struct file_slot *s = find_message(r, m);
        if (s != NULL && m->action == FILE_DATA) {
            consume_data(r, s, m, now);
        } else if (s != NULL && m->action == FILE_END) {
            if (s->kind == FILE_SLOT_PART) {
                end_part(r, s, m, now);
            } else {
                end_object(r, s, m);
            }
        }
    }
}

static void check_drops(struct file_restore *r)
{
    const uint64_t epoch = __atomic_load_n(&r->drops, __ATOMIC_ACQUIRE);
    if (epoch != r->epoch) {
        for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
            slot_free(r, &r->slots[i], true);
        }
        r->epoch = epoch;
    }
}

uint32_t file_restore_drain(struct file_restore *r, uint32_t budget, uint64_t now)
{
    if (r == NULL) {
        return 0U;
    }
    check_drops(r);
    uint32_t n = 0U;
    const uint32_t bound = RTE_MIN(budget, r->cfg.queue_slots);
    for (; n < bound; ++n) {
        struct file_msg m;
        if (rte_ring_dequeue_elem(r->ring, &m, sizeof(m)) != 0) {
            break;
        }
        check_drops(r);
        if (m.epoch == r->epoch) {
            consume(r, &m, now);
        }
    }
    for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
        struct file_slot *s = &r->slots[i];
        if (s->kind != FILE_SLOT_FREE && s->kind != FILE_SLOT_PART && now >= s->touched &&
            now - s->touched >= r->cfg.idle_ns) {
            r->stats.expired++;
            slot_free(r, s, true);
        }
    }
    return n;
}

void file_restore_finish(struct file_restore *r)
{
    if (r != NULL) {
        for (uint32_t i = 0U; i < r->cfg.active_files; ++i) {
            slot_free(r, &r->slots[i], true);
        }
    }
}

void file_restore_read_stats(const struct file_restore *r, struct file_restore_stats *out)
{
    if (r != NULL && out != NULL) {
        *out = r->stats;
        out->queue_drops = __atomic_load_n(&r->drops, __ATOMIC_ACQUIRE);
        out->http_multipart_skipped = __atomic_load_n(&r->http_multipart_skipped, __ATOMIC_ACQUIRE);
    }
}
