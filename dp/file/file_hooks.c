/* 解析阶段协议钩子适配。author : devin_ai */

#include "file_internal.h"

#include <string.h>

#include "../proto/ftp/ftp.h"
#include "../proto/http/http.h"
#include "../proto/smtp/mail.h"

static uint16_t copy_text(uint8_t *dest, size_t cap, const void *src, uint16_t len)
{
    if (src == NULL || len == 0U) {
        return 0U;
    }
    const uint16_t n = len < cap ? len : (uint16_t)cap;
    memcpy(dest, src, n);
    return n;
}

static bool multipart_form(const struct http_str *type)
{
    static const uint8_t media[] = "multipart/form-data";
    const size_t n = sizeof(media) - 1U;
    if (type->data == NULL || type->length < n) {
        return false;
    }
    for (size_t i = 0U; i < n; ++i) {
        const uint8_t c = type->data[i];
        if ((c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c) != media[i]) {
            return false;
        }
    }
    return type->length == n || type->data[n] == ';' || type->data[n] == ' ' ||
           type->data[n] == '\t';
}

uint64_t file_restore_http(void *arg, const struct http_file_event *e)
{
    struct file_restore *r = arg;
    if (r == NULL || e == NULL) {
        return 0U;
    }
    struct file_msg m = {
        .source = FILE_HTTP, .id = e->file_id, .session = e->session_id, .txn = e->txn_seq};
    const unsigned bad = HTTP_FILE_F_LIMIT | HTTP_FILE_F_GAP | HTTP_FILE_F_ERROR |
                         HTTP_FILE_F_TRUNCATED | HTTP_FILE_F_UNDECODED;
    m.flags |= (e->flags & bad) != 0U ? FILE_BAD : 0U;
    switch (e->type) {
    case HTTP_FILE_BEGIN:
        m.flags |= e->status == 0U ? FILE_UPLOAD : 0U;
        if ((m.flags & FILE_UPLOAD) != 0U && multipart_form(&e->content_type)) {
            (void)__atomic_fetch_add(&r->http_multipart_skipped, 1U, __ATOMIC_RELEASE);
            return 0U;
        }
        if ((m.flags & FILE_BAD) != 0U) {
            return 0U;
        }
        m.id = file_new_id(r);
        m.action = FILE_BEGIN;
        m.total = UINT64_MAX;
        m.declared = (e->flags & HTTP_FILE_F_HAS_LENGTH) != 0U ? e->content_length : UINT64_MAX;
        m.name_len = copy_text(m.payload.begin.name, sizeof(m.payload.begin.name), e->filename.data,
                               e->filename.length);
        m.mime_len = copy_text(m.payload.begin.mime, FILE_RESTORE_MIME, e->content_type.data,
                               e->content_type.length);
        if ((e->flags & HTTP_FILE_F_RANGE) != 0U || e->status == 206U) {
            if ((e->flags & (HTTP_FILE_F_RANGE | HTTP_FILE_F_DECODED)) != HTTP_FILE_F_RANGE ||
                e->range_start > e->range_end || e->range_end >= e->range_total ||
                e->range_total == UINT64_MAX || e->uri_path.truncated || e->host.truncated ||
                e->uri_path.length > FILE_HTTP_URI || e->host.length > FILE_HTTP_HOST) {
                return 0U;
            }
            m.flags |= FILE_RANGE;
            m.offset = e->range_start;
            m.end = e->range_end + 1U;
            m.total = e->range_total;
            m.declared = m.total;
            m.host_len =
                copy_text(m.payload.begin.host, FILE_HTTP_HOST, e->host.data, e->host.length);
            m.uri_len =
                copy_text(m.payload.begin.uri, FILE_HTTP_URI, e->uri_path.data, e->uri_path.length);
            if (m.uri_len == 0U || m.host_len == 0U) {
                return 0U;
            }
        } else if ((e->flags & (HTTP_FILE_F_HAS_LENGTH | HTTP_FILE_F_DECODED)) ==
                   HTTP_FILE_F_HAS_LENGTH) {
            m.total = e->content_length;
        }
        return m.id != 0U && file_send(r, &m) ? m.id : 0U;
    case HTTP_FILE_DATA:
        m.action = FILE_DATA;
        m.offset = e->offset;
        file_send_data(r, &m, e->data, e->length);
        break;
    case HTTP_FILE_END:
        m.action = FILE_END;
        m.end = e->size;
        (void)file_send(r, &m);
        break;
    default:
        break;
    }
    return 0U;
}

uint64_t file_restore_mail(void *arg, const struct mail_file_event *e)
{
    struct file_restore *r = arg;
    if (r == NULL || e == NULL || e->proto >= MAIL_PROTO_COUNT) {
        return 0U;
    }
    struct file_msg m = {.source = FILE_SMTP + e->proto,
                         .id = e->file_id,
                         .session = e->session_id,
                         .txn = e->txn_seq,
                         .total = UINT64_MAX,
                         .declared = UINT64_MAX,
                         .flags = e->direction == 0U ? FILE_UPLOAD : 0U};
    const unsigned bad =
        MAIL_FILE_F_LIMIT | MAIL_FILE_F_GAP | MAIL_FILE_F_ERROR | MAIL_FILE_F_TRUNCATED;
    m.flags |= (e->flags & bad) != 0U ? FILE_BAD : 0U;
    switch (e->type) {
    case MAIL_FILE_BEGIN:
        m.id = file_new_id(r);
        m.action = FILE_BEGIN;
        m.name_len = copy_text(m.payload.begin.name, sizeof(m.payload.begin.name), e->filename.data,
                               e->filename.length);
        m.mime_len = copy_text(m.payload.begin.mime, FILE_RESTORE_MIME, e->content_type.data,
                               e->content_type.length);
        return m.id != 0U && file_send(r, &m) ? m.id : 0U;
    case MAIL_FILE_DATA:
        m.action = FILE_DATA;
        m.offset = e->offset;
        file_send_data(r, &m, e->data, e->length);
        break;
    case MAIL_FILE_END:
        m.action = FILE_END;
        m.end = e->size;
        (void)file_send(r, &m);
        break;
    default:
        break;
    }
    return 0U;
}

void file_restore_ftp(void *arg, const struct ftp_file *e)
{
    struct file_restore *r = arg;
    if (r == NULL || e == NULL || e->record == NULL) {
        return;
    }
    const struct ftp_record *rec = e->record;
    struct file_msg m = {.source = rec->mode == FTP_TFTP ? FILE_TFTP : FILE_FTP,
                         .session = rec->session_id,
                         .id = rec->data_session_id,
                         .txn = rec->txn_seq,
                         .offset = e->offset,
                         .total = UINT64_MAX,
                         .declared = UINT64_MAX,
                         .flags = rec->direction == FTP_UPLOAD ? FILE_UPLOAD : 0U};
    switch (e->action) {
    case FTP_FILE_BEGIN:
        m.action = FILE_BEGIN;
        m.name_len = copy_text(m.payload.begin.name, sizeof(m.payload.begin.name), rec->filename,
                               rec->name.len);
        if (rec->name.truncated || rec->name.len > sizeof(m.payload.begin.name)) {
            m.flags |= FILE_BAD;
        }
        (void)file_send(r, &m);
        break;
    case FTP_FILE_DATA:
        m.action = FILE_DATA;
        file_send_data(r, &m, e->data, e->length);
        break;
    case FTP_FILE_END:
        m.action = FILE_END;
        m.end = e->offset;
        m.flags |= e->state == FTP_COMPLETE ? 0U : FILE_BAD;
        (void)file_send(r, &m);
        break;
    default:
        break;
    }
}

void file_restore_smb(void *arg, const struct smb_file_chunk *e)
{
    struct file_restore *r = arg;
    if (r == NULL || e == NULL || (!e->has_key && !e->write)) {
        return;
    }
    struct file_msg m = {.source = FILE_SMB,
                         .session = e->key.session_id,
                         .smb = e->key,
                         .message = e->message_id,
                         .offset = e->offset,
                         .total = UINT64_MAX,
                         .declared = UINT64_MAX,
                         .flags = (e->has_key ? FILE_KEY : 0U) | (e->write ? FILE_WRITE : 0U)};
    switch (e->phase) {
    case SMB_FILE_BEGIN:
        m.action = FILE_BEGIN;
        m.name_len =
            copy_text(m.payload.begin.name, sizeof(m.payload.begin.name), e->name, e->name_len);
        (void)file_send(r, &m);
        break;
    case SMB_FILE_DATA:
        m.action = FILE_DATA;
        file_send_data(r, &m, e->data, e->len);
        break;
    case SMB_FILE_WRITE_RESULT:
        m.action = FILE_ACK;
        m.len = e->len;
        m.flags |= e->state == SMB_COMPLETE ? 0U : FILE_BAD;
        (void)file_send(r, &m);
        break;
    case SMB_FILE_END:
        m.action = FILE_END;
        m.flags |= e->state == SMB_COMPLETE ? 0U : FILE_BAD;
        (void)file_send(r, &m);
        break;
    default:
        break;
    }
}
