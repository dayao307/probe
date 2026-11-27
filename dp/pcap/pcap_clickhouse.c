#include <arpa/inet.h>
#include <event2/buffer.h>
#include <event2/bufferevent_ssl.h>
#include <event2/dns.h>
#include <event2/event.h>
#include <event2/http.h>
#include <openssl/ssl.h>
#include <stdlib.h>
#include <string.h>

#include "pcap_archive.h"

struct pcap_ch_http {
    struct evhttp_uri *uri;
    struct event_base *base;
    struct evdns_base *dns;
    SSL_CTX *tls;
    const char *user;
    const char *password;
    char host[256];
    int port;
};

struct pcap_ch_response {
    struct event_base *base;
    int status;
    bool has_body;
};

void pcap_ch_destroy(struct pcap_clickhouse *ch)
{
    struct pcap_ch_http *http = ch->http;
    SSL_CTX_free(http->tls);
    if (http->dns != NULL) {
        evdns_base_free(http->dns, 0);
    }
    if (http->base != NULL) {
        event_base_free(http->base);
    }
    if (http->uri != NULL) {
        evhttp_uri_free(http->uri);
    }
    free(http);
    ch->http = NULL;
}

bool pcap_ch_init(struct pcap_clickhouse *ch, const char *endpoint, const char *user,
                  const char *password)
{
    struct pcap_ch_http *http = calloc(1, sizeof(*http));
    if (http == NULL) {
        return false;
    }
    ch->http = http;
    http->uri = evhttp_uri_parse(endpoint);
    if (http->uri == NULL) {
        pcap_ch_destroy(ch);
        return false;
    }
    const char *host = evhttp_uri_get_host(http->uri);
    const bool tls = strcmp(evhttp_uri_get_scheme(http->uri), "https") == 0;
    http->port = evhttp_uri_get_port(http->uri);
    if (http->port < 0) {
        http->port = tls ? 443 : 80;
    }
    size_t length = host != NULL ? strlen(host) : 0;
    if (length == 0 || length >= sizeof(http->host) || http->port == 0 ||
        evhttp_uri_get_userinfo(http->uri) != NULL) {
        pcap_ch_destroy(ch);
        return false;
    }
    /* Host 头保留 IPv6 方括号，DNS 和证书校验使用裸地址。 */
    if (host[0] == '[' && length > 2 && host[length - 1] == ']') {
        ++host;
        length -= 2;
    }
    memcpy(http->host, host, length);
    if (!tls && strcmp(http->host, "127.0.0.1") != 0 && strcmp(http->host, "::1") != 0) {
        fputs("ClickHouse requires HTTPS outside loopback\n", stderr);
        pcap_ch_destroy(ch);
        return false;
    }
    http->user = user;
    http->password = password != NULL ? password : "";
    http->base = event_base_new();
    if (http->base != NULL) {
        http->dns = evdns_base_new(http->base, 1);
    }
    if (tls) {
        http->tls = SSL_CTX_new(TLS_client_method());
    }
    if (http->dns == NULL ||
        (tls && (http->tls == NULL || SSL_CTX_set_default_verify_paths(http->tls) != 1))) {
        pcap_ch_destroy(ch);
        return false;
    }
    if (tls) {
        SSL_CTX_set_verify(http->tls, SSL_VERIFY_PEER, NULL);
    }
    return true;
}

static struct bufferevent *tls_stream(const struct pcap_ch_http *http)
{
    SSL *ssl = SSL_new(http->tls);
    if (ssl == NULL) {
        return NULL;
    }
    struct bufferevent *stream = NULL;
    uint8_t address[16];
    const char *host = http->host;
    bool ip = inet_pton(AF_INET, host, address) == 1 || inet_pton(AF_INET6, host, address) == 1;
    if (ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) == 1
           : SSL_set1_host(ssl, host) == 1 && SSL_set_tlsext_host_name(ssl, host) == 1) {
        stream = bufferevent_openssl_socket_new(http->base, -1, ssl, BUFFEREVENT_SSL_CONNECTING,
                                                BEV_OPT_CLOSE_ON_FREE);
    }
    if (stream == NULL) {
        SSL_free(ssl);
    }
    return stream;
}

static void receive_response(struct evhttp_request *request, void *arg)
{
    struct pcap_ch_response *response = arg;
    if (request != NULL) {
        response->status = evhttp_request_get_response_code(request);
        response->has_body = evbuffer_get_length(evhttp_request_get_input_buffer(request)) != 0;
    }
    (void)event_base_loopbreak(response->base);
}

static void request_deadline(evutil_socket_t fd, short events, void *arg)
{
    (void)fd;
    (void)events;
    (void)event_base_loopbreak(arg);
}

static bool request_target(const struct evhttp_uri *uri, const char *query, char *out, size_t size)
{
    const char *path = evhttp_uri_get_path(uri);
    const char *params = evhttp_uri_get_query(uri);
    char *escaped = evhttp_uriencode(query, -1, 0);
    if (escaped == NULL) {
        return false;
    }
    /* 保留 database 等参数，并等待 ClickHouse 同步完成 DML。 */
    int len = snprintf(out, size, "%s?%s%slightweight_deletes_sync=1&wait_end_of_query=1&query=%s",
                       path != NULL && path[0] != '\0' ? path : "/", params != NULL ? params : "",
                       params != NULL && params[0] != '\0' ? "&" : "", escaped);
    free(escaped);
    return len > 0 && (size_t)len < size;
}

static bool set_request_headers(struct evhttp_request *request, const struct pcap_ch_http *http,
                                size_t size)
{
    struct evkeyvalq *headers = evhttp_request_get_output_headers(request);
    char host[272];
    char length[32];
    (void)snprintf(host, sizeof(host), "%s:%d", evhttp_uri_get_host(http->uri), http->port);
    (void)snprintf(length, sizeof(length), "%zu", size);
    return evhttp_add_header(headers, "Host", host) == 0 &&
           evhttp_add_header(headers, "Connection", "close") == 0 &&
           evhttp_add_header(headers, "Content-Length", length) == 0 &&
           evhttp_add_header(headers, "Content-Type", "application/octet-stream") == 0 &&
           (http->user == NULL ||
            (evhttp_add_header(headers, "X-ClickHouse-User", http->user) == 0 &&
             evhttp_add_header(headers, "X-ClickHouse-Key", http->password) == 0));
}

static bool post(struct pcap_clickhouse *ch, const char *query, const void *data, size_t size)
{
    const struct pcap_ch_http *http = ch->http;
    char target[4096];
    if (!request_target(http->uri, query, target, sizeof(target))) {
        return false;
    }
    struct bufferevent *stream = http->tls != NULL ? tls_stream(http) : NULL;
    if (http->tls != NULL && stream == NULL) {
        return false;
    }
    struct evhttp_connection *connection = evhttp_connection_base_bufferevent_new(
        http->base, http->dns, stream, http->host, (uint16_t)http->port);
    if (connection == NULL) {
        if (stream != NULL) {
            bufferevent_free(stream);
        }
        return false;
    }
    evhttp_connection_set_max_headers_size(connection, 32 * 1024);
    evhttp_connection_set_max_body_size(connection, 64 * 1024);
    struct pcap_ch_response response = {.base = http->base};
    struct evhttp_request *request = evhttp_request_new(receive_response, &response);
    struct event *deadline = evtimer_new(http->base, request_deadline, http->base);
    const struct timeval timeout = {.tv_sec = 15};
    bool ok =
        request != NULL && deadline != NULL && evtimer_add(deadline, &timeout) == 0 &&
        set_request_headers(request, http, size) &&
        (size == 0 || evbuffer_add(evhttp_request_get_output_buffer(request), data, size) == 0);
    if (ok) {
        /* 由调用方统一释放，包括同步提交失败或达到总超时的情况。 */
        evhttp_request_own(request);
        ok = evhttp_make_request(connection, request, EVHTTP_REQ_POST, target) == 0 &&
             event_base_dispatch(http->base) == 0 && response.status == 200 && !response.has_body;
    }
    if (deadline != NULL) {
        event_free(deadline);
    }
    evhttp_connection_free(connection);
    if (request != NULL) {
        evhttp_request_free(request);
    }
    if (!ok) {
        fprintf(stderr, "ClickHouse request failed: HTTP %d\n", response.status);
    }
    return ok;
}

static uint8_t *put_string(uint8_t *dst, const char *string)
{
    size_t len = strlen(string); /* 两种已验证名称均小于 128 字节，长度只需一个 LEB128 字节。 */
    *dst++ = (uint8_t)len;
    memcpy(dst, string, len);
    return dst + len;
}

static void put_ip(uint8_t *dst, const uint8_t *src, uint8_t version)
{
    memset(dst, 0, 16);
    if (version == 4) {
        dst[10] = 0xff;
        dst[11] = 0xff;
        memcpy(dst + 12, src, 4);
    } else if (version == 6) {
        memcpy(dst, src, 16);
    }
}

bool pcap_ch_import(struct pcap_archive *archive, const struct pcap_shard *shard, FILE *index,
                    uint64_t pcap_size, const struct pcap_index_meta *meta)
{
    static const char query[] =
        "INSERT INTO pcap_index (store_id, shard, ts_ns, session_id, packet_offset, block_len, "
        "orig_len, src_ip, dst_ip, src_port, dst_port, ip_version, l4_proto, direction, reason, "
        "worker, port_id, caplen) SETTINGS async_insert=0 FORMAT RowBinary";
    uint8_t raw[DP_PCAP_INDEX_RECORD_SIZE];
    uint64_t previous_end = 0;
    uint8_t *out = archive->batch;
    for (uint64_t i = 0; i < meta->records; ++i) {
        struct dp_pcap_index_record row;
        if (fread(raw, 1, sizeof(raw), index) != sizeof(raw) ||
            !pcap_index_decode_row(raw, pcap_size, previous_end, &row)) {
            return false;
        }
        previous_end = row.offset + row.block_len;
        out = put_string(out, archive->store);
        out = put_string(out, shard->name);
        /* 与 .idx 记录的字段顺序一致，只把地址统一成 16 字节 IPv6 表示。 */
        put_ip(raw + 32, row.src, row.ip_version);
        put_ip(raw + 48, row.dst, row.ip_version);
        memcpy(out, raw, sizeof(raw));
        out += sizeof(raw);
        if ((i + 1) % PCAP_INDEX_BATCH == 0 || i + 1 == meta->records) {
            if (!post(&archive->ch, query, archive->batch, (size_t)(out - archive->batch))) {
                return false;
            }
            out = archive->batch;
        }
    }
    return true;
}

bool pcap_ch_delete(struct pcap_archive *archive, const struct pcap_shard *shard)
{
    char query[256];
    /* store_id 经过白名单校验，shard 名称由解析器重新构造。 */
    int len = snprintf(query, sizeof(query),
                       "DELETE FROM pcap_index WHERE store_id = '%s' AND shard = '%s'",
                       archive->store, shard->name);
    return len > 0 && (size_t)len < sizeof(query) && post(&archive->ch, query, NULL, 0);
}
