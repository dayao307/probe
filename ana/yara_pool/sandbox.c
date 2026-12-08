/* 有界 HTTP 沙箱客户端。author : devin_ai */
#define _GNU_SOURCE
#include "yara_internal.h"

#include <event2/buffer.h>
#include <event2/event.h>
#include <event2/http.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <yyjson.h>

struct yara_http {
    struct evhttp_uri *url;
    char connect_host[YARA_MAX_URL + 1U];
    char target[YARA_MAX_URL + 2U];
    unsigned timeout;
};

enum yara_verdict yara_http_parse(const char *data, size_t len)
{
    if (len == 0U || len > YARA_MAX_REPLY) {
        return YARA_UNKNOWN;
    }
    yyjson_doc *doc = yyjson_read(data, len, 0U);
    yyjson_val *field = yyjson_obj_get(yyjson_doc_get_root(doc), "verdict");
    const enum yara_verdict result = yyjson_equals_str(field, "malicious")    ? YARA_MALICIOUS
                                     : yyjson_equals_str(field, "suspicious") ? YARA_SUSPICIOUS
                                     : yyjson_equals_str(field, "clean")      ? YARA_CLEAN
                                                                              : YARA_UNKNOWN;
    yyjson_doc_free(doc);
    return result;
}

struct yara_http *yara_http_create(const char *url, unsigned timeout)
{
    if (strnlen(url, YARA_MAX_URL + 1U) > YARA_MAX_URL || timeout == 0U ||
        timeout > YARA_MAX_TIMEOUT) {
        return NULL;
    }
    struct yara_http *http = calloc(1U, sizeof(*http));
    if (http == NULL) {
        return NULL;
    }
    http->url = evhttp_uri_parse(url);
    if (http->url != NULL) {
        const char *scheme = evhttp_uri_get_scheme(http->url);
        const char *host = evhttp_uri_get_host(http->url);
        const char *path = evhttp_uri_get_path(http->url);
        const char *query = evhttp_uri_get_query(http->url);
        const int n = snprintf(http->target, sizeof(http->target), "%s%s%s",
                               path == NULL || *path == '\0' ? "/" : path, query == NULL ? "" : "?",
                               query == NULL ? "" : query);
        if (scheme != NULL && strcmp(scheme, "http") == 0 && host != NULL && *host != '\0' &&
            evhttp_uri_get_port(http->url) != 0 && evhttp_uri_get_userinfo(http->url) == NULL &&
            evhttp_uri_get_fragment(http->url) == NULL && n > 0 &&
            (size_t)n < sizeof(http->target)) {
            size_t host_len = strlen(host);
            if (host_len > 2U && host[0] == '[' && host[host_len - 1U] == ']') {
                ++host;
                host_len -= 2U;
            }
            memcpy(http->connect_host, host, host_len);
            http->connect_host[host_len] = '\0';
            http->timeout = timeout;
            return http;
        }
    }
    yara_http_destroy(http);
    return NULL;
}

void yara_http_destroy(struct yara_http *http)
{
    if (http != NULL) {
        if (http->url != NULL) {
            evhttp_uri_free(http->url);
        }
        free(http);
    }
}

struct sandbox_reply {
    struct event_base *base;
    enum yara_verdict verdict;
};

static void http_done(struct evhttp_request *req, void *arg)
{
    struct sandbox_reply *reply = arg;
    if (req != NULL && evhttp_request_get_response_code(req) >= 200 &&
        evhttp_request_get_response_code(req) < 300) {
        struct evbuffer *body = evhttp_request_get_input_buffer(req);
        char text[YARA_MAX_REPLY];
        const size_t len = evbuffer_get_length(body);
        if (len <= sizeof(text) && evbuffer_copyout(body, text, len) == (ssize_t)len) {
            reply->verdict = yara_http_parse(text, len);
        }
    }
    event_base_loopbreak(reply->base);
}

static bool fill_request(struct evhttp_request *req, const struct yara_http *http,
                         const struct yara_request *request, int fd)
{
    char host[YARA_MAX_URL + 1U], length[16];
    const char *hostname = evhttp_uri_get_host(http->url);
    const int port = evhttp_uri_get_port(http->url);
    const int n = port < 0 ? snprintf(host, sizeof(host), "%s", hostname)
                           : snprintf(host, sizeof(host), "%s:%d", hostname, port);
    struct evkeyvalq *headers = evhttp_request_get_output_headers(req);
    if (n <= 0 || (size_t)n >= sizeof(host) ||
        snprintf(length, sizeof(length), "%u", request->size) <= 0 ||
        evhttp_add_header(headers, "Host", host) != 0 ||
        evhttp_add_header(headers, "Content-Type", "application/octet-stream") != 0 ||
        evhttp_add_header(headers, "Content-Length", length) != 0 ||
        evhttp_add_header(headers, "X-File-SHA256", request->sha256) != 0) {
        return false;
    }
    if (request->size == 0U) {
        return true;
    }
    const int copy = dup(fd);
    if (copy < 0) {
        return false;
    }
    if (evbuffer_add_file(evhttp_request_get_output_buffer(req), copy, 0, request->size) != 0) {
        close(copy);
        return false;
    }
    return true;
}

enum yara_verdict yara_http_scan(const struct yara_http *http, const struct yara_request *request,
                                 int fd)
{
    if (http == NULL) {
        return YARA_UNKNOWN;
    }
    struct sandbox_reply reply = {.base = event_base_new()};
    if (reply.base == NULL) {
        return YARA_UNKNOWN;
    }
    const int port = evhttp_uri_get_port(http->url);
    struct evhttp_connection *conn = evhttp_connection_base_new(
        reply.base, NULL, http->connect_host, port < 0 ? 80 : (uint16_t)port);
    if (conn != NULL) {
        const struct timeval timeout = {.tv_sec = http->timeout};
        evhttp_connection_set_timeout_tv(conn, &timeout);
        evhttp_connection_set_max_headers_size(conn, 8192);
        evhttp_connection_set_max_body_size(conn, YARA_MAX_REPLY);
        struct evhttp_request *req = evhttp_request_new(http_done, &reply);
        if (req != NULL) {
            if (!fill_request(req, http, request, fd)) {
                evhttp_request_free(req);
            } else if (event_base_loopexit(reply.base, &timeout) == 0) {
                if (evhttp_make_request(conn, req, EVHTTP_REQ_POST, http->target) == 0) {
                    (void)event_base_dispatch(reply.base);
                }
            } else {
                evhttp_request_free(req);
            }
        }
        evhttp_connection_free(conn);
    }
    event_base_free(reply.base);
    return reply.verdict;
}
