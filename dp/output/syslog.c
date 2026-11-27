#include "sinks.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define SEND_MS 250
#define RETRY_MS 1000
#define HOST_MAX 255U

struct output_syslog {
    SSL_CTX *tls_ctx;
    SSL *tls;
    struct sockaddr_storage addr;
    socklen_t addr_len;
    int family;
    int fd;
    int64_t retry;
    enum dp_output_syslog_format format;
    enum dp_output_syslog_transport transport;
    unsigned priority;
    char hostname[HOST_MAX + 1U];
    char peer[HOST_MAX + 1U];
};

static bool valid_hostname(const char *host)
{
    const size_t len = strnlen(host, HOST_MAX + 1U);
    if (len == 0U || len > HOST_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        if ((unsigned char)host[i] < 33U || (unsigned char)host[i] > 126U) {
            return false;
        }
    }
    return true;
}

size_t output_syslog_header(enum dp_output_syslog_format format, const char *host,
                            unsigned priority, uint64_t ts_ns, char *buffer, size_t capacity)
{
    static const char *const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (buffer == NULL || host == NULL || !valid_hostname(host) || priority > 191U) {
        return 0U;
    }
    const time_t seconds = (time_t)(ts_ns / UINT64_C(1000000000));
    struct tm timestamp;
    struct tm *converted = format == DP_OUTPUT_RFC3164 ? localtime_r(&seconds, &timestamp)
                                                       : gmtime_r(&seconds, &timestamp);
    int n;
    if (converted == NULL || timestamp.tm_year < 0 || timestamp.tm_year > 8099 ||
        timestamp.tm_mon < 0 || timestamp.tm_mon >= 12) {
        return 0U;
    }
    if (format == DP_OUTPUT_RFC5424) {
        if (ts_ns == 0U) {
            n = snprintf(buffer, capacity, "<%u>1 - %s probe - - - ", priority, host);
        } else {
            unsigned usec = (unsigned)((ts_ns % UINT64_C(1000000000)) / 1000U);
            n = snprintf(buffer, capacity,
                         "<%u>1 %04d-%02d-%02dT%02d:%02d:%02d.%06uZ %s "
                         "probe - - - ",
                         priority, timestamp.tm_year + 1900, timestamp.tm_mon + 1,
                         timestamp.tm_mday, timestamp.tm_hour, timestamp.tm_min, timestamp.tm_sec,
                         usec, host);
        }
    } else if (format == DP_OUTPUT_RFC3164) {
        n = snprintf(buffer, capacity, "<%u>%s %2d %02d:%02d:%02d %s probe: ", priority,
                     months[timestamp.tm_mon], timestamp.tm_mday, timestamp.tm_hour,
                     timestamp.tm_min, timestamp.tm_sec, host);
    } else {
        return 0U;
    }
    return n > 0 && (size_t)n < capacity ? (size_t)n : 0U;
}

static int64_t now_ms(void)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0
               ? (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000
               : -1;
}

static bool wait_socket(int fd, short events, int64_t deadline)
{
    int64_t now = now_ms();
    if (now < 0 || now >= deadline) {
        return false;
    }
    struct pollfd pfd = {.fd = fd, .events = events};
    return poll(&pfd, 1U, (int)(deadline - now)) == 1 && (pfd.revents & events) != 0;
}

static bool ssl_wait(SSL *tls, int ret, int fd, int64_t deadline)
{
    const int error = SSL_get_error(tls, ret);
    return (error == SSL_ERROR_WANT_WRITE && wait_socket(fd, POLLOUT, deadline)) ||
           (error == SSL_ERROR_WANT_READ && wait_socket(fd, POLLIN, deadline));
}

static void disconnect(struct output_syslog *sink)
{
    SSL_free(sink->tls);
    sink->tls = NULL;
    if (sink->fd >= 0) {
        (void)close(sink->fd);
        sink->fd = -1;
    }
}

static bool tls_connect(struct output_syslog *sink, int64_t deadline)
{
    uint8_t ip[16];
    sink->tls = SSL_new(sink->tls_ctx);
    if (sink->tls == NULL || SSL_set_fd(sink->tls, sink->fd) != 1) {
        return false;
    }
    if (inet_pton(AF_INET, sink->peer, ip) == 1 || inet_pton(AF_INET6, sink->peer, ip) == 1) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(sink->tls), sink->peer) != 1) {
            return false;
        }
    } else if (SSL_set_tlsext_host_name(sink->tls, sink->peer) != 1 ||
               SSL_set1_host(sink->tls, sink->peer) != 1) {
        return false;
    }
    for (unsigned i = 0U; i < 64U; i++) {
        ERR_clear_error();
        const int ret = SSL_connect(sink->tls);
        if (ret == 1) {
            return true;
        }
        if (!ssl_wait(sink->tls, ret, sink->fd, deadline)) {
            return false;
        }
    }
    return false;
}

static bool connect_socket(struct output_syslog *sink, int64_t deadline)
{
    int kind = sink->transport == DP_OUTPUT_UDP ? SOCK_DGRAM : SOCK_STREAM;
    sink->fd = socket(sink->family, kind | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sink->fd < 0) {
        return false;
    }
    if (connect(sink->fd, (struct sockaddr *)&sink->addr, sink->addr_len) != 0) {
        int err = 0;
        socklen_t len = sizeof(err);
        if (errno != EINPROGRESS || !wait_socket(sink->fd, POLLOUT, deadline) ||
            getsockopt(sink->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
            return false;
        }
    }
    return sink->transport != DP_OUTPUT_TLS || tls_connect(sink, deadline);
}

struct output_syslog *output_syslog_open(const struct dp_output_config *config)
{
    const char *host = config->syslog.host;
    const char *hostname = config->syslog.hostname == NULL ? "-" : config->syslog.hostname;
    if (host == NULL || !valid_hostname(host) || !valid_hostname(hostname) ||
        config->syslog.port == NULL || config->syslog.priority > 191U ||
        (unsigned)config->syslog.transport > DP_OUTPUT_TLS ||
        (unsigned)config->syslog.format > DP_OUTPUT_RFC3164) {
        return NULL;
    }
    struct addrinfo *addrs;
    const struct addrinfo hints = {
        .ai_socktype = config->syslog.transport == DP_OUTPUT_UDP ? SOCK_DGRAM : SOCK_STREAM,
        .ai_flags = AI_NUMERICSERV,
    };
    if (getaddrinfo(host, config->syslog.port, &hints, &addrs) != 0) {
        return NULL;
    }
    struct output_syslog *sink = calloc(1, sizeof(*sink));
    if (sink == NULL || addrs->ai_addrlen > sizeof(sink->addr)) {
        freeaddrinfo(addrs);
        free(sink);
        return NULL;
    }
    memcpy(&sink->addr, addrs->ai_addr, addrs->ai_addrlen);
    sink->addr_len = addrs->ai_addrlen;
    sink->family = addrs->ai_family;
    freeaddrinfo(addrs);
    sink->fd = -1;
    sink->transport = config->syslog.transport;
    sink->format = config->syslog.format;
    sink->priority = config->syslog.priority;
    memcpy(sink->peer, host, strlen(host) + 1U);
    memcpy(sink->hostname, hostname, strlen(hostname) + 1U);
    if (sink->transport == DP_OUTPUT_TLS) {
        sink->tls_ctx = SSL_CTX_new(TLS_client_method());
        if (sink->tls_ctx == NULL ||
            SSL_CTX_set_min_proto_version(sink->tls_ctx, TLS1_2_VERSION) != 1 ||
            (config->syslog.ca_file == NULL
                 ? SSL_CTX_set_default_verify_paths(sink->tls_ctx)
                 : SSL_CTX_load_verify_locations(sink->tls_ctx, config->syslog.ca_file, NULL)) !=
                1) {
            output_syslog_close(sink);
            return NULL;
        }
        SSL_CTX_set_verify(sink->tls_ctx, SSL_VERIFY_PEER, NULL);
    }
    return sink;
}

static bool write_stream(struct output_syslog *sink, const char *p, size_t len, int64_t deadline)
{
    for (unsigned i = 0U; len != 0U && i < 256U; i++) {
        ssize_t n;
        if (sink->tls != NULL) {
            ERR_clear_error();
            n = SSL_write(sink->tls, p, (int)len);
            if (n <= 0 && !ssl_wait(sink->tls, (int)n, sink->fd, deadline)) {
                return false;
            }
        } else {
            n = send(sink->fd, p, len, MSG_NOSIGNAL);
            if (n < 0 && (errno != EAGAIN || !wait_socket(sink->fd, POLLOUT, deadline))) {
                return false;
            }
        }
        if (n > 0) {
            len -= (size_t)n;
            p += n;
        }
    }
    return len == 0U;
}

bool output_syslog_send(struct output_syslog *sink, const struct dp_output_json *json)
{
    char header[HOST_MAX + 82U];
    size_t n = output_syslog_header(sink->format, sink->hostname, sink->priority, json->ts_ns,
                                    header, sizeof(header));
    size_t message_len = n + json->length;
    if (n == 0U || (sink->format == DP_OUTPUT_RFC3164 && message_len > 1024U) ||
        (sink->transport == DP_OUTPUT_UDP && message_len > 65507U)) {
        return false;
    }
    int64_t now = now_ms();
    if (now < 0 || now < sink->retry) {
        return false;
    }
    int64_t deadline = now + SEND_MS;
    if (sink->fd >= 0 || connect_socket(sink, deadline)) {
        if (sink->transport == DP_OUTPUT_UDP) {
            struct iovec io[] = {{header, n}, {json->data, json->length}};
            const struct msghdr msg = {.msg_iov = io, .msg_iovlen = 2U};
            if (sendmsg(sink->fd, &msg, MSG_NOSIGNAL) == (ssize_t)message_len) {
                return true;
            }
        } else {
            char prefix[24];
            int prefix_len = snprintf(prefix, sizeof(prefix), "%zu ", message_len);
            if (prefix_len > 0 && (size_t)prefix_len < sizeof(prefix) &&
                write_stream(sink, prefix, (size_t)prefix_len, deadline) &&
                write_stream(sink, header, n, deadline) &&
                write_stream(sink, json->data, json->length, deadline)) {
                return true;
            }
        }
    }
    disconnect(sink);
    sink->retry = now + RETRY_MS;
    return false;
}

void output_syslog_close(struct output_syslog *sink)
{
    if (sink->tls != NULL) {
        int64_t deadline = now_ms() + SEND_MS;
        for (unsigned i = 0U; i < 64U; i++) {
            ERR_clear_error();
            int ret = SSL_shutdown(sink->tls);
            if (ret == 1 || (ret < 0 && !ssl_wait(sink->tls, ret, sink->fd, deadline))) {
                break;
            }
        }
    }
    disconnect(sink);
    SSL_CTX_free(sink->tls_ctx);
    free(sink);
}
