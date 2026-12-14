#include "http_response.h"
#include "rowbinary.h"
#include "sinks.h"

#include <errno.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CLICKHOUSE_TIMEOUT_MS 1000U
#define CLICKHOUSE_RETRY_MS 1000U
#define CLICKHOUSE_INTERVAL_MS 1000U
#define CLICKHOUSE_ROWS_MAX 100000U

struct clickhouse_batch {
    uint8_t *data;
    size_t capacity;
    uint32_t length;
    uint32_t count;
    uint16_t type;
    uint64_t due_ms;
};

struct output_clickhouse {
    struct dp_output_stats *stats;
    struct output_spool *spool;
    struct sockaddr_storage address;
    socklen_t address_length;
    size_t batch_limit;
    uint64_t retry_ms;
    struct clickhouse_batch batches[OUTPUT_ROWBINARY_TABLES];
    uint8_t row[OUTPUT_ROWBINARY_MAX];
};

static bool wait_socket(int fd, short events, uint64_t deadline)
{
    struct pollfd pollfd = {.fd = fd, .events = events};
    const uint64_t now = output_now_ms();
    return now < deadline && poll(&pollfd, 1U, (int)(deadline - now)) > 0 &&
           (pollfd.revents & (events | POLLHUP)) != 0;
}

static bool connect_http(int fd, struct output_clickhouse *sink, uint64_t deadline)
{
    if (connect(fd, (const struct sockaddr *)&sink->address, sink->address_length) == 0) {
        return true;
    }
    int error;
    socklen_t length = sizeof(error);
    return errno == EINPROGRESS && wait_socket(fd, POLLOUT, deadline) &&
           getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0;
}

static bool send_all(int fd, const void *data, size_t length, uint64_t deadline)
{
    const uint8_t *bytes = data;
    while (length != 0U && wait_socket(fd, POLLOUT, deadline)) {
        const ssize_t sent = send(fd, bytes, length, MSG_NOSIGNAL);
        if (sent <= 0) {
            return false;
        }
        bytes += sent;
        length -= (size_t)sent;
    }
    return length == 0U;
}

static bool success_response(int fd, uint64_t deadline)
{
    char response[OUTPUT_HTTP_RESPONSE_MAX + 1U];
    size_t length = 0U;
    while (length < OUTPUT_HTTP_RESPONSE_MAX && wait_socket(fd, POLLIN, deadline)) {
        const ssize_t received = recv(fd, response + length, OUTPUT_HTTP_RESPONSE_MAX - length, 0);
        if (received < 0) {
            return false;
        }
        if (received == 0) {
            response[length] = '\0';
            return output_http_response_ok(response, length);
        }
        length += (size_t)received;
    }
    return false;
}

static bool insert(struct output_clickhouse *sink, struct output_spool_record record,
                   const void *data)
{
    if (record.key >= OUTPUT_ROWBINARY_TABLES) {
        return false;
    }
    char request[320];
    const int size = snprintf(
        request, sizeof(request),
        "POST /?wait_end_of_query=1&query=INSERT%%20INTO%%20probe_xdr_%s%%20FORMAT%%20RowBinary"
        " HTTP/1.0\r\nHost: clickhouse\r\nConnection: close\r\n"
        "Content-Type: application/octet-stream\r\nContent-Length: %" PRIu32 "\r\n\r\n",
        output_rowbinary_table((unsigned)record.key), record.length);
    if (size < 0 || (size_t)size >= sizeof(request)) {
        return false;
    }
    int fd = socket(sink->address.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return false;
    }
    const uint64_t deadline = output_now_ms() + CLICKHOUSE_TIMEOUT_MS;
    const bool ok = connect_http(fd, sink, deadline) &&
                    send_all(fd, request, (size_t)size, deadline) &&
                    send_all(fd, data, record.length, deadline) && success_response(fd, deadline);
    (void)close(fd);
    return ok;
}

static bool deliver(struct output_clickhouse *sink, struct output_spool_record record,
                    const void *data)
{
    if (insert(sink, record, data)) {
        sink->stats->clickhouse_delivered += record.count;
        return true;
    }
    sink->stats->clickhouse_errors++;
    sink->retry_ms = output_now_ms() + CLICKHOUSE_RETRY_MS;
    return false;
}

static void flush(struct output_clickhouse *sink, unsigned table)
{
    struct clickhouse_batch *batch = &sink->batches[table];
    const struct output_spool_record record = {
        .destination = OUTPUT_DEST_CLICKHOUSE,
        .type = batch->type,
        .count = batch->count,
        .length = batch->length,
        .key = table,
    };
    if (output_spool_next(sink->spool, OUTPUT_DEST_CLICKHOUSE) != NULL ||
        output_now_ms() < sink->retry_ms || !deliver(sink, record, batch->data)) {
        (void)output_spool_put(sink->spool, record, batch->data);
    }
    batch->length = 0U;
    batch->count = 0U;
}

struct output_clickhouse *output_clickhouse_open(const struct dp_output_config *config,
                                                 struct dp_output_stats *stats,
                                                 struct output_spool *spool)
{
    const char *host = config->clickhouse.host;
    if (host == NULL || *host == '\0') {
        return NULL;
    }
    const char *port = config->clickhouse.port == NULL ? "8123" : config->clickhouse.port;
    const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
    struct addrinfo *addresses;
    if (getaddrinfo(host, port, &hints, &addresses) != 0) {
        return NULL;
    }
    struct output_clickhouse *sink = NULL;
    if (addresses->ai_addrlen <= sizeof(struct sockaddr_storage)) {
        sink = calloc(1U, sizeof(*sink));
        if (sink != NULL) {
            memcpy(&sink->address, addresses->ai_addr, addresses->ai_addrlen);
            sink->address_length = addresses->ai_addrlen;
            sink->spool = spool;
            sink->stats = stats;
            sink->batch_limit = output_spool_max_payload(spool);
        }
    }
    freeaddrinfo(addresses);
    return sink;
}

static bool append_row(struct output_clickhouse *sink, uint16_t type, unsigned table, size_t size)
{
    if (size == 0U) {
        sink->stats->clickhouse_errors++;
        return false;
    }
    struct clickhouse_batch *batch = &sink->batches[table];
    if (batch->count != 0U && size > sink->batch_limit - batch->length) {
        flush(sink, table);
    }
    const size_t required = batch->length + size;
    if (required > batch->capacity) {
        size_t capacity = batch->capacity == 0U ? 4096U : batch->capacity;
        while (capacity < required) {
            capacity *= 2U;
        }
        uint8_t *buffer = realloc(batch->data, capacity);
        if (buffer == NULL) {
            sink->stats->clickhouse_errors++;
            return false;
        }
        batch->data = buffer;
        batch->capacity = capacity;
    }
    if (batch->count == 0U) {
        batch->type = type;
        batch->due_ms = output_now_ms() + CLICKHOUSE_INTERVAL_MS;
    }
    memcpy(batch->data + batch->length, sink->row, size);
    batch->length += (uint32_t)size;
    if (++batch->count == CLICKHOUSE_ROWS_MAX || size > sink->batch_limit) {
        flush(sink, table);
    }
    return true;
}

void output_clickhouse_add(struct output_clickhouse *sink, uint16_t type, const uint8_t *data,
                           size_t length)
{
    unsigned table = 0U;
    size_t size = output_rowbinary(data, length, sink->row, &table);
    (void)append_row(sink, type, table, size);
}

bool output_clickhouse_add_prepared(struct output_clickhouse *sink,
                                    const struct dp_output_json *json)
{
    unsigned table = 0U;
    size_t size =
        output_rowbinary_prepared(json->data, json->length, json->type, sink->row, &table);
    return append_row(sink, json->type, table, size);
}

void output_clickhouse_poll(struct output_clickhouse *sink, bool stopping)
{
    struct output_spool_entry *entry = output_spool_next(sink->spool, OUTPUT_DEST_CLICKHOUSE);
    if (entry != NULL && output_now_ms() >= sink->retry_ms) {
        void *data = output_spool_read(sink->spool, entry);
        if (data != NULL && deliver(sink, output_spool_metadata(entry), data)) {
            (void)output_spool_ack(sink->spool, entry);
        } else {
            sink->retry_ms = output_now_ms() + CLICKHOUSE_RETRY_MS;
        }
        free(data);
    }
    const uint64_t now = output_now_ms();
    for (unsigned table = 0; table < OUTPUT_ROWBINARY_TABLES; table++) {
        const struct clickhouse_batch *batch = &sink->batches[table];
        if (batch->count != 0U && (stopping || now >= batch->due_ms)) {
            flush(sink, table);
        }
    }
}

void output_clickhouse_close(struct output_clickhouse *sink)
{
    for (unsigned table = 0; table < OUTPUT_ROWBINARY_TABLES; table++) {
        free(sink->batches[table].data);
    }
    free(sink);
}
