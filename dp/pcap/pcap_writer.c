/* 写盘线程：排空每 Worker SPSC 环，按 256 MiB 分片写 PCAPNG（O_DIRECT + 预分配）与索引。
 * Writer thread: drain per-worker SPSC rings into PCAPNG shards (O_DIRECT + prealloc) and index. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <rte_malloc.h>

#include "dp_pcap.h"

#define WRITER_ALIGN 4096U
#define WRITER_DEQUEUE 64U
#define WRITER_SLEEP_NS 100000L
#define WRITER_RETRY_NS UINT64_C(1000000000)
#define WRITER_INDEX_BATCH 4096U
#define WRITER_SHARD_MIN (UINT64_C(1) << 20)
#define WRITER_SHARD_MAX (UINT64_C(1) << 40)
#define WRITER_BUFFER_MIN (DP_PCAPNG_MAX_BLOCK + 2U * WRITER_ALIGN)
#define WRITER_BUFFER_MAX (64U << 20)
#define NS_PER_SEC UINT64_C(1000000000)

enum writer_counter {
    WC_PACKETS,
    WC_BYTES,
    WC_SHARDS,
    WC_WRITE_ERRORS,
    WC_ERROR_DROPS,
    WC_DIRECT_FALLBACK,
    WC_INDEX_RECORDS,
};

_Static_assert(WC_INDEX_RECORDS < 7, "counter array size");

static void count(struct dp_pcap_writer *writer, enum writer_counter id, uint64_t value)
{
    atomic_fetch_add_explicit(&writer->counters[id], value, memory_order_relaxed);
}

static uint64_t realtime_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

static uint64_t scale(uint64_t delta, uint64_t hz)
{
    return (delta / hz) * NS_PER_SEC + ((delta % hz) * NS_PER_SEC) / hz;
}

/* TSC → UNIX 纳秒。 / TSC to UNIX nanoseconds. */
static uint64_t tsc_to_ns(const struct dp_pcap_writer_params *params, uint64_t tsc)
{
    uint64_t hz = params->tsc_hz == 0U ? NS_PER_SEC : params->tsc_hz;

    if (tsc >= params->base_tsc) {
        return params->base_ns + scale(tsc - params->base_tsc, hz);
    }
    uint64_t back = scale(params->base_tsc - tsc, hz);
    return back > params->base_ns ? 0U : params->base_ns - back;
}

void dp_pcap_writer_params_default(struct dp_pcap_writer_params *params)
{
    if (params == NULL) {
        return;
    }
    memset(params, 0, sizeof(*params));
    params->directory = ".";
    params->shard_bytes = UINT64_C(256) << 20;
    params->buffer_bytes = 1U << 20;
    params->ring_size = 16384U;
    params->flush_ms = 1000U;
    params->tsc_hz = NS_PER_SEC;
    params->direct_io = true;
}

static bool params_valid(const struct dp_pcap_writer_params *params, uint16_t workers)
{
    return params != NULL && params->directory != NULL && params->directory[0] != '\0' &&
           strlen(params->directory) < 256U && workers > 0U && workers <= DP_PCAP_MAX_WORKERS &&
           params->shard_bytes >= WRITER_SHARD_MIN && params->shard_bytes <= WRITER_SHARD_MAX &&
           params->buffer_bytes >= WRITER_BUFFER_MIN && params->buffer_bytes <= WRITER_BUFFER_MAX &&
           params->ring_size >= 64U && params->ring_size <= DP_PCAP_RING_MAX &&
           rte_is_power_of_2(params->ring_size);
}

bool dp_pcap_writer_init(struct dp_pcap_writer *writer, const struct dp_pcap_writer_params *params,
                         uint16_t workers, int socket_id)
{
    if (writer == NULL || !params_valid(params, workers)) {
        return false;
    }
    memset(writer, 0, sizeof(*writer));
    writer->params = *params;
    writer->params.buffer_bytes = (uint32_t)RTE_ALIGN_FLOOR(params->buffer_bytes, WRITER_ALIGN);
    writer->fd = -1;
    writer->index_fd = -1;
    atomic_init(&writer->stop, false);
    for (unsigned int i = 0U; i < RTE_DIM(writer->counters); i++) {
        atomic_init(&writer->counters[i], 0U);
    }
    writer->buffer =
        rte_zmalloc_socket("pcap_wbuf", writer->params.buffer_bytes, WRITER_ALIGN, socket_id);
    writer->index_capacity = WRITER_INDEX_BATCH;
    writer->index_pending =
        rte_zmalloc_socket("pcap_widx", sizeof(*writer->index_pending) * writer->index_capacity,
                           RTE_CACHE_LINE_SIZE, socket_id);
    if (writer->buffer == NULL || writer->index_pending == NULL) {
        dp_pcap_writer_destroy(writer);
        return false;
    }
    for (uint16_t i = 0U; i < workers; i++) {
        char name[RTE_RING_NAMESIZE];

        (void)snprintf(name, sizeof(name), "pcapw_%u_%u", params->instance_id, i);
        writer->rings[i] = rte_ring_create_elem(name, sizeof(struct dp_pcap_req), params->ring_size,
                                                socket_id, RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (writer->rings[i] == NULL) {
            dp_pcap_writer_destroy(writer);
            return false;
        }
        writer->ring_count++;
    }
    return true;
}

struct rte_ring *dp_pcap_writer_ring(struct dp_pcap_writer *writer, uint16_t worker)
{
    if (writer == NULL || worker >= writer->ring_count) {
        return NULL;
    }
    return writer->rings[worker];
}

static bool write_full(int fd, const uint8_t *data, size_t length, uint64_t offset)
{
    size_t done = 0U;

    for (unsigned int attempt = 0U; attempt < 64U && done < length; attempt++) {
        ssize_t rc = pwrite(fd, data + done, length - done, (off_t)(offset + done));

        if (rc < 0 && errno == EINTR) {
            continue;
        }
        if (rc <= 0) {
            return false;
        }
        done += (size_t)rc;
    }
    return done == length;
}

/* 写出缓冲：只提交整块对齐部分；final 时补零写尾块。 / Flush aligned blocks; pad the tail. */
static bool buffer_flush(struct dp_pcap_writer *writer, bool tail)
{
    size_t aligned = RTE_ALIGN_FLOOR(writer->buffer_used, WRITER_ALIGN);
    size_t rest = writer->buffer_used - aligned;

    if (aligned > 0U) {
        if (!write_full(writer->fd, writer->buffer, aligned, writer->file_offset)) {
            return false;
        }
        writer->file_offset += aligned;
        writer->disk_extent = RTE_MAX(writer->disk_extent, writer->file_offset);
        if (rest > 0U) {
            memmove(writer->buffer, writer->buffer + aligned, rest);
        }
        writer->buffer_used = rest;
    }
    if (tail && rest > 0U) {
        /* 尾块补零整块写入，file_offset 不前移，下次覆盖重写。 / Rewrite the tail later. */
        size_t padded = RTE_ALIGN_CEIL(rest, WRITER_ALIGN);

        memset(writer->buffer + rest, 0, padded - rest);
        if (!write_full(writer->fd, writer->buffer, padded, writer->file_offset)) {
            return false;
        }
        writer->disk_extent = RTE_MAX(writer->disk_extent, writer->file_offset + padded);
    }
    return true;
}

static bool index_flush(struct dp_pcap_writer *writer)
{
    size_t bytes = (size_t)writer->index_count * sizeof(struct dp_pcap_index_record);
    off_t end;

    if (writer->index_count == 0U) {
        return true;
    }
    end = lseek(writer->index_fd, 0, SEEK_END);
    if (end < 0 || !write_full(writer->index_fd, (const uint8_t *)writer->index_pending, bytes,
                               (uint64_t)end)) {
        return false;
    }
    count(writer, WC_INDEX_RECORDS, writer->index_count);
    writer->index_count = 0U;
    return true;
}

static bool index_header(struct dp_pcap_writer *writer, uint64_t records)
{
    uint8_t header[DP_PCAP_INDEX_HEADER_SIZE] = {0};
    uint32_t version = 1U;
    uint32_t record_size = DP_PCAP_INDEX_RECORD_SIZE;
    uint32_t seq = writer->shard_seq;
    uint16_t instance = writer->params.instance_id;
    uint32_t reasons = DP_PCAP_INDEX_REASON_MASK_VALID | writer->shard_reason_mask;

    memcpy(header, DP_PCAP_INDEX_MAGIC, 8U);
    memcpy(header + 8, &version, 4U);
    memcpy(header + 12, &record_size, 4U);
    memcpy(header + 16, &seq, 4U);
    memcpy(header + 20, &instance, 2U);
    memcpy(header + 24, &writer->shard_open_ns, 8U);
    memcpy(header + 32, &records, 8U);
    memcpy(header + 40, &reasons, 4U);
    return write_full(writer->index_fd, header, sizeof(header), 0U);
}

static void close_fds(struct dp_pcap_writer *writer)
{
    if (writer->fd >= 0) {
        (void)close(writer->fd);
        writer->fd = -1;
    }
    if (writer->index_fd >= 0) {
        (void)close(writer->index_fd);
        writer->index_fd = -1;
    }
}

static void enter_error(struct dp_pcap_writer *writer)
{
    count(writer, WC_WRITE_ERRORS, 1U);
    /* 只截掉从未写过的预分配区，已写数据（含补零尾块）保留在 .part 中。
     * Drop only never-written preallocation; written data (incl. padded tail) stays in .part. */
    if (writer->fd >= 0) {
        if (ftruncate(writer->fd, (off_t)writer->disk_extent) != 0) {
            count(writer, WC_WRITE_ERRORS, 1U);
        }
    }
    close_fds(writer);
    writer->buffer_used = 0U;
    writer->index_count = 0U;
    writer->error_state = true;
    writer->retry_ns = monotonic_ns() + WRITER_RETRY_NS;
}

/* 关闭当前分片：写尾块、截断到逻辑长度、改名去掉 .part。 / Finalize and rename the shard. */
static bool shard_close(struct dp_pcap_writer *writer)
{
    char final_path[sizeof(writer->path)];
    size_t length;
    uint64_t records;

    if (writer->fd < 0) {
        return true;
    }
    if (!buffer_flush(writer, true) || !index_flush(writer) ||
        ftruncate(writer->fd, (off_t)writer->shard_used) != 0) {
        enter_error(writer);
        return false;
    }
    {
        off_t end = lseek(writer->index_fd, 0, SEEK_END);

        records = end > (off_t)DP_PCAP_INDEX_HEADER_SIZE
                      ? ((uint64_t)end - DP_PCAP_INDEX_HEADER_SIZE) / DP_PCAP_INDEX_RECORD_SIZE
                      : 0U;
    }
    if (!index_header(writer, records) ||
        (writer->params.fsync_on_close &&
         (fsync(writer->fd) != 0 || fsync(writer->index_fd) != 0))) {
        enter_error(writer);
        return false;
    }
    close_fds(writer);
    length = strlen(writer->path);
    if (length > 5U && length < sizeof(final_path)) {
        memcpy(final_path, writer->path, length - 5U);
        final_path[length - 5U] = '\0';
        if (rename(writer->path, final_path) != 0) {
            count(writer, WC_WRITE_ERRORS, 1U);
        }
    }
    writer->buffer_used = 0U;
    writer->file_offset = 0U;
    writer->shard_used = 0U;
    writer->disk_extent = 0U;
    count(writer, WC_SHARDS, 1U);
    return true;
}

static bool append(struct dp_pcap_writer *writer, const uint8_t *data, size_t length)
{
    if (writer->buffer_used + length > writer->params.buffer_bytes) {
        if (!buffer_flush(writer, false)) {
            return false;
        }
    }
    memcpy(writer->buffer + writer->buffer_used, data, length);
    writer->buffer_used += length;
    writer->shard_used += length;
    return true;
}

static bool shard_open(struct dp_pcap_writer *writer)
{
    uint8_t header[256];
    size_t shb;
    size_t idb;
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
    int written;

    writer->disk_extent = 0U;
    writer->shard_open_ns = realtime_ns();
    writer->shard_seq++;
    written = snprintf(writer->path, sizeof(writer->path), "%s/probe-%u-%020llu-%06u.pcapng.part",
                       writer->params.directory, writer->params.instance_id,
                       (unsigned long long)writer->shard_open_ns, writer->shard_seq);
    if (written < 0 || (size_t)written >= sizeof(writer->path)) {
        return false;
    }
    written = snprintf(writer->index_path, sizeof(writer->index_path), "%.*s.idx",
                       (int)(strlen(writer->path) - 12U), writer->path);
    if (written < 0 || (size_t)written >= sizeof(writer->index_path)) {
        return false;
    }
    writer->direct = false;
    if (writer->params.direct_io) {
        writer->fd = open(writer->path, flags | O_DIRECT, 0640);
        if (writer->fd >= 0) {
            writer->direct = true;
        } else if (errno == EINVAL) {
            count(writer, WC_DIRECT_FALLBACK, 1U);
        }
    }
    if (writer->fd < 0) {
        writer->fd = open(writer->path, flags, 0640);
    }
    writer->index_fd = open(writer->index_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (writer->fd < 0 || writer->index_fd < 0) {
        enter_error(writer);
        return false;
    }
    /* 预分配整片空间，失败（不支持）时继续。 / Preallocate; continue if unsupported. */
    (void)posix_fallocate(writer->fd, 0, (off_t)writer->params.shard_bytes);
    writer->buffer_used = 0U;
    writer->file_offset = 0U;
    writer->shard_used = 0U;
    writer->index_count = 0U;
    writer->shard_reason_mask = 0U;
    writer->disk_extent = 0U;
    shb = dp_pcapng_shb(header, sizeof(header), "probe-dp");
    idb = dp_pcapng_idb(header + shb, sizeof(header) - shb, DP_PCAP_MAX_SNAPLEN, "probe0");
    if (shb == 0U || idb == 0U || !index_header(writer, 0U) || !append(writer, header, shb + idb)) {
        enter_error(writer);
        return false;
    }
    return true;
}

static void fill_index(struct dp_pcap_index_record *record, const struct pkt_meta *meta)
{
    record->ip_version = meta->key.ip_version;
    record->l4_proto = meta->key.l4_proto;
    record->direction = meta->direction;
    record->port_id = meta->port_id;
    record->src_port = rte_be_to_cpu_16(meta->key.src_port);
    record->dst_port = rte_be_to_cpu_16(meta->key.dst_port);
    if (meta->key.ip_version == 4U) {
        memcpy(record->src, &meta->key.address.ipv4.src, 4U);
        memcpy(record->dst, &meta->key.address.ipv4.dst, 4U);
    } else if (meta->key.ip_version == 6U) {
        memcpy(record->src, meta->key.address.ipv6.src, 16U);
        memcpy(record->dst, meta->key.address.ipv6.dst, 16U);
    }
}

/* 写一个请求，消费其 mbuf 引用。 / Write one request, consuming its mbuf reference. */
static void write_req(struct dp_pcap_writer *writer, const struct dp_pcap_req *req, uint16_t worker)
{
    struct rte_mbuf *m = req->mbuf;
    const struct pkt_meta *meta = rte_mbuf_to_priv(m);
    uint32_t orig = rte_pktmbuf_pkt_len(m);
    uint32_t snap = RTE_MIN(req->snaplen == 0U ? DP_PCAP_MAX_SNAPLEN : req->snaplen,
                            (uint32_t)DP_PCAP_MAX_SNAPLEN);
    uint32_t caplen = RTE_MIN(orig, snap);
    size_t block = dp_pcapng_epb_size(caplen);
    uint64_t ts_ns = tsc_to_ns(&writer->params, meta->timestamp_tsc);
    struct dp_pcap_index_record *record;
    uint8_t *dst;
    const void *src;

    if (writer->error_state) {
        if (monotonic_ns() < writer->retry_ns) {
            count(writer, WC_ERROR_DROPS, 1U);
            rte_pktmbuf_free(m);
            return;
        }
        writer->error_state = false;
    }
    if (writer->fd >= 0 && writer->shard_used + block > writer->params.shard_bytes) {
        (void)shard_close(writer);
    }
    if (writer->fd < 0 && !shard_open(writer)) {
        count(writer, WC_ERROR_DROPS, 1U);
        rte_pktmbuf_free(m);
        return;
    }
    if (writer->buffer_used + block > writer->params.buffer_bytes && !buffer_flush(writer, false)) {
        enter_error(writer);
        count(writer, WC_ERROR_DROPS, 1U);
        rte_pktmbuf_free(m);
        return;
    }
    if (writer->index_count >= writer->index_capacity && !index_flush(writer)) {
        enter_error(writer);
        count(writer, WC_ERROR_DROPS, 1U);
        rte_pktmbuf_free(m);
        return;
    }
    dst = writer->buffer + writer->buffer_used;
    src = rte_pktmbuf_read(m, 0U, caplen, dst + 28);
    if (src == NULL) {
        count(writer, WC_ERROR_DROPS, 1U);
        rte_pktmbuf_free(m);
        return;
    }
    (void)dp_pcapng_epb(dst, writer->params.buffer_bytes - writer->buffer_used, 0U, ts_ns,
                        src == dst + 28 ? NULL : src, caplen, orig);
    record = &writer->index_pending[writer->index_count++];
    memset(record, 0, sizeof(*record));
    record->ts_ns = ts_ns;
    record->session_id = req->session_id;
    record->offset = writer->shard_used;
    record->block_len = (uint32_t)block;
    record->orig_len = orig;
    record->caplen = caplen;
    record->reason = (uint8_t)req->reason;
    if (record->reason < DP_PCAP_REASON_COUNT) {
        writer->shard_reason_mask |= 1U << record->reason;
    }
    record->worker = worker;
    fill_index(record, meta);
    writer->buffer_used += block;
    writer->shard_used += block;
    count(writer, WC_PACKETS, 1U);
    count(writer, WC_BYTES, block);
    rte_pktmbuf_free(m);
}

/* 空闲维护：定时刷盘与分片超时轮转。 / Idle maintenance: periodic flush and age rotation. */
static void writer_idle(struct dp_pcap_writer *writer)
{
    uint64_t now = monotonic_ns();

    if (writer->fd < 0) {
        return;
    }
    uint64_t wall = realtime_ns();

    if (writer->params.shard_seconds != 0U && wall >= writer->shard_open_ns &&
        wall - writer->shard_open_ns >= (uint64_t)writer->params.shard_seconds * NS_PER_SEC) {
        (void)shard_close(writer);
        return;
    }
    if (now - writer->last_flush_ns >= (uint64_t)writer->params.flush_ms * 1000000U) {
        writer->last_flush_ns = now;
        if (!buffer_flush(writer, true) || !index_flush(writer)) {
            enter_error(writer);
        }
    }
}

uint32_t dp_pcap_writer_poll(struct dp_pcap_writer *writer)
{
    struct dp_pcap_req reqs[WRITER_DEQUEUE];
    uint32_t total = 0U;

    if (writer == NULL) {
        return 0U;
    }
    for (uint16_t w = 0U; w < writer->ring_count; w++) {
        unsigned int n = rte_ring_sc_dequeue_burst_elem(writer->rings[w], reqs, sizeof(reqs[0]),
                                                        WRITER_DEQUEUE, NULL);

        for (unsigned int i = 0U; i < n; i++) {
            write_req(writer, &reqs[i], w);
        }
        total += n;
    }
    if (total == 0U) {
        writer_idle(writer);
    }
    return total;
}

static void *writer_main(void *arg)
{
    struct dp_pcap_writer *writer = arg;
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = WRITER_SLEEP_NS};

    while (!atomic_load_explicit(&writer->stop, memory_order_acquire)) {
        if (dp_pcap_writer_poll(writer) == 0U) {
            (void)nanosleep(&pause, NULL);
        }
    }
    return NULL;
}

bool dp_pcap_writer_start(struct dp_pcap_writer *writer)
{
    if (writer == NULL || writer->running) {
        return false;
    }
    atomic_store_explicit(&writer->stop, false, memory_order_release);
    if (pthread_create(&writer->thread, NULL, writer_main, writer) != 0) {
        return false;
    }
    writer->running = true;
    return true;
}

void dp_pcap_writer_stop(struct dp_pcap_writer *writer)
{
    uint32_t rounds;

    if (writer == NULL) {
        return;
    }
    if (writer->running) {
        atomic_store_explicit(&writer->stop, true, memory_order_release);
        (void)pthread_join(writer->thread, NULL);
        writer->running = false;
    }
    /* 有界排空：最多环容量 / 每轮出队数 + 1 轮。 / Bounded drain. */
    rounds = writer->params.ring_size / WRITER_DEQUEUE + 1U;
    for (uint32_t i = 0U; i < rounds; i++) {
        struct dp_pcap_req reqs[WRITER_DEQUEUE];
        uint32_t total = 0U;

        for (uint16_t w = 0U; w < writer->ring_count; w++) {
            unsigned int n = rte_ring_sc_dequeue_burst_elem(writer->rings[w], reqs, sizeof(reqs[0]),
                                                            WRITER_DEQUEUE, NULL);

            for (unsigned int k = 0U; k < n; k++) {
                write_req(writer, &reqs[k], w);
            }
            total += n;
        }
        if (total == 0U) {
            break;
        }
    }
    (void)shard_close(writer);
}

void dp_pcap_writer_destroy(struct dp_pcap_writer *writer)
{
    if (writer == NULL) {
        return;
    }
    dp_pcap_writer_stop(writer);
    for (uint16_t w = 0U; w < writer->ring_count; w++) {
        struct dp_pcap_req req;

        for (uint32_t i = 0U; i <= writer->params.ring_size; i++) {
            if (rte_ring_sc_dequeue_elem(writer->rings[w], &req, sizeof(req)) != 0) {
                break;
            }
            rte_pktmbuf_free(req.mbuf);
        }
        rte_ring_free(writer->rings[w]);
        writer->rings[w] = NULL;
    }
    writer->ring_count = 0U;
    close_fds(writer);
    rte_free(writer->buffer);
    rte_free(writer->index_pending);
    writer->buffer = NULL;
    writer->index_pending = NULL;
}

void dp_pcap_writer_stats_read(const struct dp_pcap_writer *writer,
                               struct dp_pcap_writer_stats *out)
{
    struct dp_pcap_writer *w = (struct dp_pcap_writer *)(uintptr_t)writer;

    if (writer == NULL || out == NULL) {
        return;
    }
    out->packets = atomic_load_explicit(&w->counters[WC_PACKETS], memory_order_relaxed);
    out->bytes = atomic_load_explicit(&w->counters[WC_BYTES], memory_order_relaxed);
    out->shards = atomic_load_explicit(&w->counters[WC_SHARDS], memory_order_relaxed);
    out->write_errors = atomic_load_explicit(&w->counters[WC_WRITE_ERRORS], memory_order_relaxed);
    out->error_drops = atomic_load_explicit(&w->counters[WC_ERROR_DROPS], memory_order_relaxed);
    out->direct_fallback =
        atomic_load_explicit(&w->counters[WC_DIRECT_FALLBACK], memory_order_relaxed);
    out->index_records = atomic_load_explicit(&w->counters[WC_INDEX_RECORDS], memory_order_relaxed);
}
