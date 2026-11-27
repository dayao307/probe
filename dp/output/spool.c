#include "spool.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define SPOOL_HEADER 24U
#define SPOOL_NAME 21U
#define SPOOL_PRIORITIES 3U
#define SPOOL_PENDING ".pending"

struct output_spool_entry {
    struct output_spool_entry *previous;
    struct output_spool_entry *next;
    struct output_spool_record record;
    uint64_t sequence;
    bool pinned;
};

struct spool_list {
    struct output_spool_entry *head;
    struct output_spool_entry *tail;
};

struct output_spool {
    struct dp_output_stats *stats;
    struct spool_list lists[OUTPUT_DEST_COUNT][SPOOL_PRIORITIES];
    uint64_t used;
    uint64_t limit;
    uint64_t sequence;
    int fd;
    int lock;
};

static unsigned priority(uint16_t type)
{
    if (type == DP_EVENT_SESSION) {
        return 0U;
    }
    return type == DP_EVENT_ALERT ? 2U : 1U;
}

static void encode(uint8_t *out, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; i++) {
        out[i] = (uint8_t)(value >> (i * 8U));
    }
}

static uint64_t decode(const uint8_t *in, unsigned width)
{
    uint64_t value = 0U;
    for (unsigned i = 0; i < width; i++) {
        value |= (uint64_t)in[i] << (i * 8U);
    }
    return value;
}

static bool valid(struct output_spool_record record)
{
    return record.type >= DP_EVENT_SESSION && record.type <= DP_EVENT_STAT && record.count != 0U &&
           record.length != 0U && record.length <= OUTPUT_SPOOL_PAYLOAD_MAX &&
           ((record.destination == OUTPUT_DEST_KAFKA && record.count == 1U) ||
            record.destination == OUTPUT_DEST_CLICKHOUSE);
}

static uint64_t disk_bytes(uint32_t length)
{
    return ((SPOOL_HEADER + (uint64_t)length + 4095U) / 4096U) * 4096U;
}

size_t output_spool_max_payload(const struct output_spool *spool)
{
    const uint64_t aligned = spool->limit / 4096U * 4096U;
    if (aligned <= SPOOL_HEADER) {
        return 0U;
    }
    const uint64_t payload = aligned - SPOOL_HEADER;
    return payload > OUTPUT_SPOOL_PAYLOAD_MAX ? OUTPUT_SPOOL_PAYLOAD_MAX : (size_t)payload;
}

static void file_name(uint64_t sequence, char name[SPOOL_NAME])
{
    (void)snprintf(name, SPOOL_NAME, "%016" PRIx64 ".bin", sequence);
}

static bool sequence_of(const char *name, uint64_t *sequence)
{
    if (strlen(name) != SPOOL_NAME - 1U || strcmp(name + 16U, ".bin") != 0 ||
        strspn(name, "0123456789abcdef") != 16U) {
        return false;
    }
    *sequence = strtoull(name, NULL, 16);
    return *sequence != UINT64_MAX;
}

static bool read_all(int fd, void *data, size_t length)
{
    uint8_t *out = data;
    while (length != 0U) {
        ssize_t n = read(fd, out, length);
        if (n <= 0) {
            return false;
        }
        out += n;
        length -= (size_t)n;
    }
    return true;
}

static bool write_all(int fd, const void *data, size_t length)
{
    const uint8_t *in = data;
    while (length != 0U) {
        ssize_t n = write(fd, in, length);
        if (n <= 0) {
            return false;
        }
        in += n;
        length -= (size_t)n;
    }
    return true;
}

static void append(struct output_spool *spool, struct output_spool_entry *entry)
{
    struct output_spool_record record = entry->record;
    struct spool_list *list = &spool->lists[record.destination][priority(record.type)];
    entry->previous = list->tail;
    if (list->tail == NULL) {
        list->head = entry;
    } else {
        list->tail->next = entry;
    }
    list->tail = entry;
    spool->used += disk_bytes(record.length);
    spool->stats->spool_pending += record.count;
}

static bool remove_entry(struct output_spool *spool, struct output_spool_entry *entry)
{
    char name[SPOOL_NAME];
    file_name(entry->sequence, name);
    if (unlinkat(spool->fd, name, 0) != 0) {
        spool->stats->spool_errors++;
        return false;
    }
    if (fsync(spool->fd) != 0) {
        spool->stats->spool_errors++;
    }
    struct output_spool_record record = entry->record;
    struct spool_list *list = &spool->lists[record.destination][priority(record.type)];
    if (entry->previous == NULL) {
        list->head = entry->next;
    } else {
        entry->previous->next = entry->next;
    }
    if (entry->next == NULL) {
        list->tail = entry->previous;
    } else {
        entry->next->previous = entry->previous;
    }
    spool->used -= disk_bytes(record.length);
    spool->stats->spool_pending -= record.count;
    free(entry);
    return true;
}

static int filter(const struct dirent *entry)
{
    uint64_t n;
    return sequence_of(entry->d_name, &n);
}

static bool restore(struct output_spool *spool, const char *name)
{
    uint64_t sequence;
    if (!sequence_of(name, &sequence)) {
        return false;
    }
    int fd = openat(spool->fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    uint8_t header[SPOOL_HEADER];
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && read_all(fd, header, sizeof(header));
    (void)close(fd);
    if (!ok || memcmp(header, "T25\1", 4U) != 0 || header[5] != 0U) {
        return false;
    }
    struct output_spool_record record = {
        .destination = header[4],
        .type = (uint16_t)decode(header + 6U, 2U),
        .count = (uint32_t)decode(header + 8U, 4U),
        .length = (uint32_t)decode(header + 12U, 4U),
        .key = decode(header + 16U, 8U),
    };
    if (!valid(record) || st.st_size != (off_t)(SPOOL_HEADER + record.length)) {
        return false;
    }
    struct output_spool_entry *entry = malloc(sizeof(*entry));
    if (entry == NULL) {
        return false;
    }
    *entry = (struct output_spool_entry){.record = record, .sequence = sequence};
    append(spool, entry);
    spool->sequence = sequence + 1U;
    return true;
}

struct output_spool *output_spool_open(const char *directory, uint64_t limit,
                                       struct dp_output_stats *stats)
{
    if (mkdir(directory, 0750) != 0 && errno != EEXIST) {
        return NULL;
    }
    struct output_spool *spool = calloc(1U, sizeof(*spool));
    if (spool == NULL) {
        return NULL;
    }
    spool->fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    spool->lock = spool->fd < 0
                      ? -1
                      : openat(spool->fd, ".lock",
                               O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    spool->stats = stats;
    spool->limit = limit;
    if (spool->lock < 0 || flock(spool->lock, LOCK_EX | LOCK_NB) != 0 ||
        (unlinkat(spool->fd, SPOOL_PENDING, 0) != 0 && errno != ENOENT)) {
        output_spool_close(spool);
        return NULL;
    }
    struct dirent **names;
    int count = scandir(directory, &names, filter, alphasort);
    bool ok = count >= 0;
    for (int i = 0; i < count; i++) {
        ok = ok && restore(spool, names[i]->d_name);
        free(names[i]);
    }
    if (count >= 0) {
        free(names);
    }
    if (!ok) {
        output_spool_close(spool);
        return NULL;
    }
    return spool;
}

void output_spool_close(struct output_spool *spool)
{
    if (spool == NULL) {
        return;
    }
    for (unsigned d = 0; d < OUTPUT_DEST_COUNT; d++) {
        for (unsigned p = 0; p < SPOOL_PRIORITIES; p++) {
            struct output_spool_entry *entry = spool->lists[d][p].head;
            while (entry != NULL) {
                struct output_spool_entry *next = entry->next;
                free(entry);
                entry = next;
            }
        }
    }
    if (spool->lock >= 0) {
        (void)close(spool->lock);
    }
    if (spool->fd >= 0) {
        (void)close(spool->fd);
    }
    free(spool);
}

static struct output_spool_entry *oldest(struct output_spool_entry *a, struct output_spool_entry *b)
{
    return a == NULL || (b != NULL && b->sequence < a->sequence) ? b : a;
}

static bool evict(struct output_spool *spool, unsigned incoming_priority)
{
    for (unsigned p = 0; p <= incoming_priority && p < SPOOL_PRIORITIES - 1U; p++) {
        struct output_spool_entry *victim = NULL;
        for (unsigned d = 0; d < OUTPUT_DEST_COUNT; d++) {
            struct output_spool_entry *entry = spool->lists[d][p].head;
            if (entry != NULL && entry->pinned) {
                entry = entry->next;
            }
            victim = oldest(victim, entry);
        }
        if (victim != NULL) {
            const struct output_spool_record record = victim->record;
            if (!remove_entry(spool, victim)) {
                return false;
            }
            spool->stats->spool_dropped[record.type] += record.count;
            return true;
        }
    }
    return false;
}

static bool can_evict(const struct output_spool *spool, unsigned incoming_priority, uint64_t needed)
{
    for (unsigned p = 0; p <= incoming_priority && p < SPOOL_PRIORITIES - 1U; p++) {
        for (unsigned d = 0; d < OUTPUT_DEST_COUNT; d++) {
            const struct output_spool_entry *entry = spool->lists[d][p].head;
            for (; entry != NULL; entry = entry->next) {
                const uint64_t bytes = disk_bytes(entry->record.length);
                if (!entry->pinned) {
                    if (bytes >= needed) {
                        return true;
                    }
                    needed -= bytes;
                }
            }
        }
    }
    return false;
}

bool output_spool_put(struct output_spool *spool, struct output_spool_record record,
                      const void *data)
{
    const uint64_t bytes = disk_bytes(record.length);
    if (!valid(record) || bytes > spool->limit) {
        goto drop;
    }
    if (spool->used > spool->limit - bytes &&
        !can_evict(spool, priority(record.type), spool->used - (spool->limit - bytes))) {
        goto drop;
    }
    while (spool->used > spool->limit - bytes) {
        if (!evict(spool, priority(record.type))) {
            goto drop;
        }
    }
    struct output_spool_entry *entry = malloc(sizeof(*entry));
    if (entry == NULL || spool->sequence == UINT64_MAX) {
        free(entry);
        goto error;
    }
    uint8_t header[SPOOL_HEADER] = {'T', '2', '5', 1U, (uint8_t)record.destination};
    encode(header + 6U, record.type, 2U);
    encode(header + 8U, record.count, 4U);
    encode(header + 12U, record.length, 4U);
    encode(header + 16U, record.key, 8U);
    char name[SPOOL_NAME];
    file_name(spool->sequence, name);
    int fd = openat(spool->fd, SPOOL_PENDING, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    if (fd < 0) {
        free(entry);
        goto error;
    }
    bool ok = write_all(fd, header, sizeof(header)) && write_all(fd, data, record.length) &&
              fdatasync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (!ok || renameat(spool->fd, SPOOL_PENDING, spool->fd, name) != 0) {
        (void)unlinkat(spool->fd, SPOOL_PENDING, 0);
        free(entry);
        goto error;
    }
    if (fsync(spool->fd) != 0) {
        spool->stats->spool_errors++;
    }
    *entry = (struct output_spool_entry){.record = record, .sequence = spool->sequence++};
    append(spool, entry);
    return true;

error:
    spool->stats->spool_errors++;
drop:
    if (record.type >= DP_EVENT_SESSION && record.type <= DP_EVENT_STAT) {
        spool->stats->spool_dropped[record.type] += record.count;
    }
    return false;
}

struct output_spool_entry *output_spool_next(struct output_spool *spool,
                                             enum output_destination destination)
{
    struct output_spool_entry *entry = NULL;
    for (unsigned p = 0; p < SPOOL_PRIORITIES; p++) {
        entry = oldest(entry, spool->lists[destination][p].head);
    }
    return entry;
}

struct output_spool_entry *output_spool_next_unpinned(struct output_spool *spool,
                                                      enum output_destination destination)
{
    struct output_spool_entry *entry = NULL;
    for (unsigned p = 0; p < SPOOL_PRIORITIES; p++) {
        struct output_spool_entry *head = spool->lists[destination][p].head;
        while (head != NULL && head->pinned) {
            head = head->next;
        }
        entry = oldest(entry, head);
    }
    return entry;
}

struct output_spool_record output_spool_metadata(const struct output_spool_entry *entry)
{
    return entry->record;
}

void *output_spool_read(struct output_spool *spool, struct output_spool_entry *entry)
{
    char name[SPOOL_NAME];
    file_name(entry->sequence, name);
    size_t length = entry->record.length;
    void *data = malloc(length);
    int fd =
        data == NULL ? -1 : openat(spool->fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    bool ok =
        fd >= 0 && lseek(fd, SPOOL_HEADER, SEEK_SET) == SPOOL_HEADER && read_all(fd, data, length);
    if (fd >= 0) {
        (void)close(fd);
    }
    if (!ok) {
        free(data);
        spool->stats->spool_errors++;
        return NULL;
    }
    return data;
}

void output_spool_pin(struct output_spool_entry *entry, bool pinned) { entry->pinned = pinned; }

bool output_spool_ack(struct output_spool *spool, struct output_spool_entry *entry)
{
    return remove_entry(spool, entry);
}
