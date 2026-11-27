#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "pcap_archive.h"

#define PCAP_EXT ".pcapng"
#define INDEX_EXT ".idx"
#define INDEXED_EXT ".indexed"
#define MOVING_EXT ".moving"
#define EVICT_EXT ".evict"
#define WARM_MARKER ".pcap-warm"
#define FILE_NAME_SIZE (PCAP_SHARD_NAME_SIZE + 16U)

struct catalog {
    struct pcap_shard *shards;
    size_t count;
};

static void filename(char *out, const struct pcap_shard *shard, const char *suffix)
{
    (void)snprintf(out, FILE_NAME_SIZE, "%s%s", shard->name, suffix);
}

int pcap_archive_open(const char *path)
{
    return open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
}

static int order_shards(const void *a, const void *b)
{
    const struct pcap_shard *left = a;
    const struct pcap_shard *right = b;
    if (left->opened_ns != right->opened_ns) {
        return left->opened_ns < right->opened_ns ? -1 : 1;
    }
    return strcmp(left->name, right->name);
}

static bool catalog_read(int dir, const char *suffix, struct catalog *list)
{
    int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *stream = fd < 0 ? NULL : fdopendir(fd);
    size_t capacity = 0;
    bool ok = false;
    *list = (struct catalog){0};
    if (stream == NULL) {
        if (fd >= 0) {
            (void)close(fd);
        }
        return false;
    }
    for (;;) {
        struct pcap_shard shard;
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (entry == NULL) {
            ok = errno == 0;
            break;
        }
        if (!pcap_shard_parse(entry->d_name, suffix, &shard)) {
            continue;
        }
        if (list->count == capacity) {
            capacity = capacity == 0 ? 32 : capacity * 2;
            struct pcap_shard *expanded = reallocarray(list->shards, capacity, sizeof(shard));
            if (expanded == NULL) {
                break;
            }
            list->shards = expanded;
        }
        list->shards[list->count++] = shard;
    }
    (void)closedir(stream);
    if (!ok) {
        free(list->shards);
        return false;
    }
    if (list->count > 1) {
        qsort(list->shards, list->count, sizeof(*list->shards), order_shards);
    }
    return true;
}

/* 1 表示普通文件存在，0 表示缺失，-1 表示读取失败或文件类型不符。 */
static int file_stat(int dir, const struct pcap_shard *shard, const char *suffix, uint64_t *size)
{
    char name[FILE_NAME_SIZE];
    struct stat st;
    filename(name, shard, suffix);
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        return -1;
    }
    if (size != NULL) {
        *size = (uint64_t)st.st_size;
    }
    return 1;
}

static bool remove_file(int dir, const struct pcap_shard *shard, const char *suffix)
{
    char name[FILE_NAME_SIZE];
    filename(name, shard, suffix);
    return unlinkat(dir, name, 0) == 0 || errno == ENOENT;
}

static bool remove_pair(int dir, const struct pcap_shard *shard)
{
    return remove_file(dir, shard, PCAP_EXT) && remove_file(dir, shard, INDEX_EXT) &&
           remove_file(dir, shard, INDEXED_EXT) && fsync(dir) == 0;
}

static bool set_flag(int dir, const struct pcap_shard *shard, const char *suffix)
{
    char name[FILE_NAME_SIZE];
    filename(name, shard, suffix);
    int fd = openat(dir, name, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0640);
    if (fd < 0) {
        return errno == EEXIST && file_stat(dir, shard, suffix, NULL) == 1 && fsync(dir) == 0;
    }
    bool ok = fsync(fd) == 0;
    return close(fd) == 0 && ok && fsync(dir) == 0;
}

/* 删除文件前持久化待删除任务，库不可达时仍可回收热盘。 */
static bool evict_pair(int dir, const struct pcap_shard *shard)
{
    return set_flag(dir, shard, EVICT_EXT) && remove_pair(dir, shard);
}

static bool replay_evictions(struct pcap_archive *archive, int dir, bool *db_ready)
{
    struct catalog list;
    if (!catalog_read(dir, EVICT_EXT, &list)) {
        return false;
    }
    bool ok = true;
    for (size_t i = 0; i < list.count; ++i) {
        const struct pcap_shard *shard = &list.shards[i];
        if (!remove_pair(dir, shard)) {
            ok = false;
            continue;
        }
        if (*db_ready) {
            *db_ready = pcap_ch_delete(archive, shard);
            if (*db_ready && (!remove_file(dir, shard, EVICT_EXT) || fsync(dir) != 0)) {
                ok = false;
            }
        }
    }
    free(list.shards);
    return ok;
}

static bool pair_sizes(int dir, const struct pcap_shard *shard, uint64_t *pcap, uint64_t *index)
{
    *pcap = 0;
    *index = 0;
    return file_stat(dir, shard, PCAP_EXT, pcap) >= 0 &&
           file_stat(dir, shard, INDEX_EXT, index) >= 0 && *pcap <= UINT64_MAX - *index;
}

static bool trim(int dir, int hot, uint64_t limit, uint64_t reserve,
                 const struct pcap_shard *incoming, bool *room)
{
    struct catalog list;
    uint64_t total = 0, older_bytes = 0;
    const uint64_t target = limit - reserve;
    bool ok = true;
    *room = false;
    if (!catalog_read(dir, PCAP_EXT, &list)) {
        return false;
    }
    for (size_t i = 0; i < list.count; ++i) {
        const struct pcap_shard *shard = &list.shards[i];
        uint64_t pcap, index;
        if (!pair_sizes(dir, shard, &pcap, &index) || total > UINT64_MAX - pcap - index) {
            ok = false;
            goto out;
        }
        total += pcap + index;
        if (incoming != NULL && order_shards(shard, incoming) < 0 &&
            file_stat(hot, shard, MOVING_EXT, NULL) == 0) {
            older_bytes += pcap + index;
        }
    }
    /* 迁入前先确认仅回收更旧分片就能腾出空间。 */
    if (incoming != NULL && total - older_bytes > target) {
        goto out;
    }
    if (total > target) {
        /* 按打开时间覆盖旧分片，温区额外为下一分片预留实际大小。 */
        for (size_t i = 0; i < list.count && total > target; ++i) {
            const struct pcap_shard *shard = &list.shards[i];
            uint64_t pcap, index;
            if (incoming != NULL && order_shards(shard, incoming) >= 0) {
                break;
            }
            if (file_stat(hot, shard, MOVING_EXT, NULL) != 0) {
                continue;
            }
            if (!pair_sizes(dir, shard, &pcap, &index) || !evict_pair(dir, shard)) {
                ok = false;
                goto out;
            }
            total -= pcap + index;
        }
    }
    *room = total <= target;
out:
    free(list.shards);
    return ok;
}

static FILE *inspect_pair(int dir, const struct pcap_shard *shard, uint64_t pcap_size,
                          uint64_t index_size, struct pcap_index_meta *meta, uint32_t wanted,
                          uint32_t *reasons)
{
    char name[FILE_NAME_SIZE];
    filename(name, shard, INDEX_EXT);
    if (pcap_size == 0 || index_size < DP_PCAP_INDEX_HEADER_SIZE) {
        return NULL;
    }
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return NULL;
    }
    FILE *index = fdopen(fd, "rb");
    if (index == NULL) {
        (void)close(fd);
        return NULL;
    }
    if (!pcap_index_inspect(index, index_size, pcap_size, shard, meta, wanted, reasons)) {
        (void)fclose(index);
        return NULL;
    }
    return index;
}

static bool import_closed(struct pcap_archive *archive, int dir, bool *db_ready)
{
    struct catalog list;
    if (!catalog_read(dir, PCAP_EXT, &list)) {
        return false;
    }
    bool ok = true;
    for (size_t i = 0; i < list.count && *db_ready; ++i) {
        const struct pcap_shard *shard = &list.shards[i];
        int indexed = file_stat(dir, shard, INDEXED_EXT, NULL);
        int evicted = file_stat(dir, shard, EVICT_EXT, NULL);
        if (indexed == 1 || evicted == 1) {
            continue;
        }
        uint64_t pcap, bytes;
        uint32_t reasons;
        struct pcap_index_meta meta;
        FILE *index = indexed == 0 && evicted == 0 && pair_sizes(dir, shard, &pcap, &bytes)
                          ? inspect_pair(dir, shard, pcap, bytes, &meta, 0, &reasons)
                          : NULL;
        if (index == NULL) {
            fprintf(stderr, "Cannot read shard index: %s\n", shard->name);
            ok = false;
            continue;
        }
        *db_ready = pcap_ch_import(archive, shard, index, pcap, &meta);
        (void)fclose(index);
        if (*db_ready && !set_flag(dir, shard, INDEXED_EXT)) {
            ok = false;
        }
    }
    free(list.shards);
    return ok;
}

static bool copy_file(int from, int to, const struct pcap_shard *shard, const char *suffix,
                      const char *temp_suffix, uint64_t size)
{
    char name[FILE_NAME_SIZE], temp[FILE_NAME_SIZE];
    filename(name, shard, suffix);
    filename(temp, shard, temp_suffix);
    /* 清掉上次未完成的同名私有临时文件，避免截断现有文件。 */
    if (!remove_file(to, shard, temp_suffix)) {
        return false;
    }
    int in = openat(from, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (in < 0) {
        return false;
    }
    int out = openat(to, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (out < 0) {
        (void)close(in);
        return false;
    }
    uint8_t buffer[65536];
    bool ok = true;
    while (size > 0 && ok) {
        size_t chunk = size > sizeof(buffer) ? sizeof(buffer) : (size_t)size;
        ssize_t count = read(in, buffer, chunk);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            ok = false;
            break;
        }
        for (ssize_t used = 0; used < count;) {
            ssize_t written = write(out, buffer + used, (size_t)(count - used));
            if (written < 0 && errno == EINTR) {
                continue;
            }
            if (written <= 0) {
                ok = false;
                break;
            }
            used += written;
        }
        size -= (uint64_t)count;
    }
    (void)close(in);
    ok = ok && fsync(out) == 0;
    ok = close(out) == 0 && ok;
    if (ok && renameat(to, temp, to, name) == 0) {
        return true;
    }
    (void)remove_file(to, shard, temp_suffix);
    return false;
}

static bool finish_move(int hot, int warm, const struct pcap_shard *shard)
{
    uint64_t hot_pcap, hot_index, warm_pcap, warm_index;
    int indexed = file_stat(hot, shard, INDEXED_EXT, NULL);
    if (indexed < 0 || file_stat(warm, shard, EVICT_EXT, NULL) != 0 ||
        !pair_sizes(hot, shard, &hot_pcap, &hot_index) ||
        !pair_sizes(warm, shard, &warm_pcap, &warm_index)) {
        return false;
    }
    if (warm_pcap == 0) {
        /* 先发布索引，最后发布 PCAPNG。最终 PCAPNG 是复制完成的标志。 */
        if (hot_pcap == 0 || hot_index == 0 || (warm_index != 0 && warm_index != hot_index) ||
            !remove_file(warm, shard, ".pcapng.copy") ||
            (warm_index == 0 && !copy_file(hot, warm, shard, INDEX_EXT, ".idx.copy", hot_index)) ||
            fsync(warm) != 0 || !copy_file(hot, warm, shard, PCAP_EXT, ".pcapng.copy", hot_pcap)) {
            return false;
        }
    } else if (warm_index == 0 || (hot_pcap != 0 && hot_pcap != warm_pcap) ||
               (hot_index != 0 && hot_index != warm_index)) {
        return false;
    }
    if ((indexed == 1 && !set_flag(warm, shard, INDEXED_EXT)) || fsync(warm) != 0 ||
        !remove_pair(hot, shard)) {
        return false;
    }
    return remove_file(hot, shard, MOVING_EXT) && fsync(hot) == 0;
}

static bool migrate(struct pcap_archive *archive, int warm)
{
    struct catalog list;
    if (!catalog_read(archive->hot, MOVING_EXT, &list)) {
        return false;
    }
    bool ok = true;
    for (size_t i = 0; i < list.count; ++i) {
        if (!finish_move(archive->hot, warm, &list.shards[i])) {
            fprintf(stderr, "Cannot resume shard migration: %s\n", list.shards[i].name);
            ok = false;
            break;
        }
    }
    free(list.shards);
    if (archive->warm_reasons == 0) {
        return ok;
    }
    if (!ok || !catalog_read(archive->hot, PCAP_EXT, &list)) {
        return false;
    }

    struct timespec wall;
    if (clock_gettime(CLOCK_REALTIME, &wall) != 0) {
        free(list.shards);
        return false;
    }
    uint64_t now = (uint64_t)wall.tv_sec * UINT64_C(1000000000) + (uint64_t)wall.tv_nsec;
    for (size_t i = 0; i < list.count; ++i) {
        const struct pcap_shard *shard = &list.shards[i];
        if (shard->opened_ns > now || now - shard->opened_ns < archive->warm_age_ns ||
            file_stat(archive->hot, shard, EVICT_EXT, NULL) != 0) {
            continue;
        }
        uint64_t pcap, bytes;
        if (!pair_sizes(archive->hot, shard, &pcap, &bytes) || pcap + bytes > archive->warm_limit) {
            continue;
        }
        struct pcap_index_meta meta;
        uint32_t reasons;
        FILE *index =
            inspect_pair(archive->hot, shard, pcap, bytes, &meta, archive->warm_reasons, &reasons);
        if (index == NULL) {
            continue;
        }
        (void)fclose(index);
        if ((reasons & archive->warm_reasons) == 0) {
            continue;
        }
        bool room;
        if (!trim(warm, archive->hot, archive->warm_limit, pcap + bytes, shard, &room)) {
            ok = false;
            break;
        }
        if (!room) {
            continue;
        }
        if (!set_flag(archive->hot, shard, MOVING_EXT) || !finish_move(archive->hot, warm, shard)) {
            fprintf(stderr, "Cannot migrate shard: %s\n", shard->name);
            ok = false;
            break; /* 故障期间最多保留一个待继续的分片。 */
        }
    }
    free(list.shards);
    return ok;
}

static int open_warm(const struct pcap_archive *archive)
{
    int warm = pcap_archive_open(archive->warm_path);
    if (warm < 0) {
        return -1;
    }
    struct stat hot_st, warm_st;
    char marker[PCAP_SHARD_NAME_SIZE + 2U] = {0};
    size_t len = strlen(archive->store);
    int fd = openat(warm, WARM_MARKER, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    struct stat marker_st;
    bool ready = fd >= 0 && fstat(fd, &marker_st) == 0 && S_ISREG(marker_st.st_mode) &&
                 marker_st.st_size == (off_t)len + 1 &&
                 read(fd, marker, sizeof(marker)) == (ssize_t)len + 1 && marker[len] == '\n' &&
                 memcmp(marker, archive->store, len) == 0 && fstat(archive->hot, &hot_st) == 0 &&
                 fstat(warm, &warm_st) == 0 &&
                 (hot_st.st_dev != warm_st.st_dev || hot_st.st_ino != warm_st.st_ino);
    if (fd >= 0) {
        (void)close(fd);
    }
    if (!ready) {
        (void)close(warm);
        return -1;
    }
    return warm;
}

bool pcap_archive_step(struct pcap_archive *archive)
{
    bool db_ready = true, room;
    int warm = -1;
    bool ok = true;
    if (archive->warm_path != NULL) {
        warm = open_warm(archive);
        if (warm < 0) {
            fprintf(stderr, "Warm storage unavailable or marker invalid\n");
            ok = false;
        } else {
            ok = migrate(archive, warm);
            if (!trim(warm, archive->hot, archive->warm_limit, 0, NULL, &room) || !room) {
                fprintf(stderr, "Cannot reach warm storage capacity target\n");
                ok = false;
            }
        }
    }
    if (!trim(archive->hot, archive->hot, archive->hot_limit, 0, NULL, &room) || !room) {
        fprintf(stderr, "Cannot reach hot storage capacity target\n");
        ok = false;
    }

    /* 回收和迁移先于 HTTP，数据库故障不会阻止本轮磁盘空间回收。 */
    ok = replay_evictions(archive, archive->hot, &db_ready) && ok;
    if (warm >= 0) {
        ok = replay_evictions(archive, warm, &db_ready) && ok;
        ok = import_closed(archive, warm, &db_ready) && ok;
        (void)close(warm);
    }
    ok = import_closed(archive, archive->hot, &db_ready) && ok;
    return ok && db_ready;
}
