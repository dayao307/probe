/* 有界内容寻址仓库，仅在消费线程中使用。author : devin_ai */
#define _POSIX_C_SOURCE 200809L

#include "file_internal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_REPO_TEMP ".incoming"

static bool repo_name(const char *name)
{
    return strlen(name) == 64U && strspn(name, "0123456789abcdef") == 64U;
}

static bool repo_scan(struct file_repository *repo)
{
    const int fd = dup(repo->fd);
    if (fd < 0) {
        return false;
    }
    DIR *dir = fdopendir(fd);
    if (dir == NULL) {
        (void)close(fd);
        return false;
    }
    bool ok = false;
    for (uint32_t i = 0U; i <= repo->max_files + 2U; ++i) {
        errno = 0;
        const struct dirent *entry = readdir(dir);
        if (entry == NULL) {
            ok = errno == 0;
            break;
        }
        const char *name = entry->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (!repo_name(name) || fstatat(repo->fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(st.st_mode) || st.st_size < 0 ||
            (uint64_t)st.st_size > repo->max_bytes - repo->bytes ||
            repo->count == repo->max_files) {
            break;
        }
        repo->count++;
        repo->bytes += (uint64_t)st.st_size;
    }
    (void)closedir(dir);
    return ok;
}

static int repo_open_temp(int dir)
{
    return openat(dir, FILE_REPO_TEMP, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
}

bool file_repo_open(struct file_repository *repo, const struct file_restore_config *cfg)
{
    repo->fd = -1;
    if (cfg->directory == NULL) {
        return true;
    }
    repo->max_files = cfg->repository_files;
    repo->max_bytes = cfg->repository_bytes;
    repo->fd = open(cfg->directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (repo->fd < 0 || flock(repo->fd, LOCK_EX | LOCK_NB) != 0) {
        return false;
    }
    if (unlinkat(repo->fd, FILE_REPO_TEMP, 0) != 0 && errno != ENOENT) {
        return false;
    }
    if (!repo_scan(repo)) {
        return false;
    }
    const int fd = repo_open_temp(repo->fd);
    if (fd < 0) {
        return false;
    }
    const bool closed = close(fd) == 0;
    const bool removed = unlinkat(repo->fd, FILE_REPO_TEMP, 0) == 0;
    return closed && removed;
}

static bool write_object(int fd, const uint8_t *data, uint32_t len)
{
    uint32_t at = 0U;
    for (unsigned tries = 0U; at < len && tries < 128U + FILE_RESTORE_MAX_BYTES / 65536U; ++tries) {
        const uint32_t step = len - at < 65536U ? len - at : 65536U;
        const ssize_t n = write(fd, data + at, step);
        if (n > 0) {
            at += (uint32_t)n;
        } else if (n == 0 || errno != EINTR) {
            return false;
        }
    }
    return at == len && fsync(fd) == 0;
}

enum file_repo_status file_repo_put(struct file_repository *repo, const uint8_t *data, uint32_t len,
                                    const char sha256[65])
{
    if (repo->fd < 0) {
        return FILE_REPO_OFF;
    }
    struct stat st;
    if (fstatat(repo->fd, sha256, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        return S_ISREG(st.st_mode) && st.st_size == (off_t)len ? FILE_REPO_STORED : FILE_REPO_ERROR;
    }
    if (errno != ENOENT) {
        return FILE_REPO_ERROR;
    }
    if (repo->count >= repo->max_files || len > repo->max_bytes - repo->bytes) {
        return FILE_REPO_FULL;
    }
    const int fd = repo_open_temp(repo->fd);
    if (fd < 0) {
        return FILE_REPO_ERROR;
    }
    const bool written = write_object(fd, data, len);
    const bool closed = close(fd) == 0;
    const bool linked =
        written && closed && linkat(repo->fd, FILE_REPO_TEMP, repo->fd, sha256, 0) == 0;
    if (linked) {
        repo->bytes += len;
        repo->count++;
    }
    const bool removed = unlinkat(repo->fd, FILE_REPO_TEMP, 0) == 0;
    return linked && removed && fsync(repo->fd) == 0 ? FILE_REPO_STORED : FILE_REPO_ERROR;
}
