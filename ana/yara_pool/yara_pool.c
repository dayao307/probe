/* 独立进程调度和有界任务队列。author : devin_ai */
#define _GNU_SOURCE
#include "yara_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct scanner {
    struct yara_job job;
    struct yara_reply partial;
    uint64_t deadline;
    pid_t pid;
    int fd;
    bool ready, busy;
};

struct yara_pool {
    struct scanner children[YARA_POOL_MAX_PROCESSES];
    struct yara_pool_stats stats;
    struct yara_pool_config cfg;
    unsigned head, count, online;
    struct yara_job queue[];
};

static uint64_t now_ms(void)
{
    struct timespec ts = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static bool cpu_allowed(unsigned cpu, const cpu_set_t *allowed, const char *isolated)
{
    if (cpu >= CPU_SETSIZE || !CPU_ISSET(cpu, allowed)) {
        return false;
    }
    for (const char *p = isolated; *p != '\0' && *p != '\n';) {
        unsigned first, last;
        char end;
        const int n = sscanf(p, "%u-%u%c", &first, &last, &end);
        if (n < 1 || (cpu >= first && cpu <= (n == 1 ? first : last))) {
            return false;
        }
        p = strchr(p, ',');
        if (p == NULL) {
            break;
        }
        ++p;
    }
    return true;
}

static bool valid_config(const struct yara_pool_config *cfg)
{
    if (cfg == NULL || cfg->scanner == NULL || cfg->repository == NULL || cfg->rules == NULL ||
        cfg->cpus == NULL || cfg->complete == NULL || cfg->processes == 0U ||
        cfg->processes > YARA_POOL_MAX_PROCESSES || cfg->queue_slots == 0U ||
        cfg->queue_slots > YARA_MAX_QUEUE || cfg->scan_seconds == 0U ||
        cfg->scan_seconds > YARA_MAX_TIMEOUT ||
        (cfg->sandbox_url != NULL &&
         (cfg->sandbox_seconds == 0U || cfg->sandbox_seconds > YARA_MAX_TIMEOUT ||
          strnlen(cfg->sandbox_url, YARA_MAX_URL + 1U) > YARA_MAX_URL))) {
        return false;
    }
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
        return false;
    }
    char isolated[8192] = {0};
    FILE *file = fopen("/sys/devices/system/cpu/isolated", "r");
    if (file == NULL) {
        return false;
    }
    const bool read = fgets(isolated, sizeof(isolated), file) != NULL && strchr(isolated, '\n');
    fclose(file);
    if (!read) {
        return false;
    }
    for (unsigned i = 0; i < cfg->processes; ++i) {
        if (!cpu_allowed(cfg->cpus[i], &allowed, isolated)) {
            return false;
        }
    }
    return true;
}

static bool launch(struct scanner *child, const struct yara_pool_config *cfg, unsigned cpu)
{
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) != 0) {
        return false;
    }
    const int peer = fcntl(fds[1], F_DUPFD_CLOEXEC, 3);
    close(fds[1]);
    child->fd = fds[0];
    if (peer < 0) {
        return false;
    }
    posix_spawn_file_actions_t actions;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc == 0) {
        char core[16], scan[16], sandbox[16];
        (void)snprintf(core, sizeof(core), "%u", cpu);
        (void)snprintf(scan, sizeof(scan), "%u", cfg->scan_seconds);
        (void)snprintf(sandbox, sizeof(sandbox), "%u",
                       cfg->sandbox_url == NULL ? 0U : cfg->sandbox_seconds);
        char *args[] = {(char *)cfg->scanner,
                        (char *)cfg->repository,
                        (char *)cfg->rules,
                        core,
                        scan,
                        sandbox,
                        (char *)(cfg->sandbox_url ? cfg->sandbox_url : ""),
                        NULL};
        rc = posix_spawn_file_actions_adddup2(&actions, peer, STDIN_FILENO);
        if (rc == 0) {
            rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
        }
        if (rc == 0) {
            rc = posix_spawn(&child->pid, cfg->scanner, &actions, NULL, args, environ);
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    close(peer);
    struct pollfd fd = {.fd = child->fd, .events = POLLIN};
    char ready;
    child->ready = rc == 0 && poll(&fd, 1U, 10000) == 1 &&
                   recv(child->fd, &ready, 1U, MSG_DONTWAIT | MSG_TRUNC) == 1 && ready == 'R';
    return child->ready;
}

static void stop(struct scanner *child)
{
    if (child->fd >= 0) {
        close(child->fd);
        child->fd = -1;
    }
    if (child->pid > 0) {
        (void)kill(child->pid, SIGKILL);
        if (waitpid(child->pid, NULL, WNOHANG) == child->pid) {
            child->pid = 0;
        }
    }
}

struct yara_pool *yara_pool_create(const struct yara_pool_config *cfg)
{
    if (!valid_config(cfg)) {
        return NULL;
    }
    struct yara_pool *pool = calloc(1U, sizeof(*pool) + cfg->queue_slots * sizeof(pool->queue[0]));
    if (pool == NULL) {
        return NULL;
    }
    pool->cfg = *cfg;
    for (unsigned i = 0; i < cfg->processes; ++i) {
        pool->children[i].fd = -1;
    }
    for (unsigned i = 0; i < cfg->processes; ++i) {
        if (!launch(&pool->children[i], cfg, cfg->cpus[i])) {
            yara_pool_destroy(pool);
            return NULL;
        }
        ++pool->online;
    }
    return pool;
}

bool yara_pool_submit(struct yara_pool *pool, const struct yara_job *job)
{
    if (pool == NULL || job == NULL || !job->file.stored ||
        job->file.size > FILE_RESTORE_MAX_BYTES || !yara_sha_valid(job->file.sha256)) {
        return false;
    }
    if (pool->online == 0U || pool->count == pool->cfg.queue_slots) {
        ++pool->stats.queue_drops;
        return false;
    }
    pool->queue[(pool->head + pool->count) % pool->cfg.queue_slots] = *job;
    ++pool->count;
    return true;
}

static void complete(struct yara_pool *pool, const struct yara_job *job,
                     const struct yara_reply *reply)
{
    struct yara_result result = {.scanned = reply->scanned != 0U, .sandbox = reply->sandbox};
    memcpy(result.rule, reply->rule, sizeof(result.rule));
    pool->stats.scan_errors += !result.scanned;
    pool->stats.sandbox_unknown += pool->cfg.sandbox_url != NULL && result.sandbox == YARA_UNKNOWN;
    pool->cfg.complete(pool->cfg.arg, job, &result);
}

static void fail(struct yara_pool *pool, struct scanner *child)
{
    stop(child);
    --pool->online;
    ++pool->stats.process_errors;
    if (child->busy) {
        child->busy = false;
        complete(pool, &child->job, &child->partial);
    }
}

static void receive(struct yara_pool *pool, struct scanner *child, uint64_t now)
{
    struct yara_reply reply;
    const ssize_t n = recv(child->fd, &reply, sizeof(reply), MSG_DONTWAIT | MSG_TRUNC);
    if (n == (ssize_t)sizeof(reply) && child->busy && reply.scanned <= 1U &&
        reply.sandbox <= YARA_MALICIOUS && reply.final <= 1U &&
        reply.rule[YARA_RULE_NAME] == '\0') {
        if (reply.final != 0U) {
            child->busy = false;
            complete(pool, &child->job, &reply);
        } else {
            child->partial = reply;
        }
    } else if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
               (child->busy && now >= child->deadline)) {
        fail(pool, child);
    }
}

static void dispatch(struct yara_pool *pool, struct scanner *child, uint64_t now)
{
    const struct yara_job *job = &pool->queue[pool->head];
    struct yara_request req = {.size = job->file.size};
    memcpy(req.sha256, job->file.sha256, sizeof(req.sha256));
    const ssize_t n = send(child->fd, &req, sizeof(req), MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n == (ssize_t)sizeof(req)) {
        child->job = *job;
        child->partial = (struct yara_reply){0};
        child->busy = true;
        child->deadline = now + 1000U * (pool->cfg.scan_seconds + 2U +
                                         (pool->cfg.sandbox_url ? pool->cfg.sandbox_seconds : 0U));
        pool->head = (pool->head + 1U) % pool->cfg.queue_slots;
        --pool->count;
    } else if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        fail(pool, child);
    }
}

size_t yara_pool_pump(struct yara_pool *pool)
{
    if (pool == NULL) {
        return 0U;
    }
    const uint64_t now = now_ms();
    size_t busy = 0U;
    for (unsigned i = 0; i < pool->cfg.processes; ++i) {
        struct scanner *child = &pool->children[i];
        if (child->fd >= 0) {
            receive(pool, child, now);
            if (child->fd >= 0 && !child->busy && pool->count != 0U) {
                dispatch(pool, child, now);
            }
            busy += child->busy;
        } else if (child->pid > 0 && waitpid(child->pid, NULL, WNOHANG) == child->pid) {
            child->pid = 0;
        }
    }
    if (pool->online == 0U) {
        const unsigned abandoned = pool->count;
        for (unsigned i = 0; i < abandoned; ++i) {
            complete(pool, &pool->queue[pool->head], &(struct yara_reply){0});
            pool->head = (pool->head + 1U) % pool->cfg.queue_slots;
            --pool->count;
        }
    }
    return busy + pool->count;
}

struct yara_pool_stats yara_pool_stats(const struct yara_pool *pool)
{
    return pool == NULL ? (struct yara_pool_stats){0} : pool->stats;
}

void yara_pool_destroy(struct yara_pool *pool)
{
    if (pool == NULL) {
        return;
    }
    for (unsigned i = 0; i < pool->cfg.processes; ++i) {
        struct scanner *child = &pool->children[i];
        if (child->fd >= 0 && child->ready && !child->busy) {
            close(child->fd);
        } else {
            stop(child);
        }
        if (child->pid > 0) {
            int rc;
            do {
                rc = waitpid(child->pid, NULL, 0);
            } while (rc < 0 && errno == EINTR);
        }
    }
    free(pool);
}
