/* YARA 子进程入口。author : devin_ai */
#define _GNU_SOURCE
#include "yara_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <yara.h>

#define YARA_MAX_RULE_BYTES (4U * 1024U * 1024U)

static bool number(const char *s, unsigned max, unsigned *out)
{
    char *end = NULL;
    errno = 0;
    const unsigned long n = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || n > max) {
        return false;
    }
    *out = (unsigned)n;
    return true;
}

static bool pin_cpu(unsigned cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0;
}

static int open_regular(int dir, const char *path, uint32_t limit, struct stat *st)
{
    const int fd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) || st->st_size < 0 || st->st_size > limit) {
        close(fd);
        return -1;
    }
    return fd;
}

static const char *deny_include(const char *name, const char *file, const char *ns, void *arg)
{
    (void)name;
    (void)file;
    (void)ns;
    (void)arg;
    return NULL;
}

static YR_RULES *load_rules(const char *path)
{
    struct stat st;
    const int fd = open_regular(AT_FDCWD, path, YARA_MAX_RULE_BYTES, &st);
    if (fd < 0) {
        return NULL;
    }
    FILE *file = fdopen(fd, "r");
    if (file == NULL) {
        close(fd);
        return NULL;
    }
    YR_RULES *rules = NULL;
    YR_COMPILER *compiler = NULL;
    if (yr_compiler_create(&compiler) == ERROR_SUCCESS) {
        yr_compiler_set_include_callback(compiler, deny_include, NULL, NULL);
        if (yr_compiler_add_file(compiler, file, NULL, path) == 0) {
            (void)yr_compiler_get_rules(compiler, &rules);
        }
        yr_compiler_destroy(compiler);
    }
    fclose(file);
    return rules;
}

static int match(YR_SCAN_CONTEXT *ctx, int message, void *data, void *arg)
{
    (void)ctx;
    if (message == CALLBACK_MSG_RULE_MATCHING) {
        const YR_RULE *rule = data;
        struct yara_reply *reply = arg;
        const size_t len = strnlen(rule->identifier, sizeof(reply->rule) - 1U);
        memcpy(reply->rule, rule->identifier, len);
        return CALLBACK_ABORT;
    }
    return CALLBACK_CONTINUE;
}

static struct yara_reply scan(YR_RULES *rules, int repo, const struct yara_request *req,
                              unsigned timeout, const struct yara_http *http)
{
    struct yara_reply reply = {.final = 1U};
    if (req->size > FILE_RESTORE_MAX_BYTES || !yara_sha_valid(req->sha256)) {
        return reply;
    }
    struct stat st;
    const int fd = open_regular(repo, req->sha256, req->size, &st);
    if (fd < 0) {
        return reply;
    }
    if (st.st_size == req->size) {
        const uint8_t empty = 0U;
        const int rc = req->size == 0U
                           ? yr_rules_scan_mem(rules, &empty, 0, 0, match, &reply, (int)timeout)
                           : yr_rules_scan_fd(rules, fd, 0, match, &reply, (int)timeout);
        reply.scanned = rc == ERROR_SUCCESS;
        if (http != NULL) {
            reply.final = 0U;
            const ssize_t n = send(STDIN_FILENO, &reply, sizeof(reply), MSG_NOSIGNAL);
            reply.final = 1U;
            if (n == (ssize_t)sizeof(reply)) {
                reply.sandbox = yara_http_scan(http, req, fd);
            }
        }
    }
    close(fd);
    return reply;
}

static void serve(YR_RULES *rules, int repo, unsigned timeout, const struct yara_http *http)
{
    struct yara_request req;
    while (recv(STDIN_FILENO, &req, sizeof(req), MSG_TRUNC) == (ssize_t)sizeof(req)) {
        const struct yara_reply reply = scan(rules, repo, &req, timeout, http);
        if (send(STDIN_FILENO, &reply, sizeof(reply), MSG_NOSIGNAL) != (ssize_t)sizeof(reply)) {
            break;
        }
    }
}

int main(int argc, char **argv)
{
    unsigned cpu, scan_time, http_time;
    if (argc != 7 || !number(argv[3], CPU_SETSIZE - 1U, &cpu) ||
        !number(argv[4], YARA_MAX_TIMEOUT, &scan_time) || scan_time == 0U ||
        !number(argv[5], YARA_MAX_TIMEOUT, &http_time) || !pin_cpu(cpu) ||
        signal(SIGPIPE, SIG_IGN) == SIG_ERR || yr_initialize() != ERROR_SUCCESS) {
        return EXIT_FAILURE;
    }
    const int repo = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    YR_RULES *rules = repo >= 0 ? load_rules(argv[2]) : NULL;
    struct yara_http *http = http_time == 0U ? NULL : yara_http_create(argv[6], http_time);
    bool ready = rules != NULL && (http_time == 0U || http != NULL);
    if (ready) {
        ready = send(STDIN_FILENO, "R", 1U, MSG_NOSIGNAL) == 1;
        if (ready) {
            serve(rules, repo, scan_time, http);
        }
    }
    yara_http_destroy(http);
    if (rules != NULL) {
        yr_rules_destroy(rules);
    }
    if (repo >= 0) {
        close(repo);
    }
    (void)yr_finalize();
    return ready ? EXIT_SUCCESS : EXIT_FAILURE;
}
