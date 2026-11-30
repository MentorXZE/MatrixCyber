/* CyberSift - open file descriptor inspection. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool numeric(const char *s)
{
    if (!*s)
        return false;
    for (; *s; s++)
        if (!isdigit((unsigned char)*s))
            return false;
    return true;
}

typedef struct {
    size_t files;
    size_t sockets;
    size_t pipes;
    size_t deleted;
    size_t writable;
    size_t unreadable;
} fd_stats;

static const char *classify(const char *target)
{
    if (cs_starts_with(target, "socket:["))
        return "socket";
    if (cs_starts_with(target, "pipe:["))
        return "pipe";
    if (cs_starts_with(target, "anon_inode:"))
        return "anon";
    return "file";
}

static void inspect_pid(cs_ctx *ctx, int pid, bool verbose, fd_stats *stats,
                        cs_findings *findings, size_t *reported)
{
    char dirpath[64], path[128], link[PATH_MAX];
    snprintf(dirpath, sizeof dirpath, "/proc/%d/fd", pid);
    DIR *dir = opendir(dirpath);
    if (!dir) {
        stats->unreadable++;
        return;
    }
    char comm[128] = "?";
    snprintf(path, sizeof path, "/proc/%d/comm", pid);
    size_t clen = 0;
    char *c = cs_read_file(path, 256, &clen);
    if (c) {
        cs_trim(c);
        cs_strlcpy(comm, c, sizeof comm);
        free(c);
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!numeric(ent->d_name))
            continue;
        snprintf(path, sizeof path, "%.60s/%.40s", dirpath, ent->d_name);
        ssize_t n = readlink(path, link, sizeof link - 1);
        if (n <= 0)
            continue;
        link[n] = '\0';
        const char *cls = classify(link);
        if (!strcmp(cls, "socket")) {
            stats->sockets++;
            continue;
        }
        if (!strcmp(cls, "pipe")) {
            stats->pipes++;
            continue;
        }
        if (!strcmp(cls, "anon"))
            continue;
        stats->files++;

        bool deleted = strstr(link, " (deleted)") != NULL;
        char target[PATH_MAX];
        cs_strlcpy(target, link, sizeof target);
        if (deleted) {
            char *mark = strstr(target, " (deleted)");
            if (mark)
                *mark = '\0';
            stats->deleted++;
        }
        bool writable = false;
        struct stat st;
        if (stat(target, &st) == 0) {
            if (st.st_mode & S_IWOTH)
                writable = true;
        }
        if (writable)
            stats->writable++;

        if (deleted && *reported < 20) {
            char detail[1024];
            snprintf(detail, sizeof detail, "PID %d (%.60s) fd %s -> %.300s",
                     pid, comm, ent->d_name, target);
            cs_findings_add(findings, CS_SEV_MEDIUM,
                            "Process holds an open deleted file", detail,
                            "Deleted-but-open files are a common malware and "
                            "log-tampering indicator; verify the process.",
                            NULL);
            (*reported)++;
        }
        if (writable && *reported < 20 && !deleted) {
            char detail[1024];
            snprintf(detail, sizeof detail, "PID %d (%.60s) fd %s -> %.300s",
                     pid, comm, ent->d_name, target);
            cs_findings_add(findings, CS_SEV_LOW,
                            "Process holds a world-writable file open", detail,
                            "Tighten file permissions to prevent tampering.",
                            NULL);
            (*reported)++;
        }
        if (verbose)
            cs_print(ctx, "  %-7d %-6s %-9s %s\n", pid, ent->d_name, cls, link);
    }
    closedir(dir);
}

int cs_cmd_system_fds(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    int only_pid = 0;
    if (npos > 0) {
        long v = 0;
        if (!cs_parse_int(pos[0], &v) || v <= 0) {
            cs_error(ctx, "invalid PID: %s", pos[0]);
            return CS_EXIT_USAGE;
        }
        only_pid = (int)v;
        if (!cs_file_exists("/proc") || access("/proc/self", F_OK) != 0) {
            cs_error(ctx, "/proc is not available");
            return CS_EXIT_ERROR;
        }
    }

    fd_stats stats = {0};
    cs_findings findings;
    cs_findings_init(&findings);
    size_t reported = 0;
    bool verbose = opt->verbose;

    if (!ctx->json && verbose)
        cs_print(ctx, "  %-7s %-6s %-9s %s\n", "PID", "FD", "TYPE", "TARGET");

    if (only_pid) {
        inspect_pid(ctx, only_pid, verbose, &stats, &findings, &reported);
    } else {
        DIR *proc = opendir("/proc");
        if (!proc) {
            cs_error(ctx, "cannot read /proc");
            cs_findings_free(&findings);
            return CS_EXIT_ERROR;
        }
        struct dirent *ent;
        while ((ent = readdir(proc)) != NULL) {
            if (!numeric(ent->d_name))
                continue;
            inspect_pid(ctx, atoi(ent->d_name), verbose, &stats, &findings,
                        &reported);
        }
        closedir(proc);
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "fds");
        if (only_pid)
            cs_json_int(ctx, "pid", only_pid);
        cs_json_int(ctx, "regular_files", (long long)stats.files);
        cs_json_int(ctx, "sockets", (long long)stats.sockets);
        cs_json_int(ctx, "pipes", (long long)stats.pipes);
        cs_json_int(ctx, "deleted_files", (long long)stats.deleted);
        cs_json_int(ctx, "world_writable", (long long)stats.writable);
        cs_json_int(ctx, "inaccessible_processes", (long long)stats.unreadable);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Open file descriptors");
        cs_kv(ctx, "Regular files", "%zu", stats.files);
        cs_kv(ctx, "Sockets", "%zu", stats.sockets);
        cs_kv(ctx, "Pipes", "%zu", stats.pipes);
        cs_kv(ctx, "Deleted files", "%zu", stats.deleted);
        cs_kv(ctx, "World-writable files", "%zu", stats.writable);
        if (stats.unreadable > 0)
            cs_warn(ctx, "%zu process(es) could not be inspected (try root)",
                    stats.unreadable);
        cs_findings_print(ctx, &findings, "Descriptor findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
