/* CyberSift - running process inspection. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    int pid;
    int ppid;
    char state;
    char comm[128];
    char user[64];
    unsigned long rss_kb;
    char exe[PATH_MAX];
    char cmdline[256];
    bool exe_deleted;
    bool temp_exe;
    bool writable_exe;
    bool memfd;
} cs_proc_entry;

static bool is_numeric(const char *s)
{
    if (!*s)
        return false;
    for (; *s; s++)
        if (!isdigit((unsigned char)*s))
            return false;
    return true;
}

static void read_proc_status(cs_proc_entry *p)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/status", p->pid);
    char *text = cs_read_file(path, 262144, NULL);
    if (!text)
        return;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        unsigned int uid = 0;
        unsigned long rss = 0;
        if (sscanf(line, "Uid: %u", &uid) == 1)
            cs_uid_name(uid, p->user, sizeof p->user);
        else if (sscanf(line, "VmRSS: %lu", &rss) == 1)
            p->rss_kb = rss;
    }
    free(text);
}

static void read_proc_cmdline(cs_proc_entry *p)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", p->pid);
    size_t len = 0;
    char *data = cs_read_file(path, 4096, &len);
    if (!data)
        return;
    for (size_t i = 0; i < len && i < sizeof p->cmdline - 1; i++)
        p->cmdline[i] = data[i] == '\0' ? ' ' : data[i];
    p->cmdline[len < sizeof p->cmdline - 1 ? len : sizeof p->cmdline - 1] = '\0';
    cs_trim(p->cmdline);
    free(data);
}

static bool read_proc_entry(int pid, cs_proc_entry *p)
{
    char path[64];
    memset(p, 0, sizeof *p);
    p->pid = pid;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    char *stattext = cs_read_file(path, 65536, NULL);
    if (!stattext)
        return false;
    char *open = strchr(stattext, '(');
    char *close = strrchr(stattext, ')');
    if (!open || !close || close < open) {
        free(stattext);
        return false;
    }
    size_t commlen = (size_t)(close - open - 1);
    if (commlen >= sizeof p->comm)
        commlen = sizeof p->comm - 1;
    memcpy(p->comm, open + 1, commlen);
    p->comm[commlen] = '\0';
    sscanf(close + 2, "%c %d", &p->state, &p->ppid);

    snprintf(path, sizeof path, "/proc/%d/exe", pid);
    ssize_t n = readlink(path, p->exe, sizeof p->exe - 1);
    if (n > 0) {
        p->exe[n] = '\0';
    } else {
        p->exe[0] = '\0';
    }
    read_proc_status(p);
    read_proc_cmdline(p);
    free(stattext);

    if (strstr(p->exe, " (deleted)")) {
        p->exe_deleted = true;
        char *mark = strstr(p->exe, " (deleted)");
        if (mark)
            *mark = '\0';
    }
    if (p->exe[0]) {
        if (cs_starts_with(p->exe, "/tmp/") ||
            cs_starts_with(p->exe, "/var/tmp/") ||
            cs_starts_with(p->exe, "/dev/shm/") ||
            cs_starts_with(p->exe, "/run/shm/"))
            p->temp_exe = true;
        struct stat st;
        if (stat(p->exe, &st) == 0 && (st.st_mode & S_IWOTH))
            p->writable_exe = true;
        if (strstr(p->exe, "memfd:") || strstr(p->comm, "memfd:"))
            p->memfd = true;
    }
    return true;
}

static int cmp_rss(const void *pa, const void *pb)
{
    const cs_proc_entry *a = pa, *b = pb;
    if (a->rss_kb < b->rss_kb)
        return 1;
    if (a->rss_kb > b->rss_kb)
        return -1;
    return a->pid - b->pid;
}

int cs_cmd_system_processes(cs_ctx *ctx, const cs_opts *opt, int npos,
                            char **pos)
{
    (void)npos;
    (void)pos;

    DIR *proc = opendir("/proc");
    if (!proc) {
        cs_error(ctx, "cannot read /proc");
        return CS_EXIT_ERROR;
    }
    cs_proc_entry *list = NULL;
    size_t n = 0, cap = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        if (!is_numeric(ent->d_name))
            continue;
        int pid = atoi(ent->d_name);
        cs_proc_entry p;
        if (!read_proc_entry(pid, &p))
            continue;
        bool kernel_thread = p.exe[0] == '\0' && p.cmdline[0] == '\0';
        if (kernel_thread && !opt->all)
            continue;
        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 128;
            cs_proc_entry *nl = realloc(list, ncap * sizeof *nl);
            if (!nl)
                break;
            list = nl;
            cap = ncap;
        }
        list[n++] = p;
    }
    closedir(proc);

    qsort(list, n, sizeof *list, cmp_rss);

    cs_findings findings;
    cs_findings_init(&findings);

    for (size_t i = 0; i < n; i++) {
        const cs_proc_entry *p = &list[i];
        if (p->exe_deleted)
            cs_findings_add(&findings, CS_SEV_HIGH,
                            "Process running from a deleted executable",
                            p->cmdline[0] ? p->cmdline : p->comm,
                            "Treat as potential malware persistence; capture "
                            "the process memory and investigate before killing.",
                            NULL);
        if (p->temp_exe)
            cs_findings_add(&findings, CS_SEV_MEDIUM,
                            "Process executing from a temporary directory",
                            p->exe[0] ? p->exe : p->comm,
                            "Verify the binary provenance; legitimate services "
                            "should run from /usr or /opt.", NULL);
        if (p->writable_exe)
            cs_findings_add(&findings, CS_SEV_HIGH,
                            "Process executable is world-writable",
                            p->exe, "Remove world-write permission and audit "
                            "the binary for tampering.", NULL);
        if (p->memfd)
            cs_findings_add(&findings, CS_SEV_HIGH,
                            "Process running from an anonymous memory file",
                            p->cmdline[0] ? p->cmdline : p->comm,
                            "Frequent fileless-malware technique; dump and "
                            "analyze the process image.", NULL);
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "processes");
        cs_json_int(ctx, "count", (long long)n);
        cs_json_arr_begin(ctx, "processes");
        for (size_t i = 0; i < n; i++) {
            const cs_proc_entry *p = &list[i];
            cs_json_obj_begin(ctx, NULL);
            cs_json_int(ctx, "pid", p->pid);
            cs_json_int(ctx, "ppid", p->ppid);
            cs_json_str(ctx, "user", p->user);
            char st[2] = {p->state, 0};
            cs_json_str(ctx, "state", st);
            cs_json_int(ctx, "rss_kb", (long long)p->rss_kb);
            cs_json_str(ctx, "command", p->comm);
            cs_json_str(ctx, "exe", p->exe[0] ? p->exe : NULL);
            cs_json_str(ctx, "cmdline", p->cmdline[0] ? p->cmdline : NULL);
            cs_json_bool(ctx, "exe_deleted", p->exe_deleted);
            cs_json_bool(ctx, "temporary_exe", p->temp_exe);
            cs_json_bool(ctx, "writable_exe", p->writable_exe);
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
        cs_findings_free(&findings);
        free(list);
        return CS_EXIT_OK;
    }

    cs_banner(ctx);
    cs_section(ctx, "Running processes (%zu)", n);
    cs_print(ctx, "  %s%-7s %-7s %-10s %8s  %-8s %s%s\n", cs_color(ctx, CS_C_BOLD),
             "PID", "PPID", "USER", "RSS", "STATE", "COMMAND",
             cs_color(ctx, CS_C_RESET));
    for (size_t i = 0; i < n; i++) {
        const cs_proc_entry *p = &list[i];
        const char *flag = "";
        if (p->exe_deleted)
            flag = " [deleted-exe]";
        else if (p->memfd)
            flag = " [memfd]";
        else if (p->temp_exe)
            flag = " [tmp-exe]";
        else if (p->writable_exe)
            flag = " [world-writable]";
        char rss[32];
        cs_human_bytes((unsigned long long)p->rss_kb * 1024, rss, sizeof rss);
        cs_print(ctx, "  %-7d %-7d %-10.10s %8s  %-8c %s%s\n", p->pid, p->ppid,
                 p->user, rss, p->state,
                 p->cmdline[0] ? p->cmdline : p->comm, flag);
    }

    cs_findings_print(ctx, &findings, "Process anomalies");
    cs_findings_summary(ctx, &findings);
    cs_findings_free(&findings);
    free(list);
    return CS_EXIT_OK;
}
