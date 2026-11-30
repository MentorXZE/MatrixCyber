/* CyberSift - suspicious file metadata detection. SPDX-License-Identifier: MIT */
#include "modules/files.h"
#include "utils.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

typedef struct {
    cs_findings *findings;
    size_t scanned;
    size_t suspicious;
    size_t reported;
} meta_state;

static bool is_executable(mode_t m)
{
    return (m & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
}

static bool contains_invisible_unicode(const char *s)
{
    /* UTF-8 encodings of common bidi/spoofing controls. */
    static const char *const bad[] = {"\xe2\x80\xae", /* RLO */
                                      "\xe2\x80\xad", /* LRO */
                                      "\xe2\x80\x8b", /* zero width space */
                                      "\xe2\x80\x8e", /* LRM */
                                      "\xef\xbb\xbf", /* BOM / zero width no-break */
                                      NULL};
    for (size_t i = 0; bad[i]; i++)
        if (strstr(s, bad[i]))
            return true;
    return false;
}

static bool has_double_extension(const char *name)
{
    static const char *const risky[] = {"exe", "sh", "py", "pl", "php", "js",
                                        "bin", "elf", "scr", NULL};
    const char *last = strrchr(name, '.');
    if (!last || last == name)
        return false;
    char ext[16];
    cs_strlcpy(ext, last + 1, sizeof ext);
    cs_strlower(ext);
    bool risky_last = false;
    for (size_t i = 0; risky[i]; i++)
        if (!strcmp(ext, risky[i]))
            risky_last = true;
    if (!risky_last)
        return false;
    /* Look for a second extension before the last one. */
    char head[PATH_MAX];
    size_t n = (size_t)(last - name);
    if (n >= sizeof head)
        n = sizeof head - 1;
    memcpy(head, name, n);
    head[n] = '\0';
    return strchr(head, '.') != NULL;
}

static void report(meta_state *st, cs_severity sev, const char *title,
                   const char *path, const char *fix)
{
    if (st->reported >= 100)
        return;
    st->suspicious++;
    st->reported++;
    cs_findings_add(st->findings, sev, title, path, fix, NULL);
}

static int meta_cb(const char *path, const struct stat *sb, void *user)
{
    meta_state *st = user;
    st->scanned++;
    const char *name = cs_basename(path);

    if (contains_invisible_unicode(name))
        report(st, CS_SEV_HIGH, "Filename contains invisible Unicode controls",
               path, "Bidirectional text overrides can disguise file types; "
                     "rename the file and inspect its contents.");

    if ((cs_starts_with(path, "/tmp/") || cs_starts_with(path, "/var/tmp/") ||
         cs_starts_with(path, "/dev/shm/")) &&
        S_ISREG(sb->st_mode) && is_executable(sb->st_mode))
        report(st, CS_SEV_MEDIUM, "Executable file in a temporary directory",
               path, "Temporary directories are not for executables; verify "
                     "provenance and remove if unexpected.");

    if (S_ISREG(sb->st_mode) && name[0] == '.' && is_executable(sb->st_mode))
        report(st, CS_SEV_LOW, "Hidden executable file", path,
               "Hidden executables are uncommon; confirm they are expected.");

    if (S_ISREG(sb->st_mode) && has_double_extension(name))
        report(st, CS_SEV_MEDIUM, "Double file extension", path,
               "Double extensions are used to disguise executables; rename and "
               "inspect the file.");

    if (S_ISREG(sb->st_mode) && (sb->st_mode & S_IWOTH) &&
        is_executable(sb->st_mode))
        report(st, CS_SEV_CRITICAL, "World-writable executable", path,
               "Remove world-write permission immediately; this allows code "
               "replacement by any local user.");

    if (S_ISREG(sb->st_mode) && (sb->st_mode & (S_ISUID | S_ISGID)) &&
        sb->st_uid != 0)
        report(st, CS_SEV_HIGH, "SUID/SGID binary not owned by root", path,
               "Non-root SUID binaries can give that user elevated access; "
               "remove the special bits.");

    if (S_ISREG(sb->st_mode) && (sb->st_mode & S_ISUID)) {
        time_t now = time(NULL);
        if (sb->st_mtime > now - 7 * 86400)
            report(st, CS_SEV_MEDIUM,
                   "SUID binary modified within the last 7 days", path,
                   "Recently changed privileged binaries are a persistence "
                   "indicator; verify against package checksums.");
    }

    if (S_ISREG(sb->st_mode) && is_executable(sb->st_mode)) {
        char dir[PATH_MAX];
        cs_strlcpy(dir, path, sizeof dir);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = '\0';
            struct stat dsb;
            if (stat(dir[0] ? dir : "/", &dsb) == 0 &&
                (dsb.st_mode & S_IWOTH) && !(dsb.st_mode & S_ISVTX))
                report(st, CS_SEV_HIGH,
                       "Executable inside a world-writable directory", path,
                       "Any local user can replace this executable; fix the "
                       "directory permissions.");
        }
    }
    return 0;
}

int cs_cmd_file_metadata(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift file metadata PATH [--depth N]");
        return CS_EXIT_USAGE;
    }
    const char *root = pos[0];
    if (!cs_file_exists(root)) {
        cs_error(ctx, "path does not exist: %s", root);
        return CS_EXIT_USAGE;
    }
    int maxdepth = opt->depth >= 0 ? opt->depth : 4;

    meta_state st = {0};
    cs_findings findings;
    cs_findings_init(&findings);
    st.findings = &findings;
    cs_walk(root, maxdepth, meta_cb, &st);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "file");
        cs_json_str(ctx, "command", "metadata");
        cs_json_str(ctx, "path", root);
        cs_json_int(ctx, "entries_scanned", (long long)st.scanned);
        cs_json_int(ctx, "suspicious", (long long)st.suspicious);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Metadata analysis: %s", root);
        cs_kv(ctx, "Entries scanned", "%zu (depth %d)", st.scanned, maxdepth);
        cs_kv(ctx, "Suspicious entries", "%zu", st.suspicious);
        cs_findings_print(ctx, &findings, "Metadata findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
