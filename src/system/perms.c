/* CyberSift - permission auditing. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    cs_findings *findings;
    size_t scanned;
    size_t world_writable;
    size_t setuid;
    size_t setgid;
    size_t dangling;
    size_t reported;
} perm_state;

static void perm_cb_core(perm_state *st, const char *path, const struct stat *sb)
{
    char mode[16];
    cs_mode_string(sb->st_mode, mode, sizeof mode);

    if (S_ISLNK(sb->st_mode)) {
        struct stat target;
        if (stat(path, &target) != 0) {
            st->dangling++;
            if (st->reported < 100) {
                cs_findings_add(st->findings, CS_SEV_LOW, "Dangling symlink", path,
                                "Remove stale symlinks to avoid confusion or "
                                "symlink-based attacks.", NULL);
                st->reported++;
            }
        }
        return;
    }

    if (S_ISDIR(sb->st_mode) && (sb->st_mode & S_IWOTH) &&
        !(sb->st_mode & S_ISVTX)) {
        st->world_writable++;
        if (st->reported < 100) {
            char detail[512];
            snprintf(detail, sizeof detail, "%s %s", mode, path);
            cs_findings_add(st->findings, CS_SEV_MEDIUM,
                            "World-writable directory without sticky bit",
                            detail,
                            "chmod o-w DIR (or add the sticky bit) so users "
                            "cannot replace each other's files.", NULL);
            st->reported++;
        }
        return;
    }

    if (S_ISREG(sb->st_mode) && (sb->st_mode & S_IWOTH)) {
        st->world_writable++;
        if (st->reported < 100) {
            char detail[512];
            snprintf(detail, sizeof detail, "%s %s", mode, path);
            cs_findings_add(st->findings, CS_SEV_HIGH, "World-writable file",
                            detail, "chmod o-w FILE to prevent tampering.",
                            NULL);
            st->reported++;
        }
    }
    if (S_ISREG(sb->st_mode) && (sb->st_mode & S_ISUID)) {
        st->setuid++;
        if (st->reported < 100) {
            char detail[512];
            snprintf(detail, sizeof detail, "%s %s", mode, path);
            cs_findings_add(st->findings, CS_SEV_LOW, "SUID file present",
                            detail,
                            "Confirm the binary requires elevated privileges; "
                            "remove the SUID bit if it does not.", NULL);
            st->reported++;
        }
    }
    if (S_ISREG(sb->st_mode) && (sb->st_mode & S_ISGID))
        st->setgid++;
}

static int perm_cb(const char *path, const struct stat *sb, void *user)
{
    perm_state *st = user;
    st->scanned++;
    perm_cb_core(st, path, sb);
    return 0;
}

int cs_cmd_system_permissions(cs_ctx *ctx, const cs_opts *opt, int npos,
                              char **pos)
{
    const char *root = npos > 0 ? pos[0] : "/etc";
    if (access(root, F_OK) != 0) {
        cs_error(ctx, "path does not exist: %s", root);
        return CS_EXIT_USAGE;
    }
    int maxdepth = opt->depth >= 0 ? opt->depth : 3;

    perm_state st = {0};
    cs_findings findings;
    cs_findings_init(&findings);
    st.findings = &findings;
    cs_walk(root, maxdepth, perm_cb, &st);
    cs_findings_sort(&findings);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "permissions");
        cs_json_str(ctx, "path", root);
        cs_json_int(ctx, "depth", maxdepth);
        cs_json_int(ctx, "entries_scanned", (long long)st.scanned);
        cs_json_int(ctx, "world_writable", (long long)st.world_writable);
        cs_json_int(ctx, "setuid", (long long)st.setuid);
        cs_json_int(ctx, "setgid", (long long)st.setgid);
        cs_json_int(ctx, "dangling_symlinks", (long long)st.dangling);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Permission audit: %s", root);
        cs_kv(ctx, "Entries scanned", "%zu (depth %d)", st.scanned, maxdepth);
        cs_kv(ctx, "World-writable", "%zu", st.world_writable);
        cs_kv(ctx, "SUID files", "%zu", st.setuid);
        cs_kv(ctx, "SGID files", "%zu", st.setgid);
        cs_kv(ctx, "Dangling symlinks", "%zu", st.dangling);
        cs_findings_print(ctx, &findings, "Permission findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
