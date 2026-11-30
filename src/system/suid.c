/* CyberSift - SUID/SGID discovery. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char *const DEFAULT_ROOTS[] = {
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
    "/usr/local/sbin", "/opt", "/snap", "/tmp", "/var/tmp", "/home", NULL
};

/* Interpreters with the SUID bit are a classic privilege-escalation vector. */
static const char *const SHELLS[] = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "ash", "busybox",
    "perl", "python", "python2", "python3", "ruby", "php", "node", "lua",
    "vim", "vi", "nano", "less", "more", "awk", "gawk", "find", "nmap",
    "env", "tar", "cp", "mv", "rm", "dd", "tee", "ed", NULL
};

static const char *const KNOWN_SAFE[] = {
    "passwd", "sudo", "su", "mount", "umount", "ping", "ping6", "chsh",
    "chfn", "gpasswd", "newgrp", "pkexec", "fusermount", "fusermount3",
    "expiry", "at", "crontab", "ssh-agent", "unix_chkpwd", "pam_timestamp_check",
    "dbus-daemon-launch-helper", "staprun", "Xorg", "ntfs-3g", "sg", "chage",
    NULL
};

static bool in_list(const char *name, const char *const *list)
{
    for (size_t i = 0; list[i]; i++)
        if (!strcmp(name, list[i]))
            return true;
    return false;
}

typedef struct {
    cs_ctx *ctx;
    cs_findings *findings;
    bool print_list;
    size_t count;
    size_t risky;
} suid_state;

static int suid_cb(const char *path, const struct stat *sb, void *user)
{
    suid_state *st = user;
    if (!S_ISREG(sb->st_mode))
        return 0;
    bool suid = (sb->st_mode & S_ISUID) != 0;
    bool sgid = (sb->st_mode & S_ISGID) != 0;
    if (!suid && !sgid)
        return 0;
    st->count++;
    const char *base = cs_basename(path);

    if (st->print_list) {
        char mode[16];
        char owner[32], group[32];
        cs_mode_string(sb->st_mode, mode, sizeof mode);
        cs_uid_name((unsigned int)sb->st_uid, owner, sizeof owner);
        cs_gid_name((unsigned int)sb->st_gid, group, sizeof group);
        cs_print(st->ctx, "  %s  %-10s %-10s %s\n", mode, owner, group, path);
    }

    if (suid && in_list(base, SHELLS)) {
        st->risky++;
        cs_findings_add(st->findings, CS_SEV_CRITICAL,
                        "SUID/SGID bit set on an interpreter or utility",
                        path,
                        "This typically allows trivial privilege escalation. "
                        "Remove the SUID bit immediately and investigate.",
                        NULL);
        return 0;
    }
    if (sb->st_mode & S_IWOTH) {
        st->risky++;
        cs_findings_add(st->findings, CS_SEV_CRITICAL,
                        "Privileged binary is world-writable", path,
                        "chmod o-w and reinstall the package; the binary may "
                        "have been tampered with.", NULL);
        return 0;
    }
    if (suid && !in_list(base, KNOWN_SAFE)) {
        st->risky++;
        cs_findings_add(st->findings, CS_SEV_LOW,
                        "Unexpected SUID binary", path,
                        "Review whether this binary needs elevated "
                        "privileges. Remove the SUID bit if it does not.",
                        NULL);
    }
    return 0;
}

static size_t suid_scan(cs_ctx *ctx, cs_findings *f, const char *root,
                        int maxdepth, bool print_list)
{
    suid_state st = {ctx, f, print_list, 0, 0};
    if (print_list)
        cs_print(ctx, "  %-10s %-10s %-10s %s\n", "MODE", "OWNER", "GROUP",
                 "PATH");
    if (root) {
        cs_walk(root, maxdepth, suid_cb, &st);
    } else {
        for (size_t i = 0; DEFAULT_ROOTS[i]; i++)
            cs_walk(DEFAULT_ROOTS[i], maxdepth, suid_cb, &st);
    }
    return st.count;
}

int cs_sys_collect_suid(cs_findings *f, cs_ctx *ctx, const char *root,
                        int maxdepth)
{
    return (int)suid_scan(ctx, f, root, maxdepth < 0 ? 8 : maxdepth, false);
}

int cs_cmd_system_suid(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    const char *root = npos > 0 ? pos[0] : NULL;
    if (root && !cs_file_exists(root)) {
        cs_error(ctx, "path does not exist: %s", root);
        return CS_EXIT_USAGE;
    }
    int maxdepth = opt->depth >= 0 ? opt->depth : 8;
    cs_findings findings;
    cs_findings_init(&findings);

    if (!ctx->json)
        cs_banner(ctx);
    cs_section(ctx, "SUID/SGID binaries");
    size_t count = suid_scan(ctx, &findings, root, maxdepth, !ctx->json);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "suid");
        cs_json_str(ctx, "path", root ? root : "(default system paths)");
        cs_json_int(ctx, "count", (long long)count);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        if (count == 0)
            cs_info(ctx, "No SUID/SGID binaries found in the scanned paths");
        cs_findings_print(ctx, &findings, "SUID findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
