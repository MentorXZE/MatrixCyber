/* CyberSift - file permission auditing. SPDX-License-Identifier: MIT */
#include "modules/files.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

int cs_cmd_file_permissions(cs_ctx *ctx, const cs_opts *opt, int npos,
                            char **pos)
{
    (void)opt;
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift file permissions PATH");
        return CS_EXIT_USAGE;
    }
    const char *path = pos[0];
    struct stat sb;
    if (lstat(path, &sb) != 0) {
        cs_error(ctx, "cannot stat %s", path);
        return CS_EXIT_ERROR;
    }
    char mode[16], owner[64], group[64], mtime[64], sizebuf[32];
    cs_mode_string(sb.st_mode, mode, sizeof mode);
    cs_uid_name((unsigned int)sb.st_uid, owner, sizeof owner);
    cs_gid_name((unsigned int)sb.st_gid, group, sizeof group);
    struct tm tm;
    localtime_r(&sb.st_mtime, &tm);
    strftime(mtime, sizeof mtime, "%Y-%m-%d %H:%M:%S", &tm);
    cs_human_bytes((unsigned long long)sb.st_size, sizebuf, sizeof sizebuf);

    cs_findings findings;
    cs_findings_init(&findings);
    if (S_ISREG(sb.st_mode) && (sb.st_mode & S_IWOTH))
        cs_findings_add(&findings, CS_SEV_HIGH, "World-writable file", path,
                        "chmod o-w to prevent other users from modifying it.",
                        NULL);
    if (S_ISDIR(sb.st_mode) && (sb.st_mode & S_IWOTH) &&
        !(sb.st_mode & S_ISVTX))
        cs_findings_add(&findings, CS_SEV_MEDIUM,
                        "World-writable directory without sticky bit", path,
                        "chmod o-w DIR or chmod +t DIR.", NULL);
    if (sb.st_mode & S_ISUID)
        cs_findings_add(&findings, CS_SEV_MEDIUM, "SUID bit set", path,
                        "Confirm the binary requires elevated privileges.",
                        NULL);
    if (sb.st_mode & S_ISGID)
        cs_findings_add(&findings, CS_SEV_LOW, "SGID bit set", path,
                        "Confirm the group inheritance or privilege is "
                        "intended.", NULL);
    if (S_ISREG(sb.st_mode) && (sb.st_mode & S_IWGRP))
        cs_findings_add(&findings, CS_SEV_LOW, "Group-writable file", path,
                        "Restrict write access to the owning group if the file "
                        "is security relevant.", NULL);
    if (!S_ISLNK(sb.st_mode) && sb.st_uid != 0 && (sb.st_mode & S_IWOTH))
        cs_findings_add(&findings, CS_SEV_MEDIUM,
                        "Non-root-owned world-writable file", path,
                        "Chown to root and remove world-write permission.",
                        NULL);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "file");
        cs_json_str(ctx, "command", "permissions");
        cs_json_str(ctx, "path", path);
        cs_json_str(ctx, "mode", mode);
        cs_json_int(ctx, "mode_octal", (long long)(sb.st_mode & 07777));
        cs_json_str(ctx, "owner", owner);
        cs_json_str(ctx, "group", group);
        cs_json_int(ctx, "uid", (long long)sb.st_uid);
        cs_json_int(ctx, "gid", (long long)sb.st_gid);
        cs_json_int(ctx, "size_bytes", (long long)sb.st_size);
        cs_json_int(ctx, "links", (long long)sb.st_nlink);
        cs_json_str(ctx, "modified", mtime);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Permission audit");
        cs_kv(ctx, "Path", "%s", path);
        cs_kv(ctx, "Mode", "%s (%04o)", mode,
              (unsigned)(sb.st_mode & 07777));
        cs_kv(ctx, "Owner", "%s (uid %u)", owner, (unsigned)sb.st_uid);
        cs_kv(ctx, "Group", "%s (gid %u)", group, (unsigned)sb.st_gid);
        cs_kv(ctx, "Size", "%s", sizebuf);
        cs_kv(ctx, "Hard links", "%lu", (unsigned long)sb.st_nlink);
        cs_kv(ctx, "Modified", "%s", mtime);
        cs_findings_print(ctx, &findings, "Permission findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
