/* CyberSift - file hashing. SPDX-License-Identifier: MIT */
#include "modules/files.h"
#include "utils.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static const char *file_kind(const char *path, char *buf, size_t len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        snprintf(buf, len, "unreadable");
        return buf;
    }
    unsigned char head[512];
    size_t got = fread(head, 1, sizeof head, fp);
    fclose(fp);
    if (got >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' &&
        head[3] == 'F') {
        snprintf(buf, len, "ELF binary");
    } else if (got >= 2 && head[0] == '#' && head[1] == '!') {
        snprintf(buf, len, "script");
    } else if (got >= 4 && head[0] == 'P' && head[1] == 'K' &&
               head[2] == 3 && head[3] == 4) {
        snprintf(buf, len, "ZIP archive");
    } else if (got >= 4 && !memcmp(head, "%PDF", 4)) {
        snprintf(buf, len, "PDF document");
    } else if (got >= 2 && head[0] == 0x1f && head[1] == 0x8b) {
        snprintf(buf, len, "gzip archive");
    } else if (got >= 8 && !memcmp(head, "\x89PNG\r\n\x1a\n", 8)) {
        snprintf(buf, len, "PNG image");
    } else if (got >= 3 && head[0] == 0xff && head[1] == 0xd8 &&
               head[2] == 0xff) {
        snprintf(buf, len, "JPEG image");
    } else {
        bool text = got > 0;
        for (size_t i = 0; i < got; i++) {
            if (head[i] == 0 || (head[i] < 0x09)) {
                text = false;
                break;
            }
        }
        snprintf(buf, len, text ? "text" : "binary data");
    }
    return buf;
}

static void format_mtime(time_t t, char *buf, size_t len)
{
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm);
}

int cs_cmd_file_hash(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)opt;
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift file hash PATH...");
        return CS_EXIT_USAGE;
    }
    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "file");
        cs_json_str(ctx, "command", "hash");
        cs_json_arr_begin(ctx, "files");
    } else {
        cs_banner(ctx);
        cs_section(ctx, "SHA-256 file hashes");
    }
    int errors = 0;
    for (int i = 0; i < npos; i++) {
        const char *path = pos[i];
        struct stat sb, lsb;
        if (stat(path, &sb) != 0) {
            cs_error(ctx, "cannot stat %s", path);
            errors++;
            continue;
        }
        /* Follow symlinks like sha256sum; report that the path was a link. */
        bool via_symlink =
            lstat(path, &lsb) == 0 && S_ISLNK(lsb.st_mode);
        if (!S_ISREG(sb.st_mode)) {
            cs_error(ctx, "not a regular file: %s", path);
            errors++;
            continue;
        }
        char hex[65];
        if (cs_sha256_file(path, hex) != 0) {
            cs_error(ctx, "cannot read %s", path);
            errors++;
            continue;
        }
        char kind[64], mtime[64], mode[16], owner[32], sizebuf[32];
        file_kind(path, kind, sizeof kind);
        format_mtime(sb.st_mtime, mtime, sizeof mtime);
        cs_mode_string(sb.st_mode, mode, sizeof mode);
        cs_uid_name((unsigned int)sb.st_uid, owner, sizeof owner);
        cs_human_bytes((unsigned long long)sb.st_size, sizebuf, sizeof sizebuf);

        if (ctx->json) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "path", path);
            cs_json_str(ctx, "sha256", hex);
            cs_json_int(ctx, "size_bytes", (long long)sb.st_size);
            cs_json_str(ctx, "mode", mode);
            cs_json_str(ctx, "owner", owner);
            cs_json_str(ctx, "modified", mtime);
            cs_json_str(ctx, "type", kind);
            cs_json_bool(ctx, "symlink", via_symlink);
            cs_json_obj_end(ctx);
        } else {
            cs_print(ctx, "\n  %s%s%s\n", cs_color(ctx, CS_C_BOLD), path,
                     cs_color(ctx, CS_C_RESET));
            cs_kv(ctx, "SHA-256", "%s", hex);
            cs_kv(ctx, "Size", "%s (%lld bytes)", sizebuf,
                  (long long)sb.st_size);
            cs_kv(ctx, "Mode", "%s", mode);
            cs_kv(ctx, "Owner", "%s", owner);
            cs_kv(ctx, "Modified", "%s", mtime);
            cs_kv(ctx, "Type", "%s%s", kind,
                  via_symlink ? " (via symlink)" : "");
        }
    }
    if (ctx->json) {
        cs_json_arr_end(ctx);
        cs_json_int(ctx, "errors", errors);
        cs_json_root_end(ctx);
    }
    return errors ? CS_EXIT_ERROR : CS_EXIT_OK;
}
