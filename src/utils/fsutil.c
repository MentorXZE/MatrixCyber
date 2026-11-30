/* CyberSift - filesystem helpers. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <dirent.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char *cs_read_file(const char *path, size_t max, size_t *outlen)
{
    if (outlen)
        *outlen = 0;
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    size_t cap = 8192;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    for (;;) {
        if (len + 4096 + 1 > cap) {
            if (cap >= max) {
                /* Cap reached: stop reading but report what we have. */
                break;
            }
            size_t ncap = cap * 2;
            if (ncap > max)
                ncap = max;
            char *nb = realloc(buf, ncap);
            if (!nb) {
                free(buf);
                fclose(fp);
                return NULL;
            }
            buf = nb;
            cap = ncap;
        }
        size_t want = cap - len - 1;
        if (want > 4096)
            want = 4096;
        size_t got = fread(buf + len, 1, want, fp);
        len += got;
        if (got < want) {
            if (ferror(fp) && errno != 0) {
                /* keep partial data */
            }
            break;
        }
        if (len >= max)
            break;
    }
    fclose(fp);
    buf[len] = '\0';
    if (outlen)
        *outlen = len;
    return buf;
}

int cs_write_file(const char *path, const void *data, size_t len, bool append)
{
    FILE *fp = fopen(path, append ? "ab" : "wb");
    if (!fp)
        return -1;
    size_t wrote = fwrite(data, 1, len, fp);
    int rc = (wrote == len) ? 0 : -1;
    if (fclose(fp) != 0)
        rc = -1;
    return rc;
}

bool cs_path_join(char *buf, size_t len, const char *a, const char *b)
{
    if (!buf || len == 0 || !a || !b)
        return false;
    int n;
    if (a[0] == '\0')
        n = snprintf(buf, len, "%s", b);
    else if (b[0] == '\0')
        n = snprintf(buf, len, "%s", a);
    else if (a[strlen(a) - 1] == '/')
        n = snprintf(buf, len, "%s%s", a, b);
    else
        n = snprintf(buf, len, "%s/%s", a, b);
    return n > 0 && (size_t)n < len;
}

bool cs_file_exists(const char *path)
{
    struct stat st;
    return path && lstat(path, &st) == 0;
}

bool cs_is_dir(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

bool cs_is_pseudo_path(const char *path)
{
    static const char *prefixes[] = {
        "/proc", "/sys", "/dev", "/run/user", NULL
    };
    if (!path)
        return false;
    for (size_t i = 0; prefixes[i]; i++) {
        size_t n = strlen(prefixes[i]);
        if (strncmp(path, prefixes[i], n) == 0 &&
            (path[n] == '\0' || path[n] == '/'))
            return true;
    }
    return false;
}

struct cs_walk_state {
    int maxdepth;
    cs_walk_cb cb;
    void *user;
    int count;
};

static int walk_dir(const char *path, int depth, struct cs_walk_state *ws)
{
    DIR *dir = opendir(path);
    if (!dir)
        return 0;
    struct dirent *ent;
    int stop = 0;
    while (!stop && (ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        char full[PATH_MAX];
        if (!cs_path_join(full, sizeof full, path, ent->d_name))
            continue;
        if (cs_is_pseudo_path(full))
            continue;
        struct stat st;
        if (lstat(full, &st) != 0)
            continue;
        ws->count++;
        if (ws->cb && ws->cb(full, &st, ws->user) != 0) {
            stop = 1;
            break;
        }
        if (S_ISDIR(st.st_mode) &&
            (ws->maxdepth < 0 || depth < ws->maxdepth)) {
            if (walk_dir(full, depth + 1, ws) != 0)
                stop = 1;
        }
    }
    closedir(dir);
    return stop;
}

int cs_walk(const char *root, int maxdepth, cs_walk_cb cb, void *user)
{
    struct stat st;
    if (!root || lstat(root, &st) != 0)
        return 0;
    struct cs_walk_state ws = {maxdepth, cb, user, 0};
    if (S_ISDIR(st.st_mode)) {
        ws.count++;
        if (cb && cb(root, &st, user) != 0)
            return ws.count;
        walk_dir(root, 0, &ws);
    } else {
        ws.count = 1;
        if (cb)
            cb(root, &st, user);
    }
    return ws.count;
}

void cs_uid_name(unsigned int uid, char *buf, size_t len)
{
    struct passwd pwd, *res = NULL;
    char tmp[1024];
    if (getpwuid_r((uid_t)uid, &pwd, tmp, sizeof tmp, &res) == 0 && res)
        snprintf(buf, len, "%s", res->pw_name);
    else
        snprintf(buf, len, "%u", uid);
}

void cs_gid_name(unsigned int gid, char *buf, size_t len)
{
    struct group grp, *res = NULL;
    char tmp[1024];
    if (getgrgid_r((gid_t)gid, &grp, tmp, sizeof tmp, &res) == 0 && res)
        snprintf(buf, len, "%s", res->gr_name);
    else
        snprintf(buf, len, "%u", gid);
}

const char *cs_mode_string(mode_t mode, char *buf, size_t len)
{
    if (!buf || len < 11)
        return "";
    char type = '-';
    if (S_ISDIR(mode))
        type = 'd';
    else if (S_ISLNK(mode))
        type = 'l';
    else if (S_ISCHR(mode))
        type = 'c';
    else if (S_ISBLK(mode))
        type = 'b';
    else if (S_ISFIFO(mode))
        type = 'p';
    else if (S_ISSOCK(mode))
        type = 's';
    char p[10];
    p[0] = (mode & S_IRUSR) ? 'r' : '-';
    p[1] = (mode & S_IWUSR) ? 'w' : '-';
    p[2] = (mode & S_ISUID) ? ((mode & S_IXUSR) ? 's' : 'S')
                            : ((mode & S_IXUSR) ? 'x' : '-');
    p[3] = (mode & S_IRGRP) ? 'r' : '-';
    p[4] = (mode & S_IWGRP) ? 'w' : '-';
    p[5] = (mode & S_ISGID) ? ((mode & S_IXGRP) ? 's' : 'S')
                            : ((mode & S_IXGRP) ? 'x' : '-');
    p[6] = (mode & S_IROTH) ? 'r' : '-';
    p[7] = (mode & S_IWOTH) ? 'w' : '-';
    p[8] = (mode & S_ISVTX) ? ((mode & S_IXOTH) ? 't' : 'T')
                            : ((mode & S_IXOTH) ? 'x' : '-');
    p[9] = '\0';
    snprintf(buf, len, "%c%s", type, p);
    return buf;
}
