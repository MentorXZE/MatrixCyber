/* CyberSift - file integrity monitoring. SPDX-License-Identifier: MIT */
#include "modules/files.h"
#include "utils.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct {
    char rel[PATH_MAX];
    char hash[65];
    unsigned long long size;
    unsigned int mode;
} ientry;

typedef struct {
    ientry *v;
    size_t n;
    size_t cap;
    const char *root;
    char manifest[PATH_MAX];
} istate;

static void rel_path(const char *root, const char *path, char *out, size_t len)
{
    size_t rl = strlen(root);
    const char *p = path;
    if (rl > 0 && strncmp(path, root, rl) == 0) {
        p = path + rl;
        while (*p == '/')
            p++;
    }
    cs_strlcpy(out, p, len);
}

static bool ientry_add(istate *st, const ientry *e)
{
    if (st->n == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 64;
        ientry *nv = realloc(st->v, ncap * sizeof *nv);
        if (!nv)
            return false;
        st->v = nv;
        st->cap = ncap;
    }
    st->v[st->n++] = *e;
    return true;
}

static int collect_cb(const char *path, const struct stat *sb, void *user)
{
    istate *st = user;
    if (!S_ISREG(sb->st_mode))
        return 0;
    if (!strcmp(path, st->manifest))
        return 0;
    char hex[65];
    if (cs_sha256_file(path, hex) != 0)
        return 0;
    ientry e;
    memset(&e, 0, sizeof e);
    cs_strlcpy(e.hash, hex, sizeof e.hash);
    e.size = (unsigned long long)sb->st_size;
    e.mode = (unsigned int)(sb->st_mode & 07777);
    rel_path(st->root, path, e.rel, sizeof e.rel);
    if (!e.rel[0])
        return 0;
    ientry_add(st, &e);
    return 0;
}

static int cmp_entry(const void *a, const void *b)
{
    const ientry *x = a, *y = b;
    return strcmp(x->rel, y->rel);
}

static const ientry *find_entry(const istate *st, const char *rel)
{
    ientry key;
    memset(&key, 0, sizeof key);
    cs_strlcpy(key.rel, rel, sizeof key.rel);
    return bsearch(&key, st->v, st->n, sizeof *st->v, cmp_entry);
}

static bool default_manifest_path(const char *path, struct stat *sb,
                                  char *out, size_t len)
{
    if (S_ISDIR(sb->st_mode))
        return cs_path_join(out, len, path, ".cybersift.manifest");
    int n = snprintf(out, len, "%s.manifest", path);
    return n > 0 && (size_t)n < len;
}

static int create_manifest(cs_ctx *ctx, const cs_opts *opt, const char *root)
{
    struct stat sb;
    if (stat(root, &sb) != 0) {
        cs_error(ctx, "cannot stat %s", root);
        return CS_EXIT_ERROR;
    }
    istate st;
    memset(&st, 0, sizeof st);
    st.root = root;
    if (opt->manifest)
        cs_strlcpy(st.manifest, opt->manifest, sizeof st.manifest);
    else if (!default_manifest_path(root, &sb, st.manifest, sizeof st.manifest)) {
        cs_error(ctx, "manifest path too long");
        return CS_EXIT_ERROR;
    }
    int maxdepth = opt->depth >= 0 ? opt->depth : 12;
    cs_walk(root, maxdepth, collect_cb, &st);
    qsort(st.v, st.n, sizeof *st.v, cmp_entry);

    FILE *fp = fopen(st.manifest, "w");
    if (!fp) {
        cs_error(ctx, "cannot write manifest %s", st.manifest);
        free(st.v);
        return CS_EXIT_ERROR;
    }
    fprintf(fp, "# CyberSift integrity manifest v1\n");
    char stamp[64];
    fprintf(fp, "# created %s\n", cs_timestamp(stamp, sizeof stamp));
    fprintf(fp, "# root %s\n", root);
    for (size_t i = 0; i < st.n; i++)
        fprintf(fp, "%s\t%llu\t%o\t%s\n", st.v[i].hash, st.v[i].size,
                st.v[i].mode, st.v[i].rel);
    if (fclose(fp) != 0) {
        cs_error(ctx, "failed writing manifest %s", st.manifest);
        free(st.v);
        return CS_EXIT_ERROR;
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "file");
        cs_json_str(ctx, "command", "integrity");
        cs_json_str(ctx, "action", "create");
        cs_json_str(ctx, "root", root);
        cs_json_str(ctx, "manifest", st.manifest);
        cs_json_int(ctx, "entries", (long long)st.n);
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Integrity manifest created");
        cs_kv(ctx, "Root", "%s", root);
        cs_kv(ctx, "Manifest", "%s", st.manifest);
        cs_kv(ctx, "Entries", "%zu", st.n);
        cs_info(ctx, "Keep the manifest on read-only media or a separate host "
                     "for tamper evidence");
    }
    free(st.v);
    return CS_EXIT_OK;
}

static int verify_manifest(cs_ctx *ctx, const cs_opts *opt, const char *root,
                           const char *manifest)
{
    char *data = cs_read_file(manifest, 64u << 20, NULL);
    if (!data) {
        cs_error(ctx, "cannot read manifest %s", manifest);
        cs_info(ctx, "Create one first with: cybersift file integrity %s "
                     "--create", root);
        return CS_EXIT_ERROR;
    }
    istate baseline;
    memset(&baseline, 0, sizeof baseline);
    baseline.root = root;
    cs_strlcpy(baseline.manifest, manifest, sizeof baseline.manifest);
    char *save = NULL;
    for (char *line = strtok_r(data, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (line[0] == '#' || line[0] == '\0')
            continue;
        char *fields[4] = {0};
        int nf = 0;
        char *fsave = NULL;
        for (char *tok = strtok_r(line, "\t", &fsave); tok && nf < 4;
             tok = strtok_r(NULL, "\t", &fsave))
            fields[nf++] = tok;
        if (nf < 4)
            continue;
        ientry e;
        memset(&e, 0, sizeof e);
        cs_strlcpy(e.hash, fields[0], sizeof e.hash);
        e.size = strtoull(fields[1], NULL, 10);
        e.mode = (unsigned int)strtoul(fields[2], NULL, 8);
        cs_strlcpy(e.rel, fields[3], sizeof e.rel);
        ientry_add(&baseline, &e);
    }
    free(data);
    qsort(baseline.v, baseline.n, sizeof *baseline.v, cmp_entry);

    istate current;
    memset(&current, 0, sizeof current);
    current.root = root;
    cs_strlcpy(current.manifest, manifest, sizeof current.manifest);
    struct stat sb;
    if (stat(root, &sb) != 0) {
        cs_error(ctx, "cannot stat %s", root);
        free(baseline.v);
        return CS_EXIT_ERROR;
    }
    int maxdepth = opt->depth >= 0 ? opt->depth : 12;
    cs_walk(root, maxdepth, collect_cb, &current);
    qsort(current.v, current.n, sizeof *current.v, cmp_entry);

    cs_findings findings;
    cs_findings_init(&findings);
    size_t modified = 0, missing = 0, added = 0;
    bool *seen = calloc(current.n ? current.n : 1, sizeof(bool));

    for (size_t i = 0; i < current.n; i++) {
        const ientry *cur = &current.v[i];
        const ientry *base = find_entry(&baseline, cur->rel);
        if (!base) {
            added++;
            if (added <= 50)
                cs_findings_add(&findings, CS_SEV_INFO, "New file since baseline",
                                cur->rel,
                                "Confirm this file is expected; rebuild the "
                                "baseline afterwards.", NULL);
            continue;
        }
        for (size_t k = 0; k < baseline.n; k++)
            if (!strcmp(baseline.v[k].rel, cur->rel))
                seen[k] = true;
        if (strcmp(base->hash, cur->hash) != 0 || base->size != cur->size) {
            modified++;
            if (modified <= 50) {
                char detail[1200];
                snprintf(detail, sizeof detail,
                         "%.400s\nbaseline %s (%llu bytes)\ncurrent  %s "
                         "(%llu bytes)",
                         cur->rel, base->hash, base->size, cur->hash, cur->size);
                cs_findings_add(&findings, CS_SEV_HIGH, "File modified", detail,
                                "Investigate the change; restore a trusted copy "
                                "if it was not authorized.", NULL);
            }
        }
    }
    for (size_t i = 0; i < baseline.n; i++) {
        if (seen[i])
            continue;
        missing++;
        if (missing <= 50)
            cs_findings_add(&findings, CS_SEV_MEDIUM, "File missing", baseline.v[i].rel,
                            "Confirm whether removal was authorized; malware "
                            "often deletes security tooling and logs.", NULL);
    }
    free(seen);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "file");
        cs_json_str(ctx, "command", "integrity");
        cs_json_str(ctx, "action", "verify");
        cs_json_str(ctx, "root", root);
        cs_json_str(ctx, "manifest", manifest);
        cs_json_int(ctx, "baseline_entries", (long long)baseline.n);
        cs_json_int(ctx, "current_entries", (long long)current.n);
        cs_json_int(ctx, "modified", (long long)modified);
        cs_json_int(ctx, "missing", (long long)missing);
        cs_json_int(ctx, "added", (long long)added);
        cs_json_bool(ctx, "unchanged", modified == 0 && missing == 0 && added == 0);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Integrity verification: %s", root);
        cs_kv(ctx, "Manifest", "%s", manifest);
        cs_kv(ctx, "Baseline entries", "%zu", baseline.n);
        cs_kv(ctx, "Current entries", "%zu", current.n);
        cs_kv(ctx, "Modified", "%zu", modified);
        cs_kv(ctx, "Missing", "%zu", missing);
        cs_kv(ctx, "Added", "%zu", added);
        if (modified == 0 && missing == 0 && added == 0)
            cs_ok(ctx, "All files match the baseline");
        cs_findings_print(ctx, &findings, "Integrity changes");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    free(baseline.v);
    free(current.v);
    return CS_EXIT_OK;
}

int cs_cmd_file_integrity(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift file integrity PATH [--manifest FILE] "
                      "[--create]");
        return CS_EXIT_USAGE;
    }
    const char *root = pos[0];
    if (opt->create)
        return create_manifest(ctx, opt, root);

    char manifest[PATH_MAX];
    if (opt->manifest) {
        cs_strlcpy(manifest, opt->manifest, sizeof manifest);
    } else {
        struct stat sb;
        if (stat(root, &sb) != 0) {
            cs_error(ctx, "cannot stat %s", root);
            return CS_EXIT_ERROR;
        }
        if (!default_manifest_path(root, &sb, manifest, sizeof manifest)) {
            cs_error(ctx, "manifest path too long");
            return CS_EXIT_ERROR;
        }
    }
    if (!cs_file_exists(manifest)) {
        cs_error(ctx, "manifest not found: %s", manifest);
        cs_info(ctx, "Create one with: cybersift file integrity %s --create",
                root);
        return CS_EXIT_ERROR;
    }
    return verify_manifest(ctx, opt, root, manifest);
}
