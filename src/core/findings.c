/* CyberSift - findings collection, sorting and reporting. SPDX-License-Identifier: MIT */
#include "cybersift.h"

#include "utils.h"

#include <stdlib.h>
#include <string.h>

void cs_findings_init(cs_findings *f)
{
    memset(f, 0, sizeof *f);
}

void cs_findings_free(cs_findings *f)
{
    if (!f)
        return;
    for (size_t i = 0; i < f->n; i++) {
        free(f->v[i].title);
        free(f->v[i].detail);
        free(f->v[i].remediation);
        free(f->v[i].ref);
    }
    free(f->v);
    f->v = NULL;
    f->n = 0;
    f->cap = 0;
}

void cs_findings_add(cs_findings *f, cs_severity sev, const char *title,
                     const char *detail, const char *remediation,
                     const char *ref)
{
    if (f->n == f->cap) {
        size_t ncap = f->cap ? f->cap * 2 : 8;
        cs_finding *nv = realloc(f->v, ncap * sizeof *nv);
        if (!nv)
            return;
        f->v = nv;
        f->cap = ncap;
    }
    cs_finding *item = &f->v[f->n];
    memset(item, 0, sizeof *item);
    item->sev = sev;
    item->title = cs_strdup(title ? title : "untitled");
    item->detail = cs_strdup(detail);
    item->remediation = cs_strdup(remediation);
    item->ref = cs_strdup(ref);
    f->n++;
}

size_t cs_findings_count_at_least(const cs_findings *f, cs_severity sev)
{
    size_t n = 0;
    for (size_t i = 0; i < f->n; i++)
        if (f->v[i].sev >= sev)
            n++;
    return n;
}

static int cmp_finding(const void *pa, const void *pb)
{
    const cs_finding *a = pa, *b = pb;
    if (a->sev != b->sev)
        return (int)b->sev - (int)a->sev;
    return strcmp(a->title ? a->title : "", b->title ? b->title : "");
}

void cs_findings_sort(cs_findings *f)
{
    if (f->n > 1)
        qsort(f->v, f->n, sizeof *f->v, cmp_finding);
}

static void print_indented(cs_ctx *ctx, const char *text, int indent)
{
    if (!text)
        return;
    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        cs_print(ctx, "%*s%.*s\n", indent, "", (int)len, p);
        if (!nl)
            break;
        p = nl + 1;
    }
}

void cs_findings_print(cs_ctx *ctx, const cs_findings *f, const char *heading)
{
    if (ctx->json) {
        cs_findings_json(ctx, f, "findings");
        return;
    }
    if (heading)
        cs_section(ctx, "%s", heading);
    if (f->n == 0) {
        cs_ok(ctx, "No findings.");
        return;
    }
    cs_findings_sort((cs_findings *)f);
    for (size_t i = 0; i < f->n; i++) {
        const cs_finding *x = &f->v[i];
        cs_print(ctx, "\n  ");
        cs_sev_tag(ctx, x->sev);
        cs_print(ctx, " %s%s%s\n", cs_color(ctx, CS_C_BOLD), x->title,
                 cs_color(ctx, CS_C_RESET));
        if (x->detail) {
            cs_print(ctx, "  %s", cs_color(ctx, CS_C_DIM));
            print_indented(ctx, x->detail, 9);
            cs_color_reset(ctx);
        }
        if (x->remediation) {
            cs_print(ctx, "           %sremediation:%s ", cs_color(ctx, CS_C_GREEN),
                     cs_color(ctx, CS_C_RESET));
            print_indented(ctx, x->remediation, 9);
        }
        if (x->ref)
            cs_print(ctx, "           ref: %s\n", x->ref);
    }
    cs_print(ctx, "\n");
}

void cs_findings_json(cs_ctx *ctx, const cs_findings *f, const char *key)
{
    cs_findings_sort((cs_findings *)f);
    cs_json_arr_begin(ctx, key);
    for (size_t i = 0; i < f->n; i++) {
        const cs_finding *x = &f->v[i];
        cs_json_obj_begin(ctx, NULL);
        cs_json_str(ctx, "severity", cs_severity_name(x->sev));
        cs_json_int(ctx, "severity_rank", (long long)x->sev);
        cs_json_str(ctx, "title", x->title);
        if (x->detail)
            cs_json_str(ctx, "detail", x->detail);
        if (x->remediation)
            cs_json_str(ctx, "remediation", x->remediation);
        if (x->ref)
            cs_json_str(ctx, "reference", x->ref);
        cs_json_obj_end(ctx);
    }
    cs_json_arr_end(ctx);
}

void cs_findings_summary(cs_ctx *ctx, const cs_findings *f)
{
    size_t counts[5] = {0};
    for (size_t i = 0; i < f->n; i++)
        if (f->v[i].sev <= CS_SEV_CRITICAL)
            counts[f->v[i].sev]++;
    if (ctx->json)
        return;
    cs_print(ctx, "  %sSummary:%s %zu critical, %zu high, %zu medium, "
                  "%zu low, %zu info\n",
             cs_color(ctx, CS_C_BOLD), cs_color(ctx, CS_C_RESET), counts[4],
             counts[3], counts[2], counts[1], counts[0]);
    if (f->n == 0)
        cs_ok(ctx, "No issues detected.");
}

void cs_findings_summary_json(cs_ctx *ctx, const cs_findings *f,
                              const char *key)
{
    size_t counts[5] = {0};
    for (size_t i = 0; i < f->n; i++)
        if (f->v[i].sev <= CS_SEV_CRITICAL)
            counts[f->v[i].sev]++;
    cs_json_obj_begin(ctx, key);
    cs_json_int(ctx, "total", (long long)f->n);
    cs_json_int(ctx, "critical", (long long)counts[4]);
    cs_json_int(ctx, "high", (long long)counts[3]);
    cs_json_int(ctx, "medium", (long long)counts[2]);
    cs_json_int(ctx, "low", (long long)counts[1]);
    cs_json_int(ctx, "info", (long long)counts[0]);
    cs_json_obj_end(ctx);
}
