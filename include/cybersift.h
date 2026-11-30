/*
 * CyberSift - Advanced Linux Security Toolkit
 * Public core API: runtime context, options, output, findings.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef CYBERSIFT_H
#define CYBERSIFT_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define CS_NAME    "CyberSift"
#define CS_VERSION "1.0.0"
#define CS_TAGLINE "Advanced Linux Security Toolkit"

#define CS_EXIT_OK     0
#define CS_EXIT_USAGE  2
#define CS_EXIT_ERROR  3
#define CS_EXIT_DENIED 4

#define CS_MAX_JSON_DEPTH 32
#define CS_MAX_LINE       8192

/* ------------------------------------------------------------------ */
/* Severity                                                            */
/* ------------------------------------------------------------------ */

typedef enum {
    CS_SEV_INFO = 0,
    CS_SEV_LOW = 1,
    CS_SEV_MEDIUM = 2,
    CS_SEV_HIGH = 3,
    CS_SEV_CRITICAL = 4
} cs_severity;

const char *cs_severity_name(cs_severity sev);
const char *cs_severity_color(cs_severity sev);

/* ------------------------------------------------------------------ */
/* Runtime context and parsed options                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    bool json;
    bool color;
    bool verbose;
    bool assume_yes;
    FILE *out;
    FILE *report; /* optional tee stream (--report) */
    int json_depth;
    bool json_first[CS_MAX_JSON_DEPTH];
} cs_ctx;

typedef struct {
    const char *file;     /* --file */
    const char *report;   /* --report */
    const char *manifest; /* --manifest */
    const char *db;       /* --db */
    const char *ports;    /* --ports */
    const char *iface;    /* --iface */
    const char *username; /* --username */
    int timeout;          /* --timeout (seconds) */
    int depth;            /* --depth */
    int length;           /* --length */
    int count;            /* --count (0 = module default) */
    bool all;             /* --all */
    bool create;          /* --create */
    bool stdin_input;     /* --stdin */
    bool json;            /* --json */
    bool verbose;         /* --verbose */
    bool no_color;        /* --no-color */
    bool assume_yes;      /* --yes */
} cs_opts;

/* ------------------------------------------------------------------ */
/* Output primitives (core/output.c)                                   */
/* ------------------------------------------------------------------ */

void cs_ctx_init(cs_ctx *ctx, const cs_opts *opts);
void cs_ctx_close(cs_ctx *ctx);

void cs_print(cs_ctx *ctx, const char *fmt, ...);
void cs_line(cs_ctx *ctx);
void cs_section(cs_ctx *ctx, const char *fmt, ...);
void cs_kv(cs_ctx *ctx, const char *key, const char *fmt, ...);
void cs_info(cs_ctx *ctx, const char *fmt, ...);
void cs_ok(cs_ctx *ctx, const char *fmt, ...);
void cs_warn(cs_ctx *ctx, const char *fmt, ...);
void cs_error(cs_ctx *ctx, const char *fmt, ...);
void cs_bullet(cs_ctx *ctx, const char *fmt, ...);
void cs_sev_tag(cs_ctx *ctx, cs_severity sev);

void cs_json_root_begin(cs_ctx *ctx);
void cs_json_root_end(cs_ctx *ctx);
void cs_json_obj_begin(cs_ctx *ctx, const char *key);
void cs_json_obj_end(cs_ctx *ctx);
void cs_json_arr_begin(cs_ctx *ctx, const char *key);
void cs_json_arr_end(cs_ctx *ctx);
void cs_json_str(cs_ctx *ctx, const char *key, const char *value);
void cs_json_int(cs_ctx *ctx, const char *key, long long value);
void cs_json_num(cs_ctx *ctx, const char *key, double value);
void cs_json_bool(cs_ctx *ctx, const char *key, bool value);
void cs_json_null(cs_ctx *ctx, const char *key);

/* ------------------------------------------------------------------ */
/* Findings collection (core/findings.c)                               */
/* ------------------------------------------------------------------ */

typedef struct {
    cs_severity sev;
    char *title;
    char *detail;
    char *remediation;
    char *ref;
} cs_finding;

typedef struct {
    cs_finding *v;
    size_t n;
    size_t cap;
} cs_findings;

void cs_findings_init(cs_findings *f);
void cs_findings_free(cs_findings *f);
void cs_findings_add(cs_findings *f, cs_severity sev, const char *title,
                     const char *detail, const char *remediation,
                     const char *ref);
void cs_findings_sort(cs_findings *f);
void cs_findings_print(cs_ctx *ctx, const cs_findings *f, const char *heading);
void cs_findings_json(cs_ctx *ctx, const cs_findings *f, const char *key);
void cs_findings_summary(cs_ctx *ctx, const cs_findings *f);
void cs_findings_summary_json(cs_ctx *ctx, const cs_findings *f, const char *key);
size_t cs_findings_count_at_least(const cs_findings *f, cs_severity sev);

/* ------------------------------------------------------------------ */
/* Shared helpers                                                      */
/* ------------------------------------------------------------------ */

bool cs_confirm(cs_ctx *ctx, const char *question);
bool cs_is_root(void);
void cs_banner(cs_ctx *ctx);
const char *cs_color(cs_ctx *ctx, const char *code);
void cs_color_reset(cs_ctx *ctx);

#define CS_C_RESET "\x1b[0m"
#define CS_C_BOLD "\x1b[1m"
#define CS_C_DIM "\x1b[2m"
#define CS_C_RED "\x1b[1;31m"
#define CS_C_ORANGE "\x1b[1;33m"
#define CS_C_YELLOW "\x1b[33m"
#define CS_C_GREEN "\x1b[1;32m"
#define CS_C_BLUE "\x1b[1;34m"
#define CS_C_CYAN "\x1b[1;36m"
#define CS_C_MAGENTA "\x1b[35m"

#endif /* CYBERSIFT_H */
