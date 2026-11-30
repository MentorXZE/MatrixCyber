/* CyberSift - output, color and JSON emission. SPDX-License-Identifier: MIT */
#include "cybersift.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

const char *cs_severity_name(cs_severity sev)
{
    static const char *names[] = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"};
    if (sev < CS_SEV_INFO || sev > CS_SEV_CRITICAL)
        return "INFO";
    return names[sev];
}

const char *cs_severity_color(cs_severity sev)
{
    switch (sev) {
    case CS_SEV_CRITICAL:
        return CS_C_RED;
    case CS_SEV_HIGH:
        return CS_C_ORANGE;
    case CS_SEV_MEDIUM:
        return CS_C_YELLOW;
    case CS_SEV_LOW:
        return CS_C_BLUE;
    default:
        return CS_C_DIM;
    }
}

const char *cs_color(cs_ctx *ctx, const char *code)
{
    return (ctx && ctx->color) ? code : "";
}

void cs_color_reset(cs_ctx *ctx)
{
    if (ctx && ctx->color)
        cs_print(ctx, "%s", CS_C_RESET);
}

void cs_ctx_init(cs_ctx *ctx, const cs_opts *opts)
{
    memset(ctx, 0, sizeof *ctx);
    ctx->out = stdout;
    ctx->json = opts->json;
    ctx->verbose = opts->verbose;
    ctx->assume_yes = opts->assume_yes;
    ctx->color = !opts->json && !opts->no_color && isatty(STDOUT_FILENO) &&
                 getenv("NO_COLOR") == NULL;
}

void cs_ctx_close(cs_ctx *ctx)
{
    if (!ctx)
        return;
    if (ctx->out)
        fflush(ctx->out);
    if (ctx->report) {
        fflush(ctx->report);
        fclose(ctx->report);
        ctx->report = NULL;
    }
}

static void outv(cs_ctx *ctx, const char *fmt, va_list ap)
{
    va_list copy;
    if (ctx->out) {
        va_copy(copy, ap);
        vfprintf(ctx->out, fmt, copy);
        va_end(copy);
    }
    if (ctx->report)
        vfprintf(ctx->report, fmt, ap);
}

void cs_print(cs_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    outv(ctx, fmt, ap);
    va_end(ap);
}

void cs_line(cs_ctx *ctx)
{
    if (ctx->json)
        return;
    cs_print(ctx, "\n");
}

void cs_section(cs_ctx *ctx, const char *fmt, ...)
{
    if (ctx->json)
        return;
    char title[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(title, sizeof title, fmt, ap);
    va_end(ap);
    cs_print(ctx, "\n%s== %s ==%s\n", cs_color(ctx, CS_C_CYAN), title,
             cs_color(ctx, CS_C_RESET));
}

void cs_kv(cs_ctx *ctx, const char *key, const char *fmt, ...)
{
    if (ctx->json)
        return;
    char value[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(value, sizeof value, fmt, ap);
    va_end(ap);
    cs_print(ctx, "  %s%-22s%s %s\n", cs_color(ctx, CS_C_BOLD), key,
             cs_color(ctx, CS_C_RESET), value);
}

void cs_bullet(cs_ctx *ctx, const char *fmt, ...)
{
    if (ctx->json)
        return;
    char value[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(value, sizeof value, fmt, ap);
    va_end(ap);
    cs_print(ctx, "  - %s\n", value);
}

static void prefixed(cs_ctx *ctx, FILE *stream, const char *color,
                     const char *tag, const char *fmt, va_list ap)
{
    char msg[4096];
    vsnprintf(msg, sizeof msg, fmt, ap);
    if (ctx->json) {
        if (stream == stderr)
            fprintf(stderr, "%s: %s\n", tag, msg);
        return;
    }
    if (stream == stderr) {
        if (ctx->color)
            fprintf(stderr, "%s%s%s %s\n", color, tag,
                    CS_C_RESET, msg);
        else
            fprintf(stderr, "%s %s\n", tag, msg);
        return;
    }
    cs_print(ctx, "%s%s%s %s\n", cs_color(ctx, color), tag,
             cs_color(ctx, CS_C_RESET), msg);
}

void cs_info(cs_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    prefixed(ctx, ctx->out, CS_C_GREEN, "[+]", fmt, ap);
    va_end(ap);
}

void cs_ok(cs_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    prefixed(ctx, ctx->out, CS_C_GREEN, "[OK]", fmt, ap);
    va_end(ap);
}

void cs_warn(cs_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    prefixed(ctx, ctx->out, CS_C_YELLOW, "[!]", fmt, ap);
    va_end(ap);
}

void cs_error(cs_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    prefixed(ctx, stderr, CS_C_RED, "[x]", fmt, ap);
    va_end(ap);
}

void cs_sev_tag(cs_ctx *ctx, cs_severity sev)
{
    if (ctx->json) {
        cs_print(ctx, "%s", cs_severity_name(sev));
        return;
    }
    cs_print(ctx, "%s[%-8s]%s", cs_color(ctx, cs_severity_color(sev)),
             cs_severity_name(sev), cs_color(ctx, CS_C_RESET));
}

/* ------------------------------------------------------------------ */
/* JSON emission                                                       */
/* ------------------------------------------------------------------ */

static void jemit(cs_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    outv(ctx, fmt, ap);
    va_end(ap);
}

static void jstring(cs_ctx *ctx, const char *s)
{
    jemit(ctx, "\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"': jemit(ctx, "\\\""); break;
            case '\\': jemit(ctx, "\\\\"); break;
            case '\b': jemit(ctx, "\\b"); break;
            case '\f': jemit(ctx, "\\f"); break;
            case '\n': jemit(ctx, "\\n"); break;
            case '\r': jemit(ctx, "\\r"); break;
            case '\t': jemit(ctx, "\\t"); break;
            default:
                if (*p < 0x20)
                    jemit(ctx, "\\u%04x", *p);
                else
                    jemit(ctx, "%c", *p);
            }
        }
    }
    jemit(ctx, "\"");
}

static void jsep(cs_ctx *ctx, const char *key)
{
    if (ctx->json_depth > 0) {
        if (!ctx->json_first[ctx->json_depth - 1])
            jemit(ctx, ",");
        ctx->json_first[ctx->json_depth - 1] = false;
    }
    if (key) {
        jstring(ctx, key);
        jemit(ctx, ":");
    }
}

static void jpush(cs_ctx *ctx, char bracket, const char *key)
{
    if (ctx->json_depth > 0)
        jsep(ctx, key);
    jemit(ctx, "%c", bracket);
    if (ctx->json_depth < CS_MAX_JSON_DEPTH)
        ctx->json_first[ctx->json_depth] = true;
    ctx->json_depth++;
}

static void jpop(cs_ctx *ctx, char bracket)
{
    if (ctx->json_depth > 0)
        ctx->json_depth--;
    jemit(ctx, "%c", bracket);
}

void cs_json_root_begin(cs_ctx *ctx)
{
    jpush(ctx, '{', NULL);
}

void cs_json_root_end(cs_ctx *ctx)
{
    jpop(ctx, '}');
    jemit(ctx, "\n");
}

void cs_json_obj_begin(cs_ctx *ctx, const char *key)
{
    jpush(ctx, '{', key);
}

void cs_json_obj_end(cs_ctx *ctx)
{
    jpop(ctx, '}');
}

void cs_json_arr_begin(cs_ctx *ctx, const char *key)
{
    jpush(ctx, '[', key);
}

void cs_json_arr_end(cs_ctx *ctx)
{
    jpop(ctx, ']');
}

void cs_json_str(cs_ctx *ctx, const char *key, const char *value)
{
    jsep(ctx, key);
    if (value)
        jstring(ctx, value);
    else
        jemit(ctx, "null");
}

void cs_json_int(cs_ctx *ctx, const char *key, long long value)
{
    jsep(ctx, key);
    jemit(ctx, "%lld", value);
}

void cs_json_num(cs_ctx *ctx, const char *key, double value)
{
    jsep(ctx, key);
    if (!isfinite(value))
        jemit(ctx, "null");
    else
        jemit(ctx, "%.10g", value);
}

void cs_json_bool(cs_ctx *ctx, const char *key, bool value)
{
    jsep(ctx, key);
    jemit(ctx, "%s", value ? "true" : "false");
}

void cs_json_null(cs_ctx *ctx, const char *key)
{
    jsep(ctx, key);
    jemit(ctx, "null");
}

/* ------------------------------------------------------------------ */
/* Misc                                                                */
/* ------------------------------------------------------------------ */

bool cs_is_root(void)
{
    return geteuid() == 0;
}

bool cs_confirm(cs_ctx *ctx, const char *question)
{
    if (ctx->assume_yes)
        return true;
    if (!isatty(STDIN_FILENO)) {
        cs_warn(ctx, "confirmation required but stdin is not a terminal; "
                     "re-run with --yes to proceed");
        return false;
    }
    cs_print(ctx, "%s[?]%s %s [y/N] ", cs_color(ctx, CS_C_YELLOW),
             cs_color(ctx, CS_C_RESET), question);
    fflush(stdout);
    char buf[32];
    if (!fgets(buf, sizeof buf, stdin))
        return false;
    return buf[0] == 'y' || buf[0] == 'Y';
}

void cs_banner(cs_ctx *ctx)
{
    if (ctx->json)
        return;
    cs_print(ctx, "%s%s%s %s%s%s\n", cs_color(ctx, CS_C_CYAN), CS_NAME,
             cs_color(ctx, CS_C_RESET), cs_color(ctx, CS_C_DIM), CS_TAGLINE,
             cs_color(ctx, CS_C_RESET));
}
