/* CyberSift - secure password generation. SPDX-License-Identifier: MIT */
#include "modules/password.h"
#include "utils.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

static const char *const SET_LOWER = "abcdefghijklmnopqrstuvwxyz";
static const char *const SET_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char *const SET_DIGIT = "0123456789";
static const char *const SET_SYMBOL = "!@#$%^&*()-_=+[]{};:,.<>?/|~";

static const char AMBIGUOUS[] = "0Oo1lI|`'\"5S2Z";

static bool ambiguous(char c)
{
    return strchr(AMBIGUOUS, c) != NULL;
}

/* Build the allowed pool of characters for one class. */
static size_t build_pool(const char *set, char *pool, size_t pool_len,
                         bool include_ambiguous)
{
    size_t n = 0;
    for (const char *p = set; *p && n + 1 < pool_len; p++) {
        if (!include_ambiguous && ambiguous(*p))
            continue;
        pool[n++] = *p;
    }
    pool[n] = '\0';
    return n;
}

static char pick(const char *pool, size_t n, cs_ctx *ctx, bool *ok)
{
    if (n == 0) {
        *ok = false;
        return '?';
    }
    unsigned char bytes[8];
    if (cs_random_bytes(bytes, sizeof bytes) != 0) {
        *ok = false;
        (void)ctx;
        return '?';
    }
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof bytes; i++)
        v = (v << 8) | bytes[i];
    return pool[v % n];
}

int cs_cmd_password_generate(cs_ctx *ctx, const cs_opts *opt, int npos,
                             char **pos)
{
    (void)npos;
    (void)pos;
    int length = opt->length > 0 ? opt->length : 20;
    int count = opt->count > 0 ? opt->count : 1;
    if (length < 8) {
        cs_error(ctx, "password length must be at least 8");
        return CS_EXIT_USAGE;
    }
    if (length > 4096) {
        cs_error(ctx, "password length too large (maximum 4096)");
        return CS_EXIT_USAGE;
    }
    bool include_ambiguous = opt->all;

    char lower[128], upper[128], digits[128], symbols[128], pool[512];
    size_t nlower = build_pool(SET_LOWER, lower, sizeof lower, include_ambiguous);
    size_t nupper = build_pool(SET_UPPER, upper, sizeof upper, include_ambiguous);
    size_t ndigits = build_pool(SET_DIGIT, digits, sizeof digits,
                                include_ambiguous);
    size_t nsymbols = build_pool(SET_SYMBOL, symbols, sizeof symbols, true);
    snprintf(pool, sizeof pool, "%s%s%s%s", lower, upper, digits, symbols);
    size_t npool = strlen(pool);
    if (npool == 0) {
        cs_error(ctx, "no characters available for generation");
        return CS_EXIT_ERROR;
    }
    double entropy_per = log2((double)npool);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "password");
        cs_json_str(ctx, "command", "generate");
        cs_json_int(ctx, "length", length);
        cs_json_int(ctx, "alphabet_size", (long long)npool);
        cs_json_num(ctx, "entropy_bits_per_password",
                    entropy_per * (double)length);
        cs_json_arr_begin(ctx, "passwords");
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Secure password generation");
        cs_kv(ctx, "Length", "%d", length);
        cs_kv(ctx, "Alphabet", "%zu characters", npool);
        cs_kv(ctx, "Entropy", "%.1f bits each",
              entropy_per * (double)length);
        cs_line(ctx);
    }

    bool ok = true;
    for (int k = 0; k < count && ok; k++) {
        char *pw = malloc((size_t)length + 1);
        if (!pw) {
            cs_error(ctx, "out of memory");
            return CS_EXIT_ERROR;
        }
        /* Guarantee at least one character from every class. */
        pw[0] = pick(lower, nlower, ctx, &ok);
        pw[1] = pick(upper, nupper, ctx, &ok);
        pw[2] = pick(digits, ndigits, ctx, &ok);
        pw[3] = pick(symbols, nsymbols, ctx, &ok);
        for (int i = 4; i < length; i++)
            pw[i] = pick(pool, npool, ctx, &ok);
        if (!ok) {
            free(pw);
            break;
        }
        /* Fisher-Yates shuffle with the system CSPRNG. */
        for (int i = length - 1; i > 0; i--) {
            int j = (int)(cs_random_double() * (double)(i + 1));
            if (j < 0)
                j = 0;
            if (j > i)
                j = i;
            char tmp = pw[i];
            pw[i] = pw[j];
            pw[j] = tmp;
        }
        pw[length] = '\0';
        if (ctx->json) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "password", pw);
            cs_json_num(ctx, "entropy_bits", entropy_per * (double)length);
            cs_json_obj_end(ctx);
        } else {
            cs_print(ctx, "  %s%s%s\n", cs_color(ctx, CS_C_GREEN), pw,
                     cs_color(ctx, CS_C_RESET));
        }
        memset(pw, 0, (size_t)length);
        free(pw);
    }
    if (!ok) {
        cs_error(ctx, "secure random number generation failed");
        return CS_EXIT_ERROR;
    }
    if (ctx->json) {
        cs_json_arr_end(ctx);
        cs_json_root_end(ctx);
        return CS_EXIT_OK;
    }
    cs_line(ctx);
    if (entropy_per * length < 60.0)
        cs_warn(ctx, "Consider a longer password: at least 80 bits of entropy "
                     "is recommended for sensitive accounts");
    cs_info(ctx, "Generated with getrandom(); store the value in a password "
                 "manager");
    return CS_EXIT_OK;
}
