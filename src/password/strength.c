/* CyberSift - password strength analysis. SPDX-License-Identifier: MIT */
#include "modules/password.h"
#include "utils.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static const char *const COMMON[] = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123",
    "football", "monkey", "letmein", "696969", "shadow", "master", "666666",
    "qwertyuiop", "123321", "mustang", "1234567890", "michael", "654321",
    "pussy", "superman", "1qaz2wsx", "7777777", "fuckyou", "121212", "000000",
    "qazwsx", "123qwe", "killer", "trustno1", "jordan", "jennifer", "zxcvbnm",
    "asdfgh", "hunter", "buster", "soccer", "harley", "batman", "andrew",
    "tigger", "sunshine", "iloveyou", "fuckme", "2000", "charlie", "robert",
    "thomas", "hockey", "ranger", "daniel", "starwars", "klaster", "112233",
    "george", "asshole", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcvbn", "555555", "11111111", "131313", "freedom", "777777", "pass",
    "fuck", "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua",
    "cheese", "amanda", "summer", "love", "ashley", "nicole", "chelsea",
    "biteme", "matthew", "access", "yankees", "987654321", "dallas", "austin",
    "thunder", "taylor", "matrix", "welcome", "admin", "login", "passw0rd",
    "p@ssw0rd", "root", "toor", "changeme", "secret", "letmein123", "qwerty123",
    "password1", "password123", "abc12345", "iloveyou1", "zaq12wsx", "qwe123",
    "administrator", "guest", "default", "temp", "test", "demo", "sample",
    NULL};

static bool in_dictionary(const char *lower)
{
    for (size_t i = 0; COMMON[i]; i++)
        if (!strcmp(lower, COMMON[i]))
            return true;
    return false;
}

static void deleet(const char *in, char *out, size_t len)
{
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < len; i++) {
        char c = (char)tolower((unsigned char)in[i]);
        switch (c) {
        case '@': c = 'a'; break;
        case '0': c = 'o'; break;
        case '1': c = 'l'; break;
        case '3': c = 'e'; break;
        case '4': c = 'a'; break;
        case '5': c = 's'; break;
        case '7': c = 't'; break;
        case '$': c = 's'; break;
        case '!': c = 'i'; break;
        default: break;
        }
        out[j++] = c;
    }
    out[j] = '\0';
}

static void add_pattern(cs_pw_result *out, const char *p)
{
    out->pattern_hit = true;
    size_t used = strlen(out->patterns);
    if (used >= sizeof out->patterns - 2)
        return;
    snprintf(out->patterns + used, sizeof out->patterns - used, "%s%s",
             used ? ", " : "", p);
}

static bool is_keyboard_walk(const char *lower)
{
    static const char *const walks[] = {"qwerty", "qwertz", "azerty",
                                        "asdfgh", "zxcvbn", "123456", "654321",
                                        "abcdef", "qazwsx", "1qaz2wsx", NULL};
    for (size_t i = 0; walks[i]; i++)
        if (strstr(lower, walks[i]))
            return true;
    return false;
}

static bool has_year(const char *s)
{
    for (size_t i = 0; s[i] && s[i + 3]; i++) {
        if (!isdigit((unsigned char)s[i]) ||
            !isdigit((unsigned char)s[i + 1]) ||
            !isdigit((unsigned char)s[i + 2]) ||
            !isdigit((unsigned char)s[i + 3]))
            continue;
        int year = (s[i] - '0') * 1000 + (s[i + 1] - '0') * 100 +
                   (s[i + 2] - '0') * 10 + (s[i + 3] - '0');
        if (year >= 1900 && year <= 2099)
            return true;
    }
    return false;
}

static bool has_repeat_run(const char *s)
{
    int run = 1;
    for (size_t i = 1; s[i]; i++) {
        if (s[i] == s[i - 1]) {
            if (++run >= 3)
                return true;
        } else {
            run = 1;
        }
    }
    return false;
}

static bool has_ascending_run(const char *s)
{
    int run = 1;
    for (size_t i = 1; s[i]; i++) {
        if (s[i] == s[i - 1] + 1) {
            if (++run >= 4)
                return true;
        } else {
            run = 1;
        }
    }
    return false;
}

const char *cs_password_rating(int score)
{
    if (score < 20)
        return "Very Weak";
    if (score < 40)
        return "Weak";
    if (score < 60)
        return "Moderate";
    if (score < 80)
        return "Strong";
    return "Very Strong";
}

void cs_password_human_time(double seconds, char *buf, size_t len)
{
    if (seconds < 1) {
        snprintf(buf, len, "less than a second");
    } else if (seconds < 60) {
        snprintf(buf, len, "%.0f seconds", seconds);
    } else if (seconds < 3600) {
        snprintf(buf, len, "%.0f minutes", seconds / 60);
    } else if (seconds < 86400) {
        snprintf(buf, len, "%.0f hours", seconds / 3600);
    } else if (seconds < 31557600.0) {
        snprintf(buf, len, "%.0f days", seconds / 86400);
    } else if (seconds < 31557600.0 * 1000) {
        snprintf(buf, len, "%.0f years", seconds / 31557600.0);
    } else {
        snprintf(buf, len, "more than a thousand years");
    }
}

void cs_password_analyze(const char *pw, const char *username, cs_pw_result *out)
{
    memset(out, 0, sizeof *out);
    if (!pw)
        return;
    size_t len = strlen(pw);
    out->length = len;
    bool lower = false, upper = false, digit = false, symbol = false,
         space = false, other = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pw[i];
        if (islower(c))
            lower = true;
        else if (isupper(c))
            upper = true;
        else if (isdigit(c))
            digit = true;
        else if (c == ' ')
            space = true;
        else if (c > 0x20 && c < 0x7f)
            symbol = true;
        else
            other = true;
    }
    int classes = 0;
    double charset = 0;
    if (lower) {
        classes++;
        charset += 26;
    }
    if (upper) {
        classes++;
        charset += 26;
    }
    if (digit) {
        classes++;
        charset += 10;
    }
    if (symbol) {
        classes++;
        charset += 33;
    }
    if (space) {
        classes++;
        charset += 1;
    }
    if (other) {
        classes++;
        charset += 100;
    }
    out->classes = classes;
    out->entropy_bits = (len > 0 && charset > 1) ? (double)len * log2(charset) : 0;

    char lowered[1024];
    cs_strlcpy(lowered, pw, sizeof lowered);
    cs_strlower(lowered);

    if (in_dictionary(lowered)) {
        out->dictionary_hit = true;
        add_pattern(out, "common dictionary password");
    } else {
        char norm[1024];
        deleet(pw, norm, sizeof norm);
        if (strcmp(norm, lowered) != 0 && in_dictionary(norm)) {
            out->leet_hit = true;
            out->dictionary_hit = true;
            add_pattern(out, "dictionary word with leetspeak substitution");
        }
    }

    if (len > 0 && len < 8)
        add_pattern(out, "short password");
    if (digit && !lower && !upper && !symbol)
        add_pattern(out, "digits only");
    if (has_repeat_run(pw))
        add_pattern(out, "repeated characters");
    if (has_ascending_run(lowered))
        add_pattern(out, "ascending sequence");
    if (is_keyboard_walk(lowered))
        add_pattern(out, "keyboard walk");
    if (has_year(lowered))
        add_pattern(out, "contains a year");

    static const char *const suffixes[] = {"123", "1234", "12345", "!",
                                           "!!", "2024", "2025", "2026", NULL};
    for (size_t i = 0; suffixes[i]; i++) {
        if (cs_ends_with(lowered, suffixes[i])) {
            add_pattern(out, "predictable suffix");
            break;
        }
    }

    if (username && *username && strlen(username) >= 3 &&
        cs_contains_ci(lowered, username)) {
        out->username_hit = true;
        add_pattern(out, "contains the username");
    }

    int pattern_count = 0;
    for (const char *p = out->patterns; *p; p++)
        if (*p == ',')
            pattern_count++;
    if (out->patterns[0])
        pattern_count++;

    double effective = out->entropy_bits;
    if (out->dictionary_hit)
        effective *= 0.3;
    if (out->leet_hit)
        effective *= 0.85;
    effective -= 10.0 * pattern_count;
    if (out->username_hit)
        effective -= 10.0;
    if (len < 8)
        effective *= 0.6;
    if (effective < 0)
        effective = 0;

    int score = (int)(effective * 2.0);
    if (score > 100)
        score = 100;
    if (score < 0)
        score = 0;
    /* Recognised weaknesses dominate the raw entropy estimate. */
    if (out->dictionary_hit && score > 20)
        score = 20;
    else if (out->leet_hit && score > 35)
        score = 35;
    if (pattern_count >= 2 && score > 45)
        score = 45;
    else if (pattern_count == 1 && score > 70)
        score = 70;
    if (out->username_hit && score > 45)
        score = 45;
    out->score = score;

    double capped = effective > 80 ? 80 : effective;
    out->crack_seconds = pow(2.0, capped) / 1e10; /* 10^10 guesses/second */

    if (out->dictionary_hit)
        snprintf(out->recommendation, sizeof out->recommendation,
                 "This password appears in common password lists. Choose a "
                 "random passphrase of four or more unrelated words.");
    else if (out->length < 12)
        snprintf(out->recommendation, sizeof out->recommendation,
                 "Use at least 12-16 characters with a random mix of upper, "
                 "lower, digits and symbols, or a long passphrase.");
    else if (out->classes < 3)
        snprintf(out->recommendation, sizeof out->recommendation,
                 "Increase character diversity or, preferably, password "
                 "length; length dominates strength.");
    else
        snprintf(out->recommendation, sizeof out->recommendation,
                 "Strong length and diversity. Store it in a password manager "
                 "and never reuse it across services.");
}

static char *read_secret(int use_stdin)
{
    char buf[1024];
    if (use_stdin) {
        if (!fgets(buf, sizeof buf, stdin))
            return NULL;
    } else {
        if (!isatty(STDIN_FILENO))
            return NULL;
        struct termios old, noecho;
        if (tcgetattr(STDIN_FILENO, &old) != 0)
            return NULL;
        noecho = old;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        fputs("Password: ", stdout);
        fflush(stdout);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
        char *got = fgets(buf, sizeof buf, stdin);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stdout);
        if (!got)
            return NULL;
    }
    cs_trim(buf);
    return cs_strdup(buf);
}

static void emit_result(cs_ctx *ctx, const cs_pw_result *r)
{
    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "password");
        cs_json_str(ctx, "command", "audit");
        cs_json_int(ctx, "length", (long long)r->length);
        cs_json_int(ctx, "character_classes", r->classes);
        cs_json_num(ctx, "entropy_bits", r->entropy_bits);
        cs_json_int(ctx, "score", r->score);
        cs_json_str(ctx, "rating", cs_password_rating(r->score));
        cs_json_bool(ctx, "dictionary_match", r->dictionary_hit);
        cs_json_bool(ctx, "leetspeak", r->leet_hit);
        cs_json_bool(ctx, "username_match", r->username_hit);
        cs_json_str(ctx, "patterns", r->patterns[0] ? r->patterns : NULL);
        cs_json_num(ctx, "estimated_crack_seconds", r->crack_seconds);
        cs_json_str(ctx, "recommendation", r->recommendation);
        cs_json_root_end(ctx);
        return;
    }
    char tbuf[128];
    cs_password_human_time(r->crack_seconds, tbuf, sizeof tbuf);
    cs_banner(ctx);
    cs_section(ctx, "Password analysis");
    cs_kv(ctx, "Length", "%zu", r->length);
    cs_kv(ctx, "Character classes", "%d", r->classes);
    cs_kv(ctx, "Entropy", "%.1f bits", r->entropy_bits);
    cs_kv(ctx, "Score", "%d/100 (%s)", r->score,
          cs_password_rating(r->score));
    cs_kv(ctx, "Dictionary match", "%s", r->dictionary_hit ? "yes" : "no");
    if (r->leet_hit)
        cs_kv(ctx, "Leetspeak variant", "yes");
    if (r->username_hit)
        cs_kv(ctx, "Username included", "yes");
    if (r->patterns[0])
        cs_kv(ctx, "Weak patterns", "%s", r->patterns);
    cs_kv(ctx, "Estimated crack time", "%s (10^10 guesses/sec)", tbuf);
    cs_print(ctx, "\n  %sRecommendation:%s %s\n", cs_color(ctx, CS_C_GREEN),
             cs_color(ctx, CS_C_RESET), r->recommendation);
    if (r->score < 40)
        cs_warn(ctx, "This password would not resist an offline attack");
}

static int audit_wordlist(cs_ctx *ctx, const char *path)
{
    char *data = cs_read_file(path, 64u << 20, NULL);
    if (!data) {
        cs_error(ctx, "cannot read wordlist: %s", path);
        return CS_EXIT_ERROR;
    }
    size_t total = 0, weak = 0, strong = 0;
    double score_sum = 0;
    char *save = NULL;
    size_t line_no = 0;
    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "password");
        cs_json_str(ctx, "command", "audit");
        cs_json_str(ctx, "file", path);
        cs_json_arr_begin(ctx, "entries");
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Wordlist audit: %s", path);
    }
    for (char *line = strtok_r(data, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        cs_trim(line);
        line_no++;
        if (!line[0])
            continue;
        cs_pw_result r;
        cs_password_analyze(line, NULL, &r);
        total++;
        score_sum += r.score;
        if (r.score < 40)
            weak++;
        else if (r.score >= 60)
            strong++;
        if (ctx->json && total <= 500) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_int(ctx, "line", (long long)line_no);
            cs_json_int(ctx, "length", (long long)r.length);
            cs_json_int(ctx, "score", r.score);
            cs_json_str(ctx, "rating", cs_password_rating(r.score));
            cs_json_str(ctx, "patterns", r.patterns[0] ? r.patterns : NULL);
            cs_json_obj_end(ctx);
        } else if (!ctx->json && r.score < 40 && weak <= 25) {
            cs_print(ctx, "  line %-5zu score %-3d %-11s %s\n", line_no,
                     r.score, cs_password_rating(r.score),
                     r.patterns[0] ? r.patterns : "low entropy");
        }
    }
    free(data);
    double avg = total ? score_sum / (double)total : 0;
    if (ctx->json) {
        cs_json_arr_end(ctx);
        cs_json_int(ctx, "entries", (long long)total);
        cs_json_int(ctx, "weak", (long long)weak);
        cs_json_int(ctx, "strong", (long long)strong);
        cs_json_num(ctx, "average_score", avg);
        cs_json_root_end(ctx);
        return CS_EXIT_OK;
    }
    cs_line(ctx);
    cs_kv(ctx, "Passwords analyzed", "%zu", total);
    cs_kv(ctx, "Weak (<40)", "%zu", weak);
    cs_kv(ctx, "Strong (>=60)", "%zu", strong);
    cs_kv(ctx, "Average score", "%.1f/100", avg);
    if (weak == 0)
        cs_ok(ctx, "No weak passwords detected in this wordlist");
    else
        cs_warn(ctx, "%zu weak password(s); rotate them and enforce a stronger "
                     "policy", weak);
    cs_info(ctx, "Password values are never printed");
    return CS_EXIT_OK;
}

int cs_cmd_password_audit(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)npos;
    (void)pos;
    if (opt->file)
        return audit_wordlist(ctx, opt->file);

    char *secret = read_secret(opt->stdin_input);
    if (!secret) {
        cs_error(ctx, "no password supplied");
        cs_info(ctx, "Use 'cybersift password audit' in a terminal, "
                     "or '--stdin' to read one line from stdin");
        return CS_EXIT_USAGE;
    }
    cs_pw_result r;
    cs_password_analyze(secret, opt->username, &r);
    emit_result(ctx, &r);

    /* Best-effort scrub of the plaintext from process memory. */
    volatile char *p = secret;
    size_t len = strlen(secret);
    for (size_t i = 0; i < len; i++)
        p[i] = 0;
    free(secret);
    return CS_EXIT_OK;
}
