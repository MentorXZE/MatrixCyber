/* CyberSift - string helpers. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

char *cs_strdup(const char *s)
{
    if (!s)
        return NULL;
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

char *cs_strndup(const char *s, size_t n)
{
    if (!s)
        return NULL;
    size_t len = strnlen(s, n);
    char *p = malloc(len + 1);
    if (!p)
        return NULL;
    memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

void cs_trim(char *s)
{
    if (!s)
        return;
    char *p = s;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1]))
        s[--len] = '\0';
}

bool cs_starts_with(const char *s, const char *prefix)
{
    if (!s || !prefix)
        return false;
    size_t n = strlen(prefix);
    return strncmp(s, prefix, n) == 0;
}

bool cs_ends_with(const char *s, const char *suffix)
{
    if (!s || !suffix)
        return false;
    size_t ls = strlen(s), lf = strlen(suffix);
    return lf <= ls && strcmp(s + ls - lf, suffix) == 0;
}

int cs_strcasecmp(const char *a, const char *b)
{
    if (!a || !b)
        return a ? 1 : (b ? -1 : 0);
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb)
            return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

bool cs_contains_ci(const char *haystack, const char *needle)
{
    if (!haystack || !needle || !*needle)
        return false;
    size_t nl = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl)
            return true;
    }
    return false;
}

void cs_strlower(char *s)
{
    if (!s)
        return;
    for (; *s; s++)
        *s = (char)tolower((unsigned char)*s);
}

void cs_strupper(char *s)
{
    if (!s)
        return;
    for (; *s; s++)
        *s = (char)toupper((unsigned char)*s);
}

bool cs_parse_int(const char *s, long *out)
{
    if (!s || !*s)
        return false;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s)
        return false;
    while (*end && isspace((unsigned char)*end))
        end++;
    if (*end != '\0')
        return false;
    *out = v;
    return true;
}

bool cs_parse_double(const char *s, double *out)
{
    if (!s || !*s)
        return false;
    errno = 0;
    char *end = NULL;
    double v = strtod(s, &end);
    if (errno != 0 || end == s || *end != '\0' || !isfinite(v))
        return false;
    *out = v;
    return true;
}

void cs_human_bytes(unsigned long long bytes, char *buf, size_t len)
{
    static const char *unit[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
    double v = (double)bytes;
    size_t u = 0;
    while (v >= 1024.0 && u < 5) {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
        snprintf(buf, len, "%llu %s", bytes, unit[u]);
    else
        snprintf(buf, len, "%.1f %s", v, unit[u]);
}

const char *cs_basename(const char *path)
{
    if (!path)
        return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

void cs_mask_secret(const char *secret, char *out, size_t len)
{
    size_t n = secret ? strlen(secret) : 0;
    if (n == 0) {
        snprintf(out, len, "(empty)");
        return;
    }
    char head[3] = {0, 0, 0};
    head[0] = secret[0];
    if (n > 1)
        head[1] = secret[1];
    snprintf(out, len, "%s*** (%zu chars)", head, n);
}

size_t cs_strlcpy(char *dst, const char *src, size_t size)
{
    size_t srclen = src ? strlen(src) : 0;
    if (size == 0)
        return srclen;
    size_t copy = srclen < size - 1 ? srclen : size - 1;
    if (srclen > 0)
        memcpy(dst, src, copy);
    dst[copy] = '\0';
    return srclen;
}
