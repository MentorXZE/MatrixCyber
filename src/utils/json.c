/* CyberSift - minimal JSON parser (read-only). SPDX-License-Identifier: MIT */
#include "utils.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *start;
    const char *p;
    const char *end;
    char *err;
    size_t errlen;
    int depth;
} jp;

static void jp_fail(jp *j, const char *msg)
{
    if (j->err && j->errlen && j->err[0] == '\0')
        snprintf(j->err, j->errlen, "%s at offset %ld", msg,
                 (long)(j->p - j->start));
}

static void skip_ws(jp *j)
{
    while (j->p < j->end &&
           (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r'))
        j->p++;
}

static cs_json *jnew(cs_json_type type)
{
    cs_json *v = calloc(1, sizeof *v);
    if (v)
        v->type = type;
    return v;
}

static void utf8_put(char *buf, size_t *len, size_t cap, unsigned cp)
{
    if (cp <= 0x7f) {
        if (*len < cap)
            buf[(*len)++] = (char)cp;
    } else if (cp <= 0x7ff) {
        if (*len + 1 < cap) {
            buf[(*len)++] = (char)(0xc0 | (cp >> 6));
            buf[(*len)++] = (char)(0x80 | (cp & 0x3f));
        }
    } else if (cp <= 0xffff) {
        if (*len + 2 < cap) {
            buf[(*len)++] = (char)(0xe0 | (cp >> 12));
            buf[(*len)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
            buf[(*len)++] = (char)(0x80 | (cp & 0x3f));
        }
    } else {
        if (*len + 3 < cap) {
            buf[(*len)++] = (char)(0xf0 | (cp >> 18));
            buf[(*len)++] = (char)(0x80 | ((cp >> 12) & 0x3f));
            buf[(*len)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
            buf[(*len)++] = (char)(0x80 | (cp & 0x3f));
        }
    }
}

static int hex4(const char *s, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (unsigned)(c - 'A' + 10);
        else
            return -1;
    }
    *out = v;
    return 0;
}

static char *parse_string_raw(jp *j)
{
    if (j->p >= j->end || *j->p != '"') {
        jp_fail(j, "expected string");
        return NULL;
    }
    j->p++;
    size_t cap = 32, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        jp_fail(j, "out of memory");
        return NULL;
    }
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p;
        if (c == '"') {
            j->p++;
            buf[len] = '\0';
            return buf;
        }
        if (c == '\\') {
            j->p++;
            if (j->p >= j->end)
                break;
            char esc = *j->p++;
            char ch = 0;
            switch (esc) {
            case '"': ch = '"'; break;
            case '\\': ch = '\\'; break;
            case '/': ch = '/'; break;
            case 'b': ch = '\b'; break;
            case 'f': ch = '\f'; break;
            case 'n': ch = '\n'; break;
            case 'r': ch = '\r'; break;
            case 't': ch = '\t'; break;
            case 'u': {
                unsigned cp = 0;
                if (j->end - j->p < 4 || hex4(j->p, &cp) != 0) {
                    jp_fail(j, "bad unicode escape");
                    free(buf);
                    return NULL;
                }
                j->p += 4;
                if (cp >= 0xd800 && cp <= 0xdbff && j->end - j->p >= 6 &&
                    j->p[0] == '\\' && j->p[1] == 'u') {
                    unsigned lo = 0;
                    if (hex4(j->p + 2, &lo) == 0 && lo >= 0xdc00 && lo <= 0xdfff) {
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                        j->p += 6;
                    }
                }
                if (len + 8 >= cap) {
                    cap *= 2;
                    char *nb = realloc(buf, cap);
                    if (!nb) {
                        free(buf);
                        jp_fail(j, "out of memory");
                        return NULL;
                    }
                    buf = nb;
                }
                utf8_put(buf, &len, cap - 1, cp);
                continue;
            }
            default:
                jp_fail(j, "bad escape");
                free(buf);
                return NULL;
            }
            if (len + 2 >= cap) {
                cap *= 2;
                char *nb = realloc(buf, cap);
                if (!nb) {
                    free(buf);
                    jp_fail(j, "out of memory");
                    return NULL;
                }
                buf = nb;
            }
            buf[len++] = ch;
            continue;
        }
        if (c < 0x20) {
            jp_fail(j, "control character in string");
            free(buf);
            return NULL;
        }
        if (len + 2 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                jp_fail(j, "out of memory");
                return NULL;
            }
            buf = nb;
        }
        buf[len++] = (char)c;
        j->p++;
    }
    jp_fail(j, "unterminated string");
    free(buf);
    return NULL;
}

static cs_json *parse_value(jp *j);

static bool append_item(cs_json *container, char *key, cs_json *item)
{
    size_t n = container->n + 1;
    cs_json **items = realloc(container->items, n * sizeof *items);
    if (!items)
        return false;
    container->items = items;
    if (container->type == CS_JSON_OBJ) {
        char **keys = realloc(container->keys, n * sizeof *keys);
        if (!keys)
            return false;
        container->keys = keys;
        container->keys[n - 1] = key;
    } else if (key) {
        free(key);
    }
    container->items[n - 1] = item;
    container->n = n;
    return true;
}

static cs_json *parse_container(jp *j, char close, cs_json_type type)
{
    if (++j->depth > 128) {
        jp_fail(j, "nesting too deep");
        return NULL;
    }
    j->p++; /* skip open */
    cs_json *v = jnew(type);
    if (!v) {
        jp_fail(j, "out of memory");
        return NULL;
    }
    skip_ws(j);
    if (j->p < j->end && *j->p == close) {
        j->p++;
        j->depth--;
        return v;
    }
    for (;;) {
        skip_ws(j);
        char *key = NULL;
        if (type == CS_JSON_OBJ) {
            if (j->p >= j->end || *j->p != '"') {
                jp_fail(j, "expected object key");
                cs_json_free(v);
                return NULL;
            }
            key = parse_string_raw(j);
            if (!key) {
                cs_json_free(v);
                return NULL;
            }
            skip_ws(j);
            if (j->p >= j->end || *j->p != ':') {
                jp_fail(j, "expected ':'");
                free(key);
                cs_json_free(v);
                return NULL;
            }
            j->p++;
            skip_ws(j);
        }
        cs_json *item = parse_value(j);
        if (!item) {
            free(key);
            cs_json_free(v);
            return NULL;
        }
        if (!append_item(v, key, item)) {
            free(key);
            cs_json_free(item);
            cs_json_free(v);
            jp_fail(j, "out of memory");
            return NULL;
        }
        skip_ws(j);
        if (j->p >= j->end) {
            jp_fail(j, "unterminated container");
            cs_json_free(v);
            return NULL;
        }
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == close) {
            j->p++;
            break;
        }
        jp_fail(j, "expected ',' or end of container");
        cs_json_free(v);
        return NULL;
    }
    j->depth--;
    return v;
}

static cs_json *parse_value(jp *j)
{
    skip_ws(j);
    if (j->p >= j->end) {
        jp_fail(j, "unexpected end of input");
        return NULL;
    }
    char c = *j->p;
    if (c == '{')
        return parse_container(j, '}', CS_JSON_OBJ);
    if (c == '[')
        return parse_container(j, ']', CS_JSON_ARR);
    if (c == '"') {
        char *s = parse_string_raw(j);
        if (!s)
            return NULL;
        cs_json *v = jnew(CS_JSON_STR);
        if (!v) {
            free(s);
            jp_fail(j, "out of memory");
            return NULL;
        }
        v->str = s;
        return v;
    }
    if (j->end - j->p >= 4 && strncmp(j->p, "true", 4) == 0) {
        j->p += 4;
        cs_json *v = jnew(CS_JSON_BOOL);
        if (v)
            v->b = true;
        return v;
    }
    if (j->end - j->p >= 5 && strncmp(j->p, "false", 5) == 0) {
        j->p += 5;
        return jnew(CS_JSON_BOOL);
    }
    if (j->end - j->p >= 4 && strncmp(j->p, "null", 4) == 0) {
        j->p += 4;
        return jnew(CS_JSON_NULL);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        char numbuf[64];
        size_t n = 0;
        while (j->p < j->end && n < sizeof numbuf - 1 &&
               (isdigit((unsigned char)*j->p) || *j->p == '-' || *j->p == '+' ||
                *j->p == '.' || *j->p == 'e' || *j->p == 'E'))
            numbuf[n++] = *j->p++;
        numbuf[n] = '\0';
        double d = 0;
        if (!cs_parse_double(numbuf, &d)) {
            jp_fail(j, "bad number");
            return NULL;
        }
        cs_json *v = jnew(CS_JSON_NUM);
        if (v)
            v->num = d;
        return v;
    }
    jp_fail(j, "unexpected character");
    return NULL;
}

cs_json *cs_json_parse(const char *text, size_t len, char *err, size_t errlen)
{
    if (err && errlen)
        err[0] = '\0';
    if (!text) {
        if (err && errlen)
            snprintf(err, errlen, "no input");
        return NULL;
    }
    if (len == (size_t)-1)
        len = strlen(text);
    jp j = {text, text, text + len, err, errlen, 0};
    cs_json *v = parse_value(&j);
    if (!v)
        return NULL;
    skip_ws(&j);
    if (j.p != j.end) {
        jp_fail(&j, "trailing data");
        cs_json_free(v);
        return NULL;
    }
    return v;
}

void cs_json_free(cs_json *v)
{
    if (!v)
        return;
    for (size_t i = 0; i < v->n; i++) {
        cs_json_free(v->items[i]);
        if (v->keys)
            free(v->keys[i]);
    }
    free(v->items);
    free(v->keys);
    free(v->str);
    free(v);
}

const cs_json *cs_json_get(const cs_json *v, const char *path)
{
    if (!v || !path || !*path)
        return v;
    char buf[512];
    if (strlen(path) >= sizeof buf)
        return NULL;
    strcpy(buf, path);
    char *save = NULL;
    char *tok = strtok_r(buf, ".", &save);
    const cs_json *cur = v;
    while (tok && cur) {
        if (cur->type == CS_JSON_OBJ) {
            const cs_json *next = NULL;
            for (size_t i = 0; i < cur->n; i++) {
                if (cur->keys && cur->keys[i] && strcmp(cur->keys[i], tok) == 0) {
                    next = cur->items[i];
                    break;
                }
            }
            cur = next;
        } else if (cur->type == CS_JSON_ARR) {
            char *endp = NULL;
            long idx = strtol(tok, &endp, 10);
            if (endp == tok || idx < 0 || (size_t)idx >= cur->n)
                return NULL;
            cur = cur->items[idx];
        } else {
            return NULL;
        }
        tok = strtok_r(NULL, ".", &save);
    }
    return cur;
}

const char *cs_json_text(const cs_json *v)
{
    return (v && v->type == CS_JSON_STR) ? v->str : NULL;
}

double cs_json_number(const cs_json *v)
{
    if (!v)
        return 0;
    if (v->type == CS_JSON_NUM)
        return v->num;
    if (v->type == CS_JSON_BOOL)
        return v->b ? 1 : 0;
    return 0;
}

size_t cs_json_count(const cs_json *v)
{
    return (v && (v->type == CS_JSON_ARR || v->type == CS_JSON_OBJ)) ? v->n : 0;
}

const cs_json *cs_json_item(const cs_json *v, size_t i)
{
    if (!v || i >= v->n)
        return NULL;
    return v->items[i];
}
