/*
 * CyberSift - shared utility API (strings, fs, hashing, JSON, network, HTTP).
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef CS_UTILS_H
#define CS_UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>

/* ---------------- strings ---------------- */
char *cs_strdup(const char *s);
char *cs_strndup(const char *s, size_t n);
void cs_trim(char *s);
bool cs_starts_with(const char *s, const char *prefix);
bool cs_ends_with(const char *s, const char *suffix);
int cs_strcasecmp(const char *a, const char *b);
bool cs_contains_ci(const char *haystack, const char *needle);
void cs_strlower(char *s);
void cs_strupper(char *s);
bool cs_parse_int(const char *s, long *out);
bool cs_parse_double(const char *s, double *out);
void cs_human_bytes(unsigned long long bytes, char *buf, size_t len);
const char *cs_basename(const char *path);
void cs_mask_secret(const char *secret, char *out, size_t len);
size_t cs_strlcpy(char *dst, const char *src, size_t size);

/* ---------------- filesystem ---------------- */
char *cs_read_file(const char *path, size_t max, size_t *outlen);
int cs_write_file(const char *path, const void *data, size_t len, bool append);
bool cs_path_join(char *buf, size_t len, const char *a, const char *b);
bool cs_file_exists(const char *path);
bool cs_is_dir(const char *path);

typedef int (*cs_walk_cb)(const char *path, const struct stat *st, void *user);
/*
 * Recursively walk `root`. maxdepth < 0 means unlimited. Virtual filesystems
 * (/proc, /sys, /dev) are skipped. A non-zero callback return stops the walk.
 * Returns the total number of visited entries.
 */
int cs_walk(const char *root, int maxdepth, cs_walk_cb cb, void *user);
const char *cs_mode_string(mode_t mode, char *buf, size_t len);
bool cs_is_pseudo_path(const char *path);
void cs_uid_name(unsigned int uid, char *buf, size_t len);
void cs_gid_name(unsigned int gid, char *buf, size_t len);

/* ---------------- SHA-256 ---------------- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} cs_sha256_ctx;

void cs_sha256_init(cs_sha256_ctx *ctx);
void cs_sha256_update(cs_sha256_ctx *ctx, const void *data, size_t len);
void cs_sha256_final(cs_sha256_ctx *ctx, uint8_t out[32]);
int cs_sha256_file(const char *path, char hexout[65]);
int cs_sha256_buffer(const void *data, size_t len, char hexout[65]);

/* ---------------- minimal JSON parser ---------------- */
typedef enum {
    CS_JSON_NULL = 0,
    CS_JSON_BOOL,
    CS_JSON_NUM,
    CS_JSON_STR,
    CS_JSON_ARR,
    CS_JSON_OBJ
} cs_json_type;

typedef struct cs_json cs_json;
struct cs_json {
    cs_json_type type;
    bool b;
    double num;
    char *str;
    size_t n;
    cs_json **items;
    char **keys;
};

cs_json *cs_json_parse(const char *text, size_t len, char *err, size_t errlen);
void cs_json_free(cs_json *v);
const cs_json *cs_json_get(const cs_json *v, const char *path);
const char *cs_json_text(const cs_json *v);
double cs_json_number(const cs_json *v);
size_t cs_json_count(const cs_json *v);
const cs_json *cs_json_item(const cs_json *v, size_t i);

/* ---------------- randomness ---------------- */
int cs_random_bytes(void *buf, size_t len);
double cs_random_double(void);

/* ---------------- time ---------------- */
char *cs_timestamp(char *buf, size_t len);
int64_t cs_now_ms(void);

/* ---------------- network helpers ---------------- */
typedef struct {
    char scheme[8];
    char host[256];
    char port[16];
    char path[2048];
    bool tls;
} cs_url;

bool cs_url_parse(const char *url, cs_url *out, char *err, size_t errlen);
bool cs_parse_cidr(const char *cidr, uint32_t *network, int *prefix,
                   char *err, size_t errlen);
bool cs_parse_port_spec(const char *spec, bool *map, int maxport);
int cs_connect_to(const char *host, int port, int timeout_sec);
const char *cs_service_for_port(int port);
void cs_decode_proc_addr(const char *hexaddr, int family, char *out, size_t len);
const char *cs_ipv4_str(uint32_t addr_be, char *buf, size_t len);

/* ---------------- HTTP client ---------------- */
typedef struct {
    char *name;
    char *value;
} cs_http_header;

typedef struct {
    int status;
    char status_line[256];
    char http_version[16];
    cs_http_header *headers;
    size_t nheaders;
    char *body;
    size_t body_len;
    char tls_version[32];
    char cipher[96];
    bool verified;
    char cert_subject[256];
    long cert_days_left;
} cs_http_response;

int cs_http_fetch(const char *url, const char *method, int timeout,
                  const char *extra_headers, cs_http_response *resp,
                  char *err, size_t errlen);
void cs_http_response_free(cs_http_response *resp);
const char *cs_http_header_get(const cs_http_response *resp, const char *name);

#endif /* CS_UTILS_H */
