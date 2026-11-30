/* CyberSift web security module API. SPDX-License-Identifier: MIT */
#ifndef CS_MODULE_WEB_H
#define CS_MODULE_WEB_H

#include "cybersift.h"

int cs_cmd_web_headers(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_web_tls(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_web_url(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_web_config(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

typedef struct {
    char name[64];
    char value[512];
} cs_web_header;

typedef struct {
    int status;
    bool https;
    char tls_version[32];
    char cipher[96];
    char server[128];
    char powered_by[128];
    cs_web_header headers[48];
    size_t nheaders;
    int grade_score;
    char grade[2];
} cs_web_headers_report;

typedef struct {
    char scheme[8];
    char host[256];
    char port[16];
    char path[1024];
    bool https;
    bool has_userinfo;
    bool has_query;
    bool has_fragment;
    bool ip_literal;
    bool non_ascii_host;
    int path_length;
    int query_params;
    int subdomain_depth;
} cs_web_url_report;

typedef struct {
    char host[256];
    int port;
    char subject[512];
    char issuer[512];
    char valid_from[64];
    char valid_to[64];
    long days_left;
    bool hostname_ok;
    bool chain_ok;
    bool self_signed;
    bool expired;
    char key_type[32];
    int key_bits;
    char sigalg[128];
    char tls_version[32];
    char cipher[128];
    bool tls10;
    bool tls11;
    bool tls12;
    bool tls13;
} cs_web_tls_report;

int cs_web_collect_headers(const char *url, int timeout,
                           cs_web_headers_report *rep, cs_findings *f,
                           char *err, size_t errlen);
void cs_web_print_headers(cs_ctx *ctx, const cs_web_headers_report *rep);

void cs_web_collect_url(const char *url, cs_web_url_report *rep,
                        cs_findings *f);
void cs_web_print_url(cs_ctx *ctx, const cs_web_url_report *rep);

int cs_web_collect_tls(const char *host, int port, int timeout,
                       cs_web_tls_report *rep, cs_findings *f,
                       char *err, size_t errlen);
void cs_web_print_tls(cs_ctx *ctx, const cs_web_tls_report *rep);

#endif /* CS_MODULE_WEB_H */
