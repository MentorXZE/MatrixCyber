/* CyberSift - web security commands. SPDX-License-Identifier: MIT */
#include "modules/web.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>

static void json_header_array(cs_ctx *ctx, const cs_web_headers_report *rep)
{
    cs_json_arr_begin(ctx, "http_headers");
    for (size_t i = 0; i < rep->nheaders; i++) {
        cs_json_obj_begin(ctx, NULL);
        cs_json_str(ctx, "name", rep->headers[i].name);
        cs_json_str(ctx, "value", rep->headers[i].value);
        cs_json_obj_end(ctx);
    }
    cs_json_arr_end(ctx);
}

int cs_cmd_web_headers(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift web headers URL");
        return CS_EXIT_USAGE;
    }
    const char *url = pos[0];
    cs_findings findings;
    cs_findings_init(&findings);
    cs_web_headers_report rep;
    char err[256] = "";
    if (cs_web_collect_headers(url, opt->timeout > 0 ? opt->timeout : 10, &rep,
                               &findings, err, sizeof err) != 0) {
        cs_error(ctx, "request failed: %s", err);
        cs_findings_free(&findings);
        return CS_EXIT_ERROR;
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "web");
        cs_json_str(ctx, "command", "headers");
        cs_json_str(ctx, "url", url);
        cs_json_int(ctx, "status", rep.status);
        cs_json_bool(ctx, "https", rep.https);
        cs_json_str(ctx, "tls_version", rep.tls_version);
        cs_json_str(ctx, "server", rep.server[0] ? rep.server : NULL);
        cs_json_str(ctx, "grade", rep.grade);
        cs_json_int(ctx, "grade_score", rep.grade_score);
        json_header_array(ctx, &rep);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_web_print_headers(ctx, &rep);
        cs_findings_print(ctx, &findings, "Header findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}

static bool parse_target(const char *arg, char *host, size_t hostlen, int *port,
                         char *err, size_t errlen)
{
    char url[512];
    snprintf(url, sizeof url, "https://%s", arg);
    cs_url u;
    if (!cs_url_parse(url, &u, err, errlen))
        return false;
    cs_strlcpy(host, u.host, hostlen);
    long p = 0;
    if (!cs_parse_int(u.port, &p) || p < 1 || p > 65535) {
        snprintf(err, errlen, "invalid port");
        return false;
    }
    *port = (int)p;
    return true;
}

int cs_cmd_web_tls(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift web tls HOST[:PORT]");
        return CS_EXIT_USAGE;
    }
    char host[256] = "";
    int port = 443;
    char err[256] = "";
    if (!parse_target(pos[0], host, sizeof host, &port, err, sizeof err)) {
        cs_error(ctx, "%s", err);
        return CS_EXIT_USAGE;
    }
    cs_findings findings;
    cs_findings_init(&findings);
    cs_web_tls_report rep;
    if (cs_web_collect_tls(host, port, opt->timeout > 0 ? opt->timeout : 10,
                           &rep, &findings, err, sizeof err) != 0) {
        cs_error(ctx, "TLS inspection failed: %s", err);
        cs_findings_free(&findings);
        return CS_EXIT_ERROR;
    }
    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "web");
        cs_json_str(ctx, "command", "tls");
        cs_json_str(ctx, "host", rep.host);
        cs_json_int(ctx, "port", rep.port);
        cs_json_str(ctx, "protocol", rep.tls_version);
        cs_json_str(ctx, "cipher", rep.cipher);
        cs_json_str(ctx, "subject", rep.subject);
        cs_json_str(ctx, "issuer", rep.issuer);
        cs_json_str(ctx, "valid_from", rep.valid_from);
        cs_json_str(ctx, "valid_to", rep.valid_to);
        cs_json_int(ctx, "days_left", rep.days_left);
        cs_json_str(ctx, "key_type", rep.key_type);
        cs_json_int(ctx, "key_bits", rep.key_bits);
        cs_json_str(ctx, "signature_algorithm", rep.sigalg);
        cs_json_bool(ctx, "hostname_match", rep.hostname_ok);
        cs_json_bool(ctx, "chain_trusted", rep.chain_ok);
        cs_json_bool(ctx, "tls10", rep.tls10);
        cs_json_bool(ctx, "tls11", rep.tls11);
        cs_json_bool(ctx, "tls12", rep.tls12);
        cs_json_bool(ctx, "tls13", rep.tls13);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_web_print_tls(ctx, &rep);
        cs_findings_print(ctx, &findings, "TLS findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}

int cs_cmd_web_url(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)opt;
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift web url URL");
        return CS_EXIT_USAGE;
    }
    cs_findings findings;
    cs_findings_init(&findings);
    cs_web_url_report rep;
    cs_web_collect_url(pos[0], &rep, &findings);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "web");
        cs_json_str(ctx, "command", "url");
        cs_json_str(ctx, "url", pos[0]);
        cs_json_str(ctx, "scheme", rep.scheme);
        cs_json_str(ctx, "host", rep.host);
        cs_json_str(ctx, "port", rep.port);
        cs_json_str(ctx, "path", rep.path);
        cs_json_int(ctx, "path_length", rep.path_length);
        cs_json_int(ctx, "query_parameters", rep.query_params);
        cs_json_int(ctx, "subdomain_depth", rep.subdomain_depth);
        cs_json_bool(ctx, "userinfo", rep.has_userinfo);
        cs_json_bool(ctx, "ip_literal", rep.ip_literal);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_web_print_url(ctx, &rep);
        cs_findings_print(ctx, &findings, "URL findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}

int cs_cmd_web_config(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift web config URL");
        return CS_EXIT_USAGE;
    }
    const char *url = pos[0];
    cs_findings findings;
    cs_findings_init(&findings);

    cs_web_url_report urlrep;
    cs_web_collect_url(url, &urlrep, &findings);

    cs_web_headers_report hdr;
    memset(&hdr, 0, sizeof hdr);
    char err[256] = "";
    bool have_headers =
        cs_web_collect_headers(url, opt->timeout > 0 ? opt->timeout : 10, &hdr,
                               &findings, err, sizeof err) == 0;

    cs_web_tls_report tls;
    memset(&tls, 0, sizeof tls);
    bool have_tls = false;
    if (urlrep.https) {
        long p = 0;
        int port = 443;
        if (cs_parse_int(urlrep.port, &p) && p > 0 && p <= 65535)
            port = (int)p;
        have_tls = cs_web_collect_tls(urlrep.host, port,
                                      opt->timeout > 0 ? opt->timeout : 10,
                                      &tls, &findings, err, sizeof err) == 0;
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "web");
        cs_json_str(ctx, "command", "config");
        cs_json_str(ctx, "url", url);
        cs_json_bool(ctx, "reachable", have_headers);
        if (have_headers) {
            cs_json_int(ctx, "status", hdr.status);
            cs_json_str(ctx, "grade", hdr.grade);
            cs_json_int(ctx, "grade_score", hdr.grade_score);
            cs_json_str(ctx, "server", hdr.server[0] ? hdr.server : NULL);
        }
        if (have_tls) {
            cs_json_obj_begin(ctx, "tls");
            cs_json_str(ctx, "protocol", tls.tls_version);
            cs_json_str(ctx, "issuer", tls.issuer);
            cs_json_int(ctx, "days_left", tls.days_left);
            cs_json_bool(ctx, "hostname_match", tls.hostname_ok);
            cs_json_bool(ctx, "chain_trusted", tls.chain_ok);
            cs_json_obj_end(ctx);
        }
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Web security audit: %s", url);
        cs_web_print_url(ctx, &urlrep);
        if (have_headers)
            cs_web_print_headers(ctx, &hdr);
        else
            cs_warn(ctx, "HTTP request failed: %s", err);
        if (have_tls)
            cs_web_print_tls(ctx, &tls);
        else if (urlrep.https)
            cs_warn(ctx, "TLS inspection failed: %s", err);
        cs_findings_print(ctx, &findings, "Web audit findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return have_headers || have_tls ? CS_EXIT_OK : CS_EXIT_ERROR;
}
