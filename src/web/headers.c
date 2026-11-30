/* CyberSift - HTTP security header analysis. SPDX-License-Identifier: MIT */
#include "modules/web.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>

static bool header_has(const cs_web_headers_report *rep, const char *name,
                       const char **value)
{
    for (size_t i = 0; i < rep->nheaders; i++) {
        if (cs_strcasecmp(rep->headers[i].name, name) == 0) {
            if (value)
                *value = rep->headers[i].value;
            return true;
        }
    }
    return false;
}

static int count_and_grade(cs_findings *f)
{
    int score = 100;
    for (size_t i = 0; i < f->n; i++) {
        switch (f->v[i].sev) {
        case CS_SEV_CRITICAL:
            score -= 30;
            break;
        case CS_SEV_HIGH:
            score -= 20;
            break;
        case CS_SEV_MEDIUM:
            score -= 10;
            break;
        case CS_SEV_LOW:
            score -= 5;
            break;
        default:
            break;
        }
    }
    if (score < 0)
        score = 0;
    return score;
}

int cs_web_collect_headers(const char *url, int timeout,
                           cs_web_headers_report *rep, cs_findings *f,
                           char *err, size_t errlen)
{
    memset(rep, 0, sizeof *rep);
    cs_url u;
    if (!cs_url_parse(url, &u, err, errlen))
        return -1;
    rep->https = u.tls;

    cs_http_response resp;
    int rc = cs_http_fetch(url, "HEAD", timeout, NULL, &resp, err, errlen);
    if (rc != 0) {
        snprintf(err, errlen, "%s", err[0] ? err : "request failed");
        return -1;
    }
    if (resp.status == 405 || resp.status == 501 || resp.nheaders == 0) {
        cs_http_response_free(&resp);
        rc = cs_http_fetch(url, "GET", timeout, NULL, &resp, err, errlen);
        if (rc != 0) {
            snprintf(err, errlen, "%s", err[0] ? err : "request failed");
            return -1;
        }
    }
    rep->status = resp.status;
    cs_strlcpy(rep->tls_version, resp.tls_version, sizeof rep->tls_version);
    cs_strlcpy(rep->cipher, resp.cipher, sizeof rep->cipher);
    for (size_t i = 0; i < resp.nheaders && rep->nheaders < 48; i++) {
        cs_strlcpy(rep->headers[rep->nheaders].name, resp.headers[i].name,
                   sizeof rep->headers[0].name);
        cs_strlcpy(rep->headers[rep->nheaders].value, resp.headers[i].value,
                   sizeof rep->headers[0].value);
        rep->nheaders++;
    }
    const char *server = cs_http_header_get(&resp, "Server");
    if (server)
        cs_strlcpy(rep->server, server, sizeof rep->server);
    const char *powered = cs_http_header_get(&resp, "X-Powered-By");
    if (powered)
        cs_strlcpy(rep->powered_by, powered, sizeof rep->powered_by);

    const char *v = NULL;

    if (!rep->https)
        cs_findings_add(f, CS_SEV_HIGH, "Site is served over plain HTTP",
                        "Traffic and cookies can be intercepted in transit.",
                        "Serve the site over HTTPS and redirect HTTP to HTTPS.",
                        url);

    if (rep->https) {
        if (!header_has(rep, "Strict-Transport-Security", &v)) {
            cs_findings_add(f, CS_SEV_MEDIUM,
                            "Missing HSTS header",
                            "Strict-Transport-Security is not set, so browsers "
                            "may fall back to plain HTTP.",
                            "Add: Strict-Transport-Security: max-age=31536000; "
                            "includeSubDomains", NULL);
        } else {
            long maxage = 0;
            const char *p = strcasestr(v, "max-age=");
            if (p)
                maxage = strtol(p + 8, NULL, 10);
            if (maxage < 15552000)
                cs_findings_add(f, CS_SEV_LOW, "HSTS max-age is short", v,
                                "Use max-age of at least 15552000 (180 days).",
                                NULL);
        }
    }

    if (!header_has(rep, "Content-Security-Policy", &v)) {
        cs_findings_add(f, CS_SEV_MEDIUM, "Missing Content-Security-Policy",
                        "Without CSP, injected scripts execute freely.",
                        "Define a restrictive CSP with nonce/hash based "
                        "script sources.",
                        NULL);
    } else {
        if (cs_contains_ci(v, "unsafe-inline"))
            cs_findings_add(f, CS_SEV_MEDIUM,
                            "CSP allows 'unsafe-inline'", v,
                            "Replace inline scripts with nonces or hashes.",
                            NULL);
        if (strstr(v, "*") && !cs_contains_ci(v, "default-src 'none'"))
            cs_findings_add(f, CS_SEV_LOW, "CSP contains wildcard sources", v,
                            "Restrict sources to specific hosts.", NULL);
    }

    const char *csp = NULL;
    header_has(rep, "Content-Security-Policy", &csp);
    if (!header_has(rep, "X-Frame-Options", &v)) {
        if (!csp || !cs_contains_ci(csp, "frame-ancestors"))
            cs_findings_add(f, CS_SEV_MEDIUM, "Clickjacking protection missing",
                            "Neither X-Frame-Options nor CSP frame-ancestors is "
                            "present.",
                            "Send X-Frame-Options: DENY (or SAMEORIGIN) and "
                            "CSP frame-ancestors.",
                            NULL);
    } else if (cs_strcasecmp(v, "DENY") != 0 &&
               cs_strcasecmp(v, "SAMEORIGIN") != 0 &&
               !cs_starts_with(v, "ALLOW-FROM")) {
        cs_findings_add(f, CS_SEV_LOW, "Suspicious X-Frame-Options value", v,
                        "Use DENY or SAMEORIGIN.", NULL);
    }

    if (!header_has(rep, "X-Content-Type-Options", &v)) {
        cs_findings_add(f, CS_SEV_LOW, "Missing X-Content-Type-Options",
                        "Browsers may MIME-sniff responses.",
                        "Send X-Content-Type-Options: nosniff.", NULL);
    } else if (cs_strcasecmp(v, "nosniff") != 0) {
        cs_findings_add(f, CS_SEV_LOW, "Invalid X-Content-Type-Options", v,
                        "The only meaningful value is nosniff.", NULL);
    }

    if (!header_has(rep, "Referrer-Policy", &v))
        cs_findings_add(f, CS_SEV_LOW, "Missing Referrer-Policy",
                        "URLs may leak through the Referer header.",
                        "Send Referrer-Policy: strict-origin-when-cross-origin "
                        "or no-referrer.", NULL);

    if (!header_has(rep, "Permissions-Policy", &v))
        cs_findings_add(f, CS_SEV_INFO, "Missing Permissions-Policy",
                        "Browser features are not explicitly restricted.",
                        "Disable unused features, e.g. "
                        "geolocation=(), camera=(), microphone=().", NULL);

    if (!header_has(rep, "Cross-Origin-Opener-Policy", NULL))
        cs_findings_add(f, CS_SEV_INFO, "Missing Cross-Origin-Opener-Policy",
                        "Cross-window isolation is not requested.",
                        "Send Cross-Origin-Opener-Policy: same-origin.", NULL);
    if (!header_has(rep, "Cross-Origin-Resource-Policy", NULL))
        cs_findings_add(f, CS_SEV_INFO, "Missing Cross-Origin-Resource-Policy",
                        "Cross-origin resource embedding is unrestricted.",
                        "Send Cross-Origin-Resource-Policy: same-origin.",
                        NULL);

    if (rep->server[0])
        cs_findings_add(f, CS_SEV_LOW, "Server header discloses software",
                        rep->server,
                        "Remove or genericise the Server header to reduce "
                        "fingerprinting.", NULL);
    if (rep->powered_by[0])
        cs_findings_add(f, CS_SEV_LOW, "X-Powered-By discloses stack",
                        rep->powered_by,
                        "Remove the X-Powered-By header.", NULL);

    for (size_t i = 0; i < rep->nheaders; i++) {
        if (cs_strcasecmp(rep->headers[i].name, "Set-Cookie") != 0)
            continue;
        const char *cookie = rep->headers[i].value;
        if (!rep->https || !cs_contains_ci(cookie, "secure"))
            cs_findings_add(f, CS_SEV_MEDIUM, "Cookie without Secure flag",
                            cookie,
                            "Add the Secure attribute so the cookie is only "
                            "sent over HTTPS.", NULL);
        if (!cs_contains_ci(cookie, "httponly"))
            cs_findings_add(f, CS_SEV_MEDIUM, "Cookie without HttpOnly flag",
                            cookie,
                            "Add HttpOnly to keep the cookie away from "
                            "JavaScript.", NULL);
        if (!cs_contains_ci(cookie, "samesite"))
            cs_findings_add(f, CS_SEV_LOW, "Cookie without SameSite attribute",
                            cookie,
                            "Add SameSite=Lax or Strict to limit cross-site "
                            "sending.", NULL);
    }

    const char *acao = cs_http_header_get(&resp, "Access-Control-Allow-Origin");
    if (acao && !strcmp(acao, "*")) {
        const char *acac = cs_http_header_get(&resp,
                                              "Access-Control-Allow-Credentials");
        if (acac && cs_contains_ci(acac, "true"))
            cs_findings_add(f, CS_SEV_HIGH,
                            "CORS wildcard combined with credentials", url,
                            "Never combine ACAO '*' with credentials; use an "
                            "explicit origin allowlist.", NULL);
        else
            cs_findings_add(f, CS_SEV_LOW, "CORS allows any origin", url,
                            "Restrict Access-Control-Allow-Origin to trusted "
                            "origins if the resource is sensitive.", NULL);
    }

    cs_http_response_free(&resp);
    rep->grade_score = count_and_grade(f);
    if (rep->grade_score >= 90)
        snprintf(rep->grade, sizeof rep->grade, "A");
    else if (rep->grade_score >= 75)
        snprintf(rep->grade, sizeof rep->grade, "B");
    else if (rep->grade_score >= 60)
        snprintf(rep->grade, sizeof rep->grade, "C");
    else if (rep->grade_score >= 40)
        snprintf(rep->grade, sizeof rep->grade, "D");
    else
        snprintf(rep->grade, sizeof rep->grade, "F");
    return 0;
}

void cs_web_print_headers(cs_ctx *ctx, const cs_web_headers_report *rep)
{
    if (ctx->json)
        return;
    cs_section(ctx, "HTTP security headers");
    cs_kv(ctx, "Status", "%d", rep->status);
    cs_kv(ctx, "Transport", "%s%s%s", rep->https ? "TLS" : "plaintext",
          rep->tls_version[0] && strcmp(rep->tls_version, "none") ? " / " : "",
          rep->tls_version[0] && strcmp(rep->tls_version, "none")
              ? rep->tls_version
              : "");
    if (rep->cipher[0])
        cs_kv(ctx, "Cipher", "%s", rep->cipher);
    if (rep->server[0])
        cs_kv(ctx, "Server", "%s", rep->server);
    if (rep->powered_by[0])
        cs_kv(ctx, "X-Powered-By", "%s", rep->powered_by);
    cs_kv(ctx, "Security grade", "%s (%d/100)", rep->grade, rep->grade_score);

    cs_print(ctx, "\n  %s%-32s %s%s\n", cs_color(ctx, CS_C_BOLD), "HEADER",
             "VALUE", cs_color(ctx, CS_C_RESET));
    for (size_t i = 0; i < rep->nheaders; i++)
        cs_print(ctx, "  %-32.32s %s\n", rep->headers[i].name,
                 rep->headers[i].value);
}
