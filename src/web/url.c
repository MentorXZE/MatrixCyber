/* CyberSift - URL structure analysis. SPDX-License-Identifier: MIT */
#include "modules/web.h"
#include "utils.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

void cs_web_collect_url(const char *url, cs_web_url_report *rep,
                        cs_findings *f)
{
    memset(rep, 0, sizeof *rep);
    cs_url u;
    char err[256] = "";
    if (!cs_url_parse(url, &u, err, sizeof err)) {
        cs_findings_add(f, CS_SEV_INFO, "URL could not be parsed", err, NULL,
                        NULL);
        return;
    }
    cs_strlcpy(rep->scheme, u.scheme, sizeof rep->scheme);
    cs_strlcpy(rep->host, u.host, sizeof rep->host);
    cs_strlcpy(rep->port, u.port, sizeof rep->port);
    cs_strlcpy(rep->path, u.path, sizeof rep->path);
    rep->https = u.tls;
    rep->path_length = (int)strlen(u.path);

    /* userinfo appears before '@' in the authority section */
    const char *authority = strstr(url, "://");
    const char *slash = strchr(authority ? authority + 3 : url, '/');
    const char *at = strchr(authority ? authority + 3 : url, '@');
    if (at && (!slash || at < slash))
        rep->has_userinfo = true;

    const char *q = strchr(url, '?');
    rep->has_query = q != NULL;
    rep->has_fragment = strchr(url, '#') != NULL;
    if (q) {
        int count = 0;
        for (const char *p = q; *p && *p != '#'; p++)
            if (*p == '&' || p == q)
                count++;
        rep->query_params = count;
    }

    struct in_addr ip4;
    if (inet_pton(AF_INET, u.host, &ip4) == 1)
        rep->ip_literal = true;
    for (const char *p = u.host; *p; p++) {
        if ((unsigned char)*p > 0x7f) {
            rep->non_ascii_host = true;
            break;
        }
    }
    int dots = 0;
    for (const char *p = u.host; *p; p++)
        if (*p == '.')
            dots++;
    rep->subdomain_depth = dots > 1 ? dots - 1 : 0;

    if (!rep->https)
        cs_findings_add(f, CS_SEV_MEDIUM, "URL uses plaintext HTTP", url,
                        "Use HTTPS so credentials, cookies and content are "
                        "encrypted in transit.", NULL);
    if (rep->has_userinfo)
        cs_findings_add(f, CS_SEV_HIGH, "Credentials embedded in URL",
                        "The URL contains userinfo before the host name.",
                        "Remove credentials from URLs; they leak through logs, "
                        "history and Referer headers.", NULL);
    if (rep->ip_literal)
        cs_findings_add(f, CS_SEV_LOW, "Host is a raw IP address", u.host,
                        "IP-literal hosts bypass hostname verification and are "
                        "unusual for user-facing services.", NULL);
    if (rep->non_ascii_host)
        cs_findings_add(f, CS_SEV_MEDIUM, "Internationalised host name",
                        u.host,
                        "Verify the punycode form to rule out homograph "
                        "spoofing.", NULL);
    if (cs_contains_ci(url, "%2e%2e") || strstr(url, "../"))
        cs_findings_add(f, CS_SEV_MEDIUM, "Path traversal tokens in URL", url,
                        "Ensure the server normalises and rejects traversal "
                        "sequences.", NULL);
    if (rep->path_length > 2000)
        cs_findings_add(f, CS_SEV_LOW, "Unusually long URL path",
                        "Path exceeds 2000 characters.",
                        "Long paths can indicate buffer-handling weaknesses or "
                        "log injection attempts.", NULL);
    if (rep->query_params > 8)
        cs_findings_add(f, CS_SEV_LOW, "Many query parameters",
                        "More than 8 parameters are present.",
                        "Review input validation on each parameter.", NULL);
    if (rep->subdomain_depth > 4)
        cs_findings_add(f, CS_SEV_LOW, "Deep subdomain nesting", u.host,
                        "Deep nesting is common in phishing and wildcard-DNS "
                        "abuse.", NULL);
    if (!strcmp(u.port, "80") && rep->https)
        cs_findings_add(f, CS_SEV_LOW, "HTTPS on port 80", url,
                        "Use port 443 for HTTPS to avoid middlebox issues.",
                        NULL);

    static const char *const risky_params[] = {
        "redirect", "url", "next", "return", "continue", "target", "dest",
        "cmd", "exec", "command", "file", "path", "template", "token",
        "password", "passwd", "secret", "apikey", "api_key", NULL};
    if (q) {
        for (size_t i = 0; risky_params[i]; i++) {
            size_t n = strlen(risky_params[i]);
            for (const char *p = q + 1; *p && *p != '#'; p++) {
                if (strncasecmp(p, risky_params[i], n) == 0 &&
                    (p[n] == '=' || p[n] == '&')) {
                    char detail[256];
                    snprintf(detail, sizeof detail, "parameter '%s' is present",
                             risky_params[i]);
                    bool secret = strstr(risky_params[i], "pass") ||
                                  strstr(risky_params[i], "secret") ||
                                  strstr(risky_params[i], "token") ||
                                  strstr(risky_params[i], "key");
                    cs_findings_add(f,
                                    secret ? CS_SEV_HIGH : CS_SEV_INFO,
                                    secret ? "Secret material in query string"
                                           : "Redirect/command parameter in URL",
                                    detail,
                                    secret ? "Never place secrets in URLs; "
                                             "they persist in logs and browser "
                                             "history."
                                           : "Validate and allowlist this "
                                             "parameter server-side.",
                                    NULL);
                    break;
                }
            }
        }
    }
}

void cs_web_print_url(cs_ctx *ctx, const cs_web_url_report *rep)
{
    if (ctx->json)
        return;
    cs_section(ctx, "URL structure analysis");
    cs_kv(ctx, "Scheme", "%s", rep->scheme);
    cs_kv(ctx, "Host", "%s", rep->host);
    if (rep->port[0])
        cs_kv(ctx, "Port", "%s", rep->port);
    cs_kv(ctx, "Path", "%s", rep->path);
    cs_kv(ctx, "Path length", "%d", rep->path_length);
    cs_kv(ctx, "Query parameters", "%d", rep->query_params);
    cs_kv(ctx, "Subdomain depth", "%d", rep->subdomain_depth);
    cs_kv(ctx, "Userinfo present", "%s", rep->has_userinfo ? "yes" : "no");
    cs_kv(ctx, "IP literal host", "%s", rep->ip_literal ? "yes" : "no");
}
