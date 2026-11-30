/* CyberSift - service detection. SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>

static void service_note(cs_findings *f, const char *host, int port,
                         const char *banner)
{
    const char *risk = NULL;
    cs_severity sev = CS_SEV_LOW;
    switch (port) {
    case 21:
        risk = "FTP transmits credentials and data in cleartext";
        sev = CS_SEV_MEDIUM;
        break;
    case 23:
        risk = "Telnet is unencrypted and should not be exposed";
        sev = CS_SEV_HIGH;
        break;
    case 111:
        risk = "rpcbind exposes RPC services and is often abused for "
               "amplification";
        sev = CS_SEV_MEDIUM;
        break;
    case 512:
    case 513:
    case 514:
        risk = "Legacy r-services are unauthenticated or weakly protected";
        sev = CS_SEV_HIGH;
        break;
    case 2375:
        risk = "Unauthenticated Docker API allows host takeover";
        sev = CS_SEV_CRITICAL;
        break;
    case 3306:
        risk = "MySQL exposed on the network; restrict to application hosts";
        sev = CS_SEV_MEDIUM;
        break;
    case 5432:
        risk = "PostgreSQL exposed on the network; restrict to application "
               "hosts";
        sev = CS_SEV_MEDIUM;
        break;
    case 6379:
        risk = "Redis without TLS/authentication is commonly exploited";
        sev = CS_SEV_HIGH;
        break;
    case 9200:
        risk = "Elasticsearch HTTP API may expose all indexed data";
        sev = CS_SEV_HIGH;
        break;
    case 11211:
        risk = "Memcached is abused for amplification and data theft";
        sev = CS_SEV_MEDIUM;
        break;
    case 27017:
        risk = "MongoDB exposed without TLS is commonly ransomwared";
        sev = CS_SEV_HIGH;
        break;
    default:
        break;
    }
    if (!risk)
        return;
    char detail[512];
    snprintf(detail, sizeof detail, "%s:%d - %s%s%s", host, port, risk,
             banner && *banner ? ". Banner: " : "",
             banner && *banner ? banner : "");
    cs_findings_add(f, sev, "Risky network service detected", detail,
                    "Disable the service, require encryption, or restrict "
                    "access with firewall rules.",
                    NULL);
}

int cs_cmd_net_services(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift network services HOST --ports SPEC");
        return CS_EXIT_USAGE;
    }
    const char *host = pos[0];
    bool *map = calloc(65536, sizeof(bool));
    bool *results = calloc(65536, sizeof(bool));
    if (!map || !results) {
        cs_error(ctx, "out of memory");
        free(map);
        free(results);
        return CS_EXIT_ERROR;
    }
    if (opt->ports) {
        if (!cs_parse_port_spec(opt->ports, map, 65535)) {
            cs_error(ctx, "invalid --ports specification: %s", opt->ports);
            free(map);
            free(results);
            return CS_EXIT_USAGE;
        }
    } else {
        static const int defaults[] = {21, 22, 23, 25, 53, 80, 110, 111, 139,
                                       143, 443, 445, 587, 993, 995, 3306,
                                       3389, 5432, 6379, 8080, 8443, 9200,
                                       27017, 0};
        for (size_t i = 0; defaults[i]; i++)
            map[defaults[i]] = true;
    }

    int timeout_ms = (opt->timeout >= 10 ? 2 : opt->timeout) * 1000;
    if (!ctx->json && !cs_confirm(ctx,
            "Service detection connects to the target and reads banners. "
            "Only probe systems you are authorized to test. Continue?")) {
        free(map);
        free(results);
        return CS_EXIT_DENIED;
    }
    if (cs_net_scan_host(host, map, results, 65535, timeout_ms) != 0) {
        cs_error(ctx, "cannot resolve or reach host: %s", host);
        free(map);
        free(results);
        return CS_EXIT_ERROR;
    }

    cs_findings findings;
    cs_findings_init(&findings);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "services");
        cs_json_str(ctx, "host", host);
        cs_json_arr_begin(ctx, "services");
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Service detection: %s", host);
    }

    size_t found = 0;
    for (int p = 1; p <= 65535; p++) {
        if (!results[p])
            continue;
        found++;
        char banner[512] = "";
        int got = cs_net_grab_banner(host, p, banner, sizeof banner,
                                     opt->timeout > 0 ? opt->timeout : 3);
        const char *service = cs_service_for_port(p);
        if (ctx->json) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_int(ctx, "port", p);
            cs_json_str(ctx, "service", service);
            cs_json_str(ctx, "banner", got > 0 ? banner : NULL);
            cs_json_obj_end(ctx);
        } else {
            cs_print(ctx, "\n  %s%d/tcp%s %s%s%s\n", cs_color(ctx, CS_C_BOLD), p,
                     cs_color(ctx, CS_C_RESET), cs_color(ctx, CS_C_CYAN),
                     service, cs_color(ctx, CS_C_RESET));
            if (got > 0)
                cs_print(ctx, "    banner: %s\n", banner);
            else
                cs_print(ctx, "    banner: (none received)\n");
        }
        service_note(&findings, host, p, banner);
    }
    if (ctx->json) {
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        if (found == 0)
            cs_info(ctx, "No open services found in the probed ports");
        cs_findings_print(ctx, &findings, "Service findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    free(map);
    free(results);
    return CS_EXIT_OK;
}
