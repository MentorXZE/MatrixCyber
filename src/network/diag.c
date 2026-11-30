/* CyberSift - network diagnostics. SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    char label[64];
    char target[128];
    bool ok;
    long latency_ms;
    char detail[256];
} diag_result;

static long tcp_latency(const char *host, int port, int timeout)
{
    int64_t start = cs_now_ms();
    int fd = cs_connect_to(host, port, timeout);
    if (fd < 0)
        return -1;
    long elapsed = (long)(cs_now_ms() - start);
    close(fd);
    return elapsed;
}

static bool read_gateway(char *iface, size_t iflen, char *gw, size_t gwlen)
{
    char *text = cs_read_file("/proc/net/route", 1 << 20, NULL);
    if (!text) {
        snprintf(gw, gwlen, "unknown");
        return false;
    }
    bool found = false;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (cs_starts_with(line, "Iface"))
            continue;
        char name[64] = "", dest[32] = "", gateway[32] = "";
        unsigned int flags = 0;
        if (sscanf(line, "%63s %31s %31s %x", name, dest, gateway, &flags) != 4)
            continue;
        if (strcmp(dest, "00000000") != 0)
            continue;
        cs_strlcpy(iface, name, iflen);
        cs_decode_proc_addr(gateway, AF_INET, gw, gwlen);
        found = true;
        break;
    }
    free(text);
    if (!found)
        snprintf(gw, gwlen, "none");
    return found;
}

static void read_dns_servers(char *buf, size_t len)
{
    buf[0] = '\0';
    char *text = cs_read_file("/etc/resolv.conf", 65536, NULL);
    if (!text)
        return;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char addr[128] = "";
        if (sscanf(line, "nameserver %127s", addr) == 1) {
            size_t used = strlen(buf);
            snprintf(buf + used, len - used, "%s%s", used ? ", " : "", addr);
        }
    }
    free(text);
}

int cs_cmd_net_diag(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)npos;
    (void)pos;

    int timeout = opt->timeout > 0 ? opt->timeout : 5;
    char iface[64] = "-", gateway[64] = "none";
    bool has_route = read_gateway(iface, sizeof iface, gateway, sizeof gateway);
    char dns[512] = "";
    read_dns_servers(dns, sizeof dns);

    diag_result results[8];
    size_t nr = 0;
    memset(results, 0, sizeof results);

    /* DNS resolution */
    diag_result *r = &results[nr++];
    cs_strlcpy(r->label, "DNS resolution", sizeof r->label);
    cs_strlcpy(r->target, "example.com", sizeof r->target);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int64_t start = cs_now_ms();
    int grc = getaddrinfo("example.com", "443", &hints, &res);
    r->latency_ms = (long)(cs_now_ms() - start);
    r->ok = grc == 0;
    if (grc == 0) {
        snprintf(r->detail, sizeof r->detail, "resolved in %ld ms",
                 r->latency_ms);
        freeaddrinfo(res);
    } else {
        snprintf(r->detail, sizeof r->detail, "%s", gai_strerror(grc));
    }

    const struct {
        const char *label;
        const char *host;
        int port;
    } probes[] = {
        {"Public DNS (TCP/53)", "1.1.1.1", 53},
        {"Public DNS (TCP/53)", "8.8.8.8", 53},
        {"HTTPS egress", "1.1.1.1", 443},
        {"DNS over HTTPS host", "cloudflare.com", 443},
    };
    for (size_t i = 0; i < sizeof probes / sizeof probes[0] && nr < 8; i++) {
        r = &results[nr++];
        cs_strlcpy(r->label, probes[i].label, sizeof r->label);
        snprintf(r->target, sizeof r->target, "%s:%d", probes[i].host,
                 probes[i].port);
        r->latency_ms = tcp_latency(probes[i].host, probes[i].port, timeout);
        r->ok = r->latency_ms >= 0;
        if (r->ok)
            snprintf(r->detail, sizeof r->detail, "connected in %ld ms",
                     r->latency_ms);
        else
            snprintf(r->detail, sizeof r->detail, "connection failed or timed "
                                                 "out");
    }

    cs_findings findings;
    cs_findings_init(&findings);
    if (!has_route)
        cs_findings_add(&findings, CS_SEV_HIGH, "No default route",
                        "The kernel routing table has no default gateway.",
                        "Configure a default gateway so off-subnet traffic can "
                        "be routed.", NULL);
    if (!results[0].ok)
        cs_findings_add(&findings, CS_SEV_HIGH, "DNS resolution failed",
                        results[0].detail,
                        "Verify /etc/resolv.conf and that UDP/TCP 53 is not "
                        "blocked.", NULL);
    if (!results[1].ok && !results[2].ok)
        cs_findings_add(&findings, CS_SEV_MEDIUM,
                        "Outbound connectivity appears blocked",
                        "TCP connections to public DNS servers failed.",
                        "Check firewall rules, proxy settings and upstream "
                        "connectivity.", NULL);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "diag");
        cs_json_str(ctx, "interface", iface);
        cs_json_str(ctx, "gateway", gateway);
        cs_json_str(ctx, "dns_servers", dns[0] ? dns : NULL);
        cs_json_arr_begin(ctx, "tests");
        for (size_t i = 0; i < nr; i++) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "test", results[i].label);
            cs_json_str(ctx, "target", results[i].target);
            cs_json_bool(ctx, "ok", results[i].ok);
            if (results[i].ok)
                cs_json_int(ctx, "latency_ms", results[i].latency_ms);
            cs_json_str(ctx, "detail", results[i].detail);
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Connectivity diagnostics");
        cs_kv(ctx, "Default route", "%s via %s",
              has_route ? iface : "none", gateway);
        cs_kv(ctx, "DNS servers", "%s", dns[0] ? dns : "none configured");
        cs_print(ctx, "\n  %s%-24s %-26s %s%s\n", cs_color(ctx, CS_C_BOLD),
                 "TEST", "TARGET", "RESULT", cs_color(ctx, CS_C_RESET));
        for (size_t i = 0; i < nr; i++) {
            const char *color = results[i].ok ? CS_C_GREEN : CS_C_RED;
            cs_print(ctx, "  %-24s %-26s %s%s%s - %s\n", results[i].label,
                     results[i].target, cs_color(ctx, color),
                     results[i].ok ? "OK" : "FAIL",
                     cs_color(ctx, CS_C_RESET), results[i].detail);
        }
        cs_findings_print(ctx, &findings, "Diagnostic findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
