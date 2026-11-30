/* CyberSift - DNS lookups. SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define MAX_RECS 64

typedef struct {
    char type[16];
    char name[256];
    char value[1024];
    unsigned int ttl;
} dns_record;

static size_t g_reccount;

static void add_record(dns_record *recs, const char *type, const char *name,
                       const char *value, unsigned int ttl)
{
    if (g_reccount >= MAX_RECS)
        return;
    dns_record *r = &recs[g_reccount++];
    cs_strlcpy(r->type, type, sizeof r->type);
    cs_strlcpy(r->name, name, sizeof r->name);
    cs_strlcpy(r->value, value, sizeof r->value);
    r->ttl = ttl;
}

static void query_type(const char *name, int qtype, const char *type_name,
                       dns_record *recs)
{
    unsigned char answer[NS_PACKETSZ * 4];
    int len = res_query(name, C_IN, qtype, answer, sizeof answer);
    if (len < 0)
        return;
    ns_msg msg;
    if (ns_initparse(answer, len, &msg) < 0)
        return;
    int count = ns_msg_count(msg, ns_s_an);
    for (int i = 0; i < count; i++) {
        ns_rr rr;
        if (ns_parserr(&msg, ns_s_an, i, &rr) < 0)
            continue;
        char value[1024] = "";
        const unsigned char *rdata = ns_rr_rdata(rr);
        if (rr.type == ns_t_a && rr.rdlength == 4) {
            inet_ntop(AF_INET, rdata, value, sizeof value);
        } else if (rr.type == ns_t_aaaa && rr.rdlength == 16) {
            inet_ntop(AF_INET6, rdata, value, sizeof value);
        } else if (rr.type == ns_t_mx && rr.rdlength > 3) {
            char target[NS_MAXDNAME];
            unsigned int pref = ((unsigned)rdata[0] << 8) | rdata[1];
            if (dn_expand(ns_msg_base(msg), ns_msg_end(msg), rdata + 2, target,
                          sizeof target) >= 0)
                snprintf(value, sizeof value, "%u %.1000s", pref, target);
        } else if (rr.type == ns_t_txt && rr.rdlength > 0) {
            size_t pos = 0;
            for (int k = 0; k < rr.rdlength && pos + 1 < sizeof value;) {
                unsigned char l = rdata[k++];
                if (k + l > rr.rdlength)
                    break;
                size_t copy = l;
                if (pos + copy + 1 >= sizeof value)
                    copy = sizeof value - pos - 2;
                memcpy(value + pos, rdata + k, copy);
                pos += copy;
                k += l;
            }
            value[pos] = '\0';
        } else if (rr.type == ns_t_cname || rr.type == ns_t_ns ||
                   rr.type == ns_t_ptr) {
            char target[NS_MAXDNAME];
            if (dn_expand(ns_msg_base(msg), ns_msg_end(msg), rdata, target,
                          sizeof target) >= 0)
                cs_strlcpy(value, target, sizeof value);
        } else {
            continue;
        }
        add_record(recs, type_name, name, value, ns_rr_ttl(rr));
    }
}

int cs_cmd_net_dns(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)opt;
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift network dns NAME");
        return CS_EXIT_USAGE;
    }
    const char *name = pos[0];
    dns_record recs[MAX_RECS];
    g_reccount = 0;
    memset(recs, 0, sizeof recs);

    struct in_addr probe;
    bool is_ip = inet_pton(AF_INET, name, &probe) == 1;

    if (is_ip) {
        char host[NS_MAXDNAME];
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr = probe;
        if (getnameinfo((struct sockaddr *)&sa, sizeof sa, host, sizeof host,
                        NULL, 0, NI_NAMEREQD) == 0)
            add_record(recs, "PTR", name, host, 0);
        char addr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &probe, addr, sizeof addr);
        add_record(recs, "A", name, addr, 0);
    } else {
        res_init();
        query_type(name, ns_t_a, "A", recs);
        query_type(name, ns_t_aaaa, "AAAA", recs);
        query_type(name, ns_t_cname, "CNAME", recs);
        query_type(name, ns_t_mx, "MX", recs);
        query_type(name, ns_t_ns, "NS", recs);
        query_type(name, ns_t_txt, "TXT", recs);
    }

    /* Resolver configuration for context */
    char ns1[256] = "", ns2[256] = "";
    char *resolv = cs_read_file("/etc/resolv.conf", 65536, NULL);
    if (resolv) {
        char *save = NULL;
        for (char *line = strtok_r(resolv, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            if (cs_starts_with(line, "nameserver")) {
                char addr[128] = "";
                if (sscanf(line, "nameserver %127s", addr) == 1) {
                    if (!ns1[0])
                        cs_strlcpy(ns1, addr, sizeof ns1);
                    else if (!ns2[0])
                        cs_strlcpy(ns2, addr, sizeof ns2);
                }
            }
        }
        free(resolv);
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "dns");
        cs_json_str(ctx, "query", name);
        cs_json_str(ctx, "resolver", ns1[0] ? ns1 : NULL);
        cs_json_arr_begin(ctx, "records");
        for (size_t i = 0; i < g_reccount; i++) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "type", recs[i].type);
            cs_json_str(ctx, "name", recs[i].name);
            cs_json_str(ctx, "value", recs[i].value);
            cs_json_int(ctx, "ttl", recs[i].ttl);
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "DNS lookup: %s", name);
        if (ns1[0])
            cs_kv(ctx, "Resolver", "%s%s%s", ns1, ns2[0] ? ", " : "", ns2);
        if (g_reccount == 0) {
            cs_warn(ctx, "No records resolved (NXDOMAIN or resolver failure)");
            return CS_EXIT_OK;
        }
        cs_print(ctx, "  %s%-8s %-6s %s%s\n", cs_color(ctx, CS_C_BOLD), "TYPE",
                 "TTL", "VALUE", cs_color(ctx, CS_C_RESET));
        for (size_t i = 0; i < g_reccount; i++)
            cs_print(ctx, "  %-8s %-6u %s\n", recs[i].type, recs[i].ttl,
                     recs[i].value);
    }
    return CS_EXIT_OK;
}
