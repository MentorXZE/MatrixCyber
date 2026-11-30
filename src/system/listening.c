/* CyberSift - listening socket detection. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    unsigned long inode;
    int pid;
    char comm[64];
} cs_inode_owner;

static cs_inode_owner *g_owners;
static size_t g_nowner, g_capowner;

static void owner_add(unsigned long inode, int pid, const char *comm)
{
    if (g_nowner == g_capowner) {
        size_t ncap = g_capowner ? g_capowner * 2 : 256;
        cs_inode_owner *nv = realloc(g_owners, ncap * sizeof *nv);
        if (!nv)
            return;
        g_owners = nv;
        g_capowner = ncap;
    }
    g_owners[g_nowner].inode = inode;
    g_owners[g_nowner].pid = pid;
    cs_strlcpy(g_owners[g_nowner].comm, comm ? comm : "", 64);
    g_nowner++;
}

static void build_owner_map(void)
{
    free(g_owners);
    g_owners = NULL;
    g_nowner = g_capowner = 0;
    DIR *proc = opendir("/proc");
    if (!proc)
        return;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        bool num = ent->d_name[0] != '\0';
        for (const char *c = ent->d_name; *c; c++)
            if (!isdigit((unsigned char)*c))
                num = false;
        if (!num)
            continue;
        int pid = atoi(ent->d_name);
        char comm[64] = "";
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/comm", pid);
        char *c = cs_read_file(path, 128, NULL);
        if (c) {
            cs_trim(c);
            cs_strlcpy(comm, c, sizeof comm);
            free(c);
        }
        snprintf(path, sizeof path, "/proc/%d/fd", pid);
        DIR *fdd = opendir(path);
        if (!fdd)
            continue;
        struct dirent *fe;
        while ((fe = readdir(fdd)) != NULL) {
            if (fe->d_name[0] < '0' || fe->d_name[0] > '9')
                continue;
            char fpath[96], link[128];
            snprintf(fpath, sizeof fpath, "/proc/%d/fd/%.40s", pid,
                     fe->d_name);
            ssize_t n = readlink(fpath, link, sizeof link - 1);
            if (n <= 0)
                continue;
            link[n] = '\0';
            if (cs_starts_with(link, "socket:[")) {
                unsigned long inode = strtoul(link + 8, NULL, 10);
                if (inode)
                    owner_add(inode, pid, comm);
            }
        }
        closedir(fdd);
    }
    closedir(proc);
}

static const char *owner_for(unsigned long inode, int *pid, char *comm,
                             size_t commlen)
{
    for (size_t i = 0; i < g_nowner; i++) {
        if (g_owners[i].inode == inode) {
            *pid = g_owners[i].pid;
            cs_strlcpy(comm, g_owners[i].comm, commlen);
            return comm;
        }
    }
    *pid = 0;
    comm[0] = '\0';
    return NULL;
}

static void list_add(cs_socket_list *l, const cs_socket_info *s)
{
    if (l->n == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 32;
        cs_socket_info *nv = realloc(l->v, ncap * sizeof *nv);
        if (!nv)
            return;
        l->v = nv;
        l->cap = ncap;
    }
    l->v[l->n++] = *s;
}

static void parse_net_file(const char *path, int family, const char *proto,
                           bool only_listen, cs_socket_list *out)
{
    char *text = cs_read_file(path, 1024 * 1024, NULL);
    if (!text)
        return;
    char *save = NULL;
    bool header = true;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (header) {
            header = false;
            continue;
        }
        char lhex[80], rhex[80];
        unsigned lport = 0, rport = 0, state = 0;
        unsigned long inode = 0;
        int n = sscanf(line,
                       "%*d: %79[0-9A-Fa-f]:%x %79[0-9A-Fa-f]:%x %x "
                       "%*x:%*x %*x:%*x %*x %*u %*u %lu",
                       lhex, &lport, rhex, &rport, &state, &inode);
        if (n != 6)
            continue;
        if (only_listen && state != 0x0A)
            continue;
        if (inode == 0)
            continue;
        cs_socket_info s;
        memset(&s, 0, sizeof s);
        cs_strlcpy(s.proto, proto, sizeof s.proto);
        cs_decode_proc_addr(lhex, family, s.laddr, sizeof s.laddr);
        s.lport = (int)lport;
        s.inode = inode;
        list_add(out, &s);
    }
    free(text);
}

int cs_sys_collect_sockets(cs_socket_list *out)
{
    memset(out, 0, sizeof *out);
    build_owner_map();
    parse_net_file("/proc/net/tcp", AF_INET, "tcp", true, out);
    parse_net_file("/proc/net/tcp6", AF_INET6, "tcp6", true, out);
    parse_net_file("/proc/net/udp", AF_INET, "udp", false, out);
    parse_net_file("/proc/net/udp6", AF_INET6, "udp6", false, out);
    for (size_t i = 0; i < out->n; i++) {
        char comm[64];
        int pid = 0;
        if (owner_for(out->v[i].inode, &pid, comm, sizeof comm)) {
            out->v[i].pid = pid;
            cs_strlcpy(out->v[i].comm, comm, sizeof out->v[i].comm);
        }
    }
    return (int)out->n;
}

void cs_socket_list_free(cs_socket_list *l)
{
    free(l->v);
    l->v = NULL;
    l->n = l->cap = 0;
}

static int cmp_socket(const void *a, const void *b)
{
    const cs_socket_info *x = a, *y = b;
    int c = strcmp(x->proto, y->proto);
    if (c)
        return c;
    return x->lport - y->lport;
}

static bool is_exposed(const char *laddr)
{
    return !strcmp(laddr, "0.0.0.0") || !strcmp(laddr, "::");
}

static bool risky_port(int port)
{
    switch (port) {
    case 21: case 23: case 25: case 111: case 135: case 139: case 445:
    case 512: case 513: case 514: case 2049: case 2375: case 3306:
    case 5432: case 5900: case 6379: case 9200: case 11211: case 27017:
        return true;
    default:
        return false;
    }
}

void cs_sys_collect_exposure(cs_findings *f, cs_ctx *ctx)
{
    (void)ctx;
    cs_socket_list list;
    cs_sys_collect_sockets(&list);
    for (size_t i = 0; i < list.n; i++) {
        cs_socket_info *s = &list.v[i];
        if (!is_exposed(s->laddr) || !risky_port(s->lport))
            continue;
        char detail[256];
        snprintf(detail, sizeof detail,
                 "%s port %d (%s) is bound to all interfaces%s%s", s->proto,
                 s->lport, cs_service_for_port(s->lport),
                 s->comm[0] ? ", owner " : "", s->comm);
        cs_findings_add(f, CS_SEV_HIGH,
                        "Sensitive service exposed on all interfaces", detail,
                        "Bind the service to a management interface, restrict "
                        "it with a firewall, or disable it.",
                        NULL);
    }
    cs_socket_list_free(&list);
}

int cs_cmd_system_listening(cs_ctx *ctx, const cs_opts *opt, int npos,
                            char **pos)
{
    (void)opt;
    (void)npos;
    (void)pos;

    cs_socket_list list;
    cs_sys_collect_sockets(&list);
    qsort(list.v, list.n, sizeof *list.v, cmp_socket);

    cs_findings findings;
    cs_findings_init(&findings);
    size_t exposed = 0;
    for (size_t i = 0; i < list.n; i++) {
        cs_socket_info *s = &list.v[i];
        if (!is_exposed(s->laddr))
            continue;
        exposed++;
        if (risky_port(s->lport)) {
            char detail[320];
            snprintf(detail, sizeof detail,
                     "%s port %d (%.40s) is bound to all interfaces%.20s%.60s",
                     s->proto, s->lport, cs_service_for_port(s->lport),
                     s->comm[0] ? ", owner " : "", s->comm);
            cs_findings_add(&findings, CS_SEV_HIGH,
                            "Sensitive service exposed on all interfaces",
                            detail,
                            "Bind the service to a management interface, "
                            "restrict it with a firewall, or disable it.",
                            NULL);
        }
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "listening");
        cs_json_int(ctx, "sockets", (long long)list.n);
        cs_json_int(ctx, "exposed", (long long)exposed);
        cs_json_arr_begin(ctx, "sockets");
        for (size_t i = 0; i < list.n; i++) {
            cs_socket_info *s = &list.v[i];
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "protocol", s->proto);
            cs_json_str(ctx, "address", s->laddr);
            cs_json_int(ctx, "port", s->lport);
            cs_json_str(ctx, "service", cs_service_for_port(s->lport));
            cs_json_bool(ctx, "exposed", is_exposed(s->laddr));
            if (s->pid) {
                cs_json_int(ctx, "pid", s->pid);
                cs_json_str(ctx, "process", s->comm);
            } else {
                cs_json_null(ctx, "pid");
                cs_json_null(ctx, "process");
            }
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Listening services (%zu)", list.n);
        if (list.n == 0) {
            cs_info(ctx, "No listening TCP/UDP sockets found in /proc/net");
        } else {
            cs_print(ctx, "  %s%-6s %-26s %-6s %-16s %-5s %s%s\n",
                     cs_color(ctx, CS_C_BOLD), "PROTO", "ADDRESS", "PORT",
                     "SERVICE", "PID", "PROCESS", cs_color(ctx, CS_C_RESET));
            for (size_t i = 0; i < list.n; i++) {
                cs_socket_info *s = &list.v[i];
                char addr[80];
                snprintf(addr, sizeof addr, "%s%s", s->laddr,
                         is_exposed(s->laddr) ? " (*)" : "");
                if (s->pid)
                    cs_print(ctx, "  %-6s %-26s %-6d %-16s %-5d %s\n", s->proto,
                             addr, s->lport, cs_service_for_port(s->lport),
                             s->pid, s->comm);
                else
                    cs_print(ctx, "  %-6s %-26s %-6d %-16s %-5s %s\n", s->proto,
                             addr, s->lport, cs_service_for_port(s->lport), "-",
                             "(not visible)");
            }
            if (exposed)
                cs_warn(ctx, "%zu socket(s) bound to all interfaces (*)", exposed);
            if (!cs_is_root())
                cs_info(ctx, "Run as root to map every socket to its process");
        }
        cs_findings_print(ctx, &findings, "Exposure findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    cs_socket_list_free(&list);
    return CS_EXIT_OK;
}
