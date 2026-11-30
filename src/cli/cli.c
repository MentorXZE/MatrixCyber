/* CyberSift - command dispatch. SPDX-License-Identifier: MIT */
#include "cli/cli_internal.h"

#include "modules/files.h"
#include "modules/logs.h"
#include "modules/network.h"
#include "modules/password.h"
#include "modules/system.h"
#include "modules/vulnerability.h"
#include "modules/web.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

const cs_command cs_commands[] = {
    {"system", "info", "system info",
     "Kernel, distribution, CPU, memory and uptime overview",
     cs_cmd_system_info},
    {"system", "processes", "system processes [--all]",
     "Inspect running processes and flag suspicious executables",
     cs_cmd_system_processes},
    {"system", "fds", "system fds [PID]",
     "Inspect open file descriptors (all processes by default)",
     cs_cmd_system_fds},
    {"system", "listening", "system listening",
     "Detect listening TCP/UDP services and their owners",
     cs_cmd_system_listening},
    {"system", "permissions", "system permissions [PATH]",
     "Audit file permissions under a path (default: /etc)",
     cs_cmd_system_permissions},
    {"system", "suid", "system suid [PATH]",
     "Discover SUID/SGID binaries and flag risky ones",
     cs_cmd_system_suid},
    {"system", "config", "system config",
     "Check kernel and service security configuration",
     cs_cmd_system_config},
    {"system", "audit", "system audit",
     "Run a full local security audit",
     cs_cmd_system_audit},

    {"network", "interfaces", "network interfaces",
     "Show network interfaces, addresses and counters",
     cs_cmd_net_interfaces},
    {"network", "discover", "network discover CIDR",
     "Discover live hosts in a local network (authorized use only)",
     cs_cmd_net_discover},
    {"network", "ports", "network ports HOST [--ports SPEC]",
     "TCP connect port scan with service identification",
     cs_cmd_net_ports},
    {"network", "services", "network services HOST --ports SPEC",
     "Identify exposed services and grab banners",
     cs_cmd_net_services},
    {"network", "dns", "network dns NAME",
     "Resolve A/AAAA/PTR/MX/TXT records",
     cs_cmd_net_dns},
    {"network", "diag", "network diag",
     "Connectivity diagnostics: route, DNS, latency",
     cs_cmd_net_diag},
    {"network", "capture", "network capture [--iface IF] [--count N] [--ports SPEC]",
     "Live packet capture summary via libpcap (root; optional build)",
     cs_cmd_net_capture},

    {"vulnerability", "cve", "vulnerability cve CVE-ID",
     "Look up CVE details from the NVD API",
     cs_cmd_vuln_cve},
    {"vulnerability", "inventory", "vulnerability inventory [--all]",
     "Build a software version inventory (dpkg)",
     cs_cmd_vuln_inventory},
    {"vulnerability", "match", "vulnerability match [--db FILE]",
     "Match installed software against an advisory database",
     cs_cmd_vuln_match},

    {"password", "audit", "password audit [--file WORDLIST]",
     "Analyze password strength and weaknesses",
     cs_cmd_password_audit},
    {"password", "generate", "password generate [--length N] [--count N]",
     "Generate cryptographically secure passwords",
     cs_cmd_password_generate},

    {"file", "hash", "file hash PATH...",
     "Compute SHA-256 hashes with file metadata",
     cs_cmd_file_hash},
    {"file", "integrity", "file integrity PATH [--manifest FILE] [--create]",
     "Create or verify a file integrity manifest",
     cs_cmd_file_integrity},
    {"file", "permissions", "file permissions PATH",
     "Audit permissions of a file or directory",
     cs_cmd_file_permissions},
    {"file", "metadata", "file metadata PATH [--depth N]",
     "Detect suspicious file metadata and placement",
     cs_cmd_file_metadata},

    {"web", "headers", "web headers URL",
     "Analyze HTTP security headers",
     cs_cmd_web_headers},
    {"web", "tls", "web tls HOST[:PORT]",
     "Inspect TLS certificate and protocol configuration",
     cs_cmd_web_tls},
    {"web", "url", "web url URL",
     "Analyze URL structure for risky patterns",
     cs_cmd_web_url},
    {"web", "config", "web config URL",
     "Full web security configuration audit",
     cs_cmd_web_config},

    {"logs", "analyze", "logs analyze [--file LOGFILE]",
     "Analyze Linux authentication logs for intrusions",
     cs_cmd_logs_analyze},

    {NULL, NULL, NULL, NULL, NULL}
};

typedef struct {
    const char *alias;
    const char *group;
    const char *name;
} cs_alias;

static const cs_alias cs_aliases[] = {
    {"scan", "network", "discover"},
    {"cve", "vulnerability", "cve"},
    {"hash", "file", "hash"},
    {NULL, NULL, NULL}
};

static bool g_want_help;
static bool g_want_version;

static int usage_error(const char *what, const char *arg)
{
    fprintf(stderr, "%s: ", CS_NAME);
    if (arg)
        fprintf(stderr, "%s '%s'\n", what, arg);
    else
        fprintf(stderr, "%s\n", what);
    fprintf(stderr, "Try 'cybersift --help' for usage.\n");
    return CS_EXIT_USAGE;
}

static int parse_args(int argc, char **argv, cs_opts *opt, char **pos, int *npos,
                      int maxpos)
{
    for (int i = 1; i < argc; i++) {
        char *arg = argv[i];
        if (arg[0] != '-' || arg[1] == '\0') {
            if (*npos >= maxpos)
                return -3;
            pos[(*npos)++] = arg;
            continue;
        }
        char namebuf[64];
        const char *name = arg;
        const char *value = NULL;
        char *eq = strchr(arg, '=');
        if (eq) {
            size_t n = (size_t)(eq - arg);
            if (n >= sizeof namebuf)
                return -1;
            memcpy(namebuf, arg, n);
            namebuf[n] = '\0';
            name = namebuf;
            value = eq + 1;
        }
#define NEED_VALUE()                                        \
    do {                                                    \
        if (!value) {                                       \
            if (i + 1 >= argc)                              \
                return -2;                                  \
            value = argv[++i];                              \
        }                                                   \
    } while (0)

        if (!strcmp(name, "-h") || !strcmp(name, "--help")) {
            g_want_help = true;
        } else if (!strcmp(name, "-V") || !strcmp(name, "--version")) {
            g_want_version = true;
        } else if (!strcmp(name, "-j") || !strcmp(name, "--json")) {
            opt->json = true;
        } else if (!strcmp(name, "-v") || !strcmp(name, "--verbose")) {
            opt->verbose = true;
        } else if (!strcmp(name, "--no-color")) {
            opt->no_color = true;
        } else if (!strcmp(name, "-y") || !strcmp(name, "--yes")) {
            opt->assume_yes = true;
        } else if (!strcmp(name, "--all")) {
            opt->all = true;
        } else if (!strcmp(name, "--create")) {
            opt->create = true;
        } else if (!strcmp(name, "--stdin")) {
            opt->stdin_input = true;
        } else if (!strcmp(name, "--report")) {
            NEED_VALUE();
            opt->report = value;
        } else if (!strcmp(name, "--file")) {
            NEED_VALUE();
            opt->file = value;
        } else if (!strcmp(name, "--manifest")) {
            NEED_VALUE();
            opt->manifest = value;
        } else if (!strcmp(name, "--db")) {
            NEED_VALUE();
            opt->db = value;
        } else if (!strcmp(name, "--ports")) {
            NEED_VALUE();
            opt->ports = value;
        } else if (!strcmp(name, "--iface") || !strcmp(name, "-i")) {
            NEED_VALUE();
            opt->iface = value;
        } else if (!strcmp(name, "--username")) {
            NEED_VALUE();
            opt->username = value;
        } else if (!strcmp(name, "--timeout")) {
            NEED_VALUE();
            long v = 0;
            if (!cs_parse_int(value, &v) || v < 1 || v > 3600)
                return -4;
            opt->timeout = (int)v;
        } else if (!strcmp(name, "--depth")) {
            NEED_VALUE();
            long v = 0;
            if (!cs_parse_int(value, &v) || v < 0 || v > 64)
                return -4;
            opt->depth = (int)v;
        } else if (!strcmp(name, "--length")) {
            NEED_VALUE();
            long v = 0;
            if (!cs_parse_int(value, &v) || v < 4 || v > 4096)
                return -4;
            opt->length = (int)v;
        } else if (!strcmp(name, "--count")) {
            NEED_VALUE();
            long v = 0;
            if (!cs_parse_int(value, &v) || v < 1 || v > 100000)
                return -4;
            opt->count = (int)v;
        } else {
            return -1;
        }
#undef NEED_VALUE
    }
    return 0;
}

static const cs_command *find_command(const char *group, const char *name)
{
    for (size_t i = 0; cs_commands[i].group; i++)
        if (!strcmp(cs_commands[i].group, group) &&
            !strcmp(cs_commands[i].name, name))
            return &cs_commands[i];
    return NULL;
}

static const cs_alias *find_alias(const char *alias)
{
    for (size_t i = 0; cs_aliases[i].alias; i++)
        if (!strcmp(cs_aliases[i].alias, alias))
            return &cs_aliases[i];
    return NULL;
}

static bool group_exists(const char *group)
{
    for (size_t i = 0; cs_commands[i].group; i++)
        if (!strcmp(cs_commands[i].group, group))
            return true;
    return false;
}

int cs_cli_run(int argc, char **argv)
{
    cs_opts opt;
    memset(&opt, 0, sizeof opt);
    opt.timeout = 10;
    opt.depth = -1;

    char *pos[64];
    int npos = 0;
    int prc = parse_args(argc, argv, &opt, pos, &npos, 64);
    if (prc == -1)
        return usage_error("unknown option", NULL);
    if (prc == -2)
        return usage_error("option requires a value", NULL);
    if (prc == -3)
        return usage_error("too many arguments", NULL);
    if (prc == -4)
        return usage_error("invalid numeric option value", NULL);

    if (g_want_version) {
        cs_print_version();
        return CS_EXIT_OK;
    }
    if (npos == 0) {
        cs_print_help();
        return g_want_help ? CS_EXIT_OK : CS_EXIT_USAGE;
    }

    const cs_command *cmd = NULL;
    int consumed = 2;
    const char *first = pos[0];

    if (!strcmp(first, "help")) {
        if (npos == 1) {
            cs_print_help();
            return CS_EXIT_OK;
        }
        if (npos >= 3 && cs_print_command_help(pos[1], pos[2]))
            return CS_EXIT_OK;
        if (group_exists(pos[1])) {
            cs_print_module_help(pos[1]);
            return CS_EXIT_OK;
        }
        return usage_error("no such module", pos[1]);
    }

    if (npos >= 2)
        cmd = find_command(pos[0], pos[1]);
    if (!cmd) {
        const cs_alias *a = find_alias(pos[0]);
        if (a) {
            cmd = find_command(a->group, a->name);
            consumed = 1;
        }
    }
    if (!cmd) {
        if (group_exists(pos[0])) {
            cs_print_module_help(pos[0]);
            return CS_EXIT_USAGE;
        }
        return usage_error("unknown command", pos[0]);
    }

    if (g_want_help) {
        cs_print_command_help(cmd->group, cmd->name);
        return CS_EXIT_OK;
    }

    cs_ctx ctx;
    cs_ctx_init(&ctx, &opt);
    if (opt.report) {
        FILE *fp = fopen(opt.report, "w");
        if (!fp) {
            cs_error(&ctx, "cannot open report file '%s'", opt.report);
            cs_ctx_close(&ctx);
            return CS_EXIT_ERROR;
        }
        ctx.report = fp;
    }

    int rc = cmd->fn(&ctx, &opt, npos - consumed, pos + consumed);
    cs_ctx_close(&ctx);
    return rc;
}
