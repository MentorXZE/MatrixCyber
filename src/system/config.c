/* CyberSift - Linux security configuration checks. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct {
    char name[80];
    char status[12];
    cs_severity sev;
    char detail[320];
    char fix[320];
} cs_check;

static void check_add(cs_check *list, size_t *n, size_t max, const char *name,
                      const char *status, cs_severity sev, const char *detail,
                      const char *fix)
{
    if (*n >= max)
        return;
    cs_check *c = &list[*n];
    memset(c, 0, sizeof *c);
    cs_strlcpy(c->name, name, sizeof c->name);
    cs_strlcpy(c->status, status, sizeof c->status);
    c->sev = sev;
    cs_strlcpy(c->detail, detail, sizeof c->detail);
    cs_strlcpy(c->fix, fix, sizeof c->fix);
    (*n)++;
}

static bool sysctl_long(const char *name, long *out)
{
    char path[256];
    snprintf(path, sizeof path, "/proc/sys/%s", name);
    for (char *p = path + strlen("/proc/sys/"); *p; p++)
        if (*p == '.')
            *p = '/';
    char *text = cs_read_file(path, 1024, NULL);
    if (!text)
        return false;
    cs_trim(text);
    bool ok = cs_parse_int(text, out);
    free(text);
    return ok;
}

static char *read_trimmed(const char *path, size_t max)
{
    char *text = cs_read_file(path, max, NULL);
    if (!text)
        return NULL;
    cs_trim(text);
    return text;
}

/* 0 = file missing, 1 = found, 2 = key not configured */
static int sshd_lookup(const char *key, char *out, size_t len)
{
    char *text = cs_read_file("/etc/ssh/sshd_config", 1 << 20, NULL);
    if (!text)
        return 0;
    out[0] = '\0';
    int rc = 2;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '#' || *p == '\0')
            continue;
        char *space = p;
        while (*space && *space != ' ' && *space != '\t')
            space++;
        char saved = *space;
        *space = '\0';
        bool match = cs_strcasecmp(p, key) == 0;
        *space = saved;
        if (!match)
            continue;
        char *v = space;
        while (*v == ' ' || *v == '\t')
            v++;
        cs_strlcpy(out, v, len);
        cs_trim(out);
        rc = 1;
        break;
    }
    free(text);
    return rc;
}

static int count_empty_passwords(void)
{
    char *text = cs_read_file("/etc/shadow", 4 << 20, NULL);
    if (!text)
        return -1;
    int count = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (line[0] == '#' || line[0] == '+' || line[0] == '-')
            continue;
        char *colon = strchr(line, ':');
        if (!colon)
            continue;
        char *pass = colon + 1;
        if (*pass == ':')
            count++;
    }
    free(text);
    return count;
}

typedef struct {
    size_t count;
    char first[256];
} ww_state;

static int ww_cb(const char *path, const struct stat *sb, void *user)
{
    ww_state *st = user;
    if (sb->st_mode & S_IWOTH) {
        if (st->count == 0)
            cs_strlcpy(st->first, path, sizeof st->first);
        st->count++;
    }
    return 0;
}

static size_t run_checks(cs_check *checks, size_t max)
{
    size_t n = 0;
    long v = 0;
    char detail[320];

    if (sysctl_long("kernel.randomize_va_space", &v)) {
        snprintf(detail, sizeof detail, "kernel.randomize_va_space = %ld", v);
        check_add(checks, &n, max, "Address space randomization (ASLR)",
                  v >= 2 ? "PASS" : "FAIL", CS_SEV_HIGH, detail,
                  "Set kernel.randomize_va_space=2 in /etc/sysctl.d/.");
    } else {
        check_add(checks, &n, max, "Address space randomization (ASLR)",
                  "UNKNOWN", CS_SEV_HIGH, "sysctl not readable", "");
    }

    if (sysctl_long("kernel.kptr_restrict", &v)) {
        snprintf(detail, sizeof detail, "kernel.kptr_restrict = %ld", v);
        check_add(checks, &n, max, "Kernel pointer restriction",
                  v >= 1 ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set kernel.kptr_restrict=1 or 2.");
    } else {
        check_add(checks, &n, max, "Kernel pointer restriction", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    if (sysctl_long("kernel.dmesg_restrict", &v)) {
        snprintf(detail, sizeof detail, "kernel.dmesg_restrict = %ld", v);
        check_add(checks, &n, max, "dmesg access restriction",
                  v == 1 ? "PASS" : "FAIL", CS_SEV_LOW, detail,
                  "Set kernel.dmesg_restrict=1.");
    } else {
        check_add(checks, &n, max, "dmesg access restriction", "UNKNOWN",
                  CS_SEV_LOW, "sysctl not readable", "");
    }

    if (sysctl_long("net.ipv4.ip_forward", &v)) {
        snprintf(detail, sizeof detail, "net.ipv4.ip_forward = %ld", v);
        check_add(checks, &n, max, "IP forwarding disabled",
                  v == 0 ? "PASS" : "WARN", CS_SEV_MEDIUM, detail,
                  "Set net.ipv4.ip_forward=0 on workstations and servers that "
                  "do not route traffic.");
    } else {
        check_add(checks, &n, max, "IP forwarding disabled", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    if (sysctl_long("net.ipv4.tcp_syncookies", &v)) {
        snprintf(detail, sizeof detail, "net.ipv4.tcp_syncookies = %ld", v);
        check_add(checks, &n, max, "SYN flood protection",
                  v == 1 ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set net.ipv4.tcp_syncookies=1.");
    } else {
        check_add(checks, &n, max, "SYN flood protection", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    if (sysctl_long("net.ipv4.conf.all.rp_filter", &v)) {
        snprintf(detail, sizeof detail, "net.ipv4.conf.all.rp_filter = %ld", v);
        check_add(checks, &n, max, "Reverse path filtering",
                  v >= 1 ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set net.ipv4.conf.all.rp_filter=1.");
    } else {
        check_add(checks, &n, max, "Reverse path filtering", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    if (sysctl_long("net.ipv4.conf.all.accept_redirects", &v)) {
        snprintf(detail, sizeof detail,
                 "net.ipv4.conf.all.accept_redirects = %ld", v);
        check_add(checks, &n, max, "ICMP redirects rejected",
                  v == 0 ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set net.ipv4.conf.all.accept_redirects=0.");
    } else {
        check_add(checks, &n, max, "ICMP redirects rejected", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    if (sysctl_long("net.ipv4.conf.all.accept_source_route", &v)) {
        snprintf(detail, sizeof detail,
                 "net.ipv4.conf.all.accept_source_route = %ld", v);
        check_add(checks, &n, max, "Source routing disabled",
                  v == 0 ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set net.ipv4.conf.all.accept_source_route=0.");
    } else {
        check_add(checks, &n, max, "Source routing disabled", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    if (sysctl_long("fs.suid_dumpable", &v)) {
        snprintf(detail, sizeof detail, "fs.suid_dumpable = %ld", v);
        check_add(checks, &n, max, "SUID core dumps disabled",
                  v == 0 ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set fs.suid_dumpable=0 to prevent leaking privileged memory.");
    } else {
        check_add(checks, &n, max, "SUID core dumps disabled", "UNKNOWN",
                  CS_SEV_MEDIUM, "sysctl not readable", "");
    }

    struct stat sb;
    if (stat("/etc/shadow", &sb) == 0) {
        mode_t bad = sb.st_mode & 077;
        snprintf(detail, sizeof detail, "mode %04o, owner uid %u",
                 (unsigned)(sb.st_mode & 0777), (unsigned)sb.st_uid);
        check_add(checks, &n, max, "/etc/shadow permissions",
                  bad == 0 ? "PASS" : "FAIL", CS_SEV_HIGH, detail,
                  "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow");
    } else {
        check_add(checks, &n, max, "/etc/shadow permissions", "UNKNOWN",
                  CS_SEV_HIGH, "cannot stat /etc/shadow", "");
    }

    int empty = count_empty_passwords();
    if (empty < 0) {
        check_add(checks, &n, max, "Passwordless accounts", "UNKNOWN",
                  CS_SEV_CRITICAL, "/etc/shadow is not readable (run as root)",
                  "");
    } else {
        snprintf(detail, sizeof detail, "%d account(s) without a password",
                 empty);
        check_add(checks, &n, max, "Passwordless accounts",
                  empty == 0 ? "PASS" : "FAIL", CS_SEV_CRITICAL, detail,
                  "Lock or set a password for every account with an empty "
                  "password field: passwd -l USER");
    }

    char value[128];
    int r = sshd_lookup("PermitRootLogin", value, sizeof value);
    if (r == 0) {
        check_add(checks, &n, max, "SSH root login", "UNKNOWN", CS_SEV_MEDIUM,
                  "sshd_config not found (OpenSSH not installed?)", "");
    } else if (r == 2) {
        check_add(checks, &n, max, "SSH root login", "WARN", CS_SEV_MEDIUM,
                  "PermitRootLogin not set; OpenSSH default is "
                  "prohibit-password",
                  "Set 'PermitRootLogin no' in /etc/ssh/sshd_config.");
    } else {
        bool no = cs_strcasecmp(value, "no") == 0;
        snprintf(detail, sizeof detail, "PermitRootLogin %s", value);
        check_add(checks, &n, max, "SSH root login", no ? "PASS" : "WARN",
                  CS_SEV_MEDIUM, detail,
                  "Set 'PermitRootLogin no' and use sudo for administration.");
    }

    r = sshd_lookup("PasswordAuthentication", value, sizeof value);
    if (r == 1) {
        bool no = cs_strcasecmp(value, "no") == 0;
        snprintf(detail, sizeof detail, "PasswordAuthentication %s", value);
        check_add(checks, &n, max, "SSH password authentication",
                  no ? "PASS" : "WARN", CS_SEV_MEDIUM, detail,
                  "Prefer public-key authentication and set "
                  "'PasswordAuthentication no'.");
    }

    r = sshd_lookup("PermitEmptyPasswords", value, sizeof value);
    if (r == 1) {
        bool no = cs_strcasecmp(value, "no") == 0;
        snprintf(detail, sizeof detail, "PermitEmptyPasswords %s", value);
        check_add(checks, &n, max, "SSH empty passwords", no ? "PASS" : "FAIL",
                  CS_SEV_CRITICAL, detail,
                  "Set 'PermitEmptyPasswords no'.");
    }

    char *tables = read_trimmed("/proc/net/ip_tables_names", 4096);
    char *tables6 = read_trimmed("/proc/net/ip6_tables_names", 4096);
    bool fw_rules = (tables && *tables) || (tables6 && *tables6);
    free(tables);
    free(tables6);
    if (fw_rules) {
        check_add(checks, &n, max, "Host firewall", "PASS", CS_SEV_MEDIUM,
                  "iptables/ip6tables rules are loaded", "");
    } else {
        check_add(checks, &n, max, "Host firewall", "UNKNOWN", CS_SEV_LOW,
                  "no iptables rules visible (nftables/firewalld are not "
                  "inspected here)",
                  "Verify with 'nft list ruleset' or 'ufw status' that a "
                  "default-deny policy is active.");
    }

    ww_state ww = {0};
    cs_walk("/etc", 2, ww_cb, &ww);
    if (ww.count == 0) {
        check_add(checks, &n, max, "World-writable files in /etc", "PASS",
                  CS_SEV_HIGH, "none found (depth 2)", "");
    } else {
        snprintf(detail, sizeof detail, "%zu entr%s, first: %s", ww.count,
                 ww.count == 1 ? "y" : "ies", ww.first);
        check_add(checks, &n, max, "World-writable files in /etc", "FAIL",
                  CS_SEV_HIGH, detail,
                  "Remove world-write permission from configuration files.");
    }

    char *sudoers = cs_read_file("/etc/sudoers", 1 << 20, NULL);
    if (sudoers) {
        bool nopass = cs_contains_ci(sudoers, "NOPASSWD:");
        free(sudoers);
        check_add(checks, &n, max, "sudo password requirement",
                  nopass ? "WARN" : "PASS", CS_SEV_MEDIUM,
                  nopass ? "NOPASSWD entries found in /etc/sudoers"
                         : "no NOPASSWD entries",
                  "Require a password for sudo unless strictly necessary.");
    }

    char *defs = cs_read_file("/etc/login.defs", 1 << 20, NULL);
    if (defs) {
        char *save = NULL;
        for (char *line = strtok_r(defs, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char *p = line;
            while (*p == ' ' || *p == '\t')
                p++;
            if (strncmp(p, "PASS_MAX_DAYS", 13) != 0)
                continue;
            char *sp = strchr(p, ' ');
            if (!sp)
                sp = strchr(p, '\t');
            if (!sp)
                break;
            long days = 0;
            if (cs_parse_int(sp + 1, &days) && days >= 0) {
                snprintf(detail, sizeof detail, "PASS_MAX_DAYS = %ld", days);
                check_add(checks, &n, max, "Password aging",
                          (days > 0 && days <= 365) ? "PASS" : "WARN",
                          CS_SEV_LOW, detail,
                          "Set PASS_MAX_DAYS to 90-365 in /etc/login.defs.");
            }
            break;
        }
        free(defs);
    }

    char *aa = read_trimmed("/sys/module/apparmor/parameters/enabled", 64);
    bool apparmor = aa && (aa[0] == 'Y' || aa[0] == 'y');
    free(aa);
    bool selinux = cs_file_exists("/sys/fs/selinux/enforce");
    char *enforce = selinux ? read_trimmed("/sys/fs/selinux/enforce", 64) : NULL;
    bool selinux_on = enforce && enforce[0] == '1';
    free(enforce);
    snprintf(detail, sizeof detail, "AppArmor: %s, SELinux: %s",
             apparmor ? "enabled" : "not detected",
             selinux ? (selinux_on ? "enforcing" : "permissive/disabled")
                     : "not detected");
    check_add(checks, &n, max, "Mandatory access control",
              (apparmor || selinux_on) ? "PASS" : "WARN", CS_SEV_LOW, detail,
              "Enable AppArmor or SELinux to confine services.");

    if (stat("/tmp", &sb) == 0) {
        bool sticky = (sb.st_mode & S_ISVTX) != 0;
        bool ww_tmp = (sb.st_mode & S_IWOTH) != 0;
        snprintf(detail, sizeof detail, "mode %04o", (unsigned)(sb.st_mode & 07777));
        check_add(checks, &n, max, "/tmp sticky bit",
                  (!ww_tmp || sticky) ? "PASS" : "FAIL", CS_SEV_MEDIUM, detail,
                  "Set the sticky bit: chmod 1777 /tmp");
    }

    return n;
}

void cs_sys_collect_config(cs_findings *f, cs_ctx *ctx)
{
    (void)ctx;
    cs_check checks[32];
    size_t n = run_checks(checks, 32);
    for (size_t i = 0; i < n; i++) {
        if (!strcmp(checks[i].status, "FAIL") ||
            !strcmp(checks[i].status, "WARN"))
            cs_findings_add(f, checks[i].sev, checks[i].name, checks[i].detail,
                            checks[i].fix, NULL);
    }
}

int cs_cmd_system_config(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)opt;
    (void)npos;
    (void)pos;
    cs_check checks[32];
    size_t n = run_checks(checks, 32);

    cs_findings findings;
    cs_findings_init(&findings);
    size_t fail = 0, warn = 0;
    for (size_t i = 0; i < n; i++) {
        if (!strcmp(checks[i].status, "FAIL") ||
            !strcmp(checks[i].status, "WARN")) {
            cs_findings_add(&findings, checks[i].sev, checks[i].name,
                            checks[i].detail, checks[i].fix, NULL);
            if (!strcmp(checks[i].status, "FAIL"))
                fail++;
            else
                warn++;
        }
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "config");
        cs_json_int(ctx, "checks", (long long)n);
        cs_json_int(ctx, "failed", (long long)fail);
        cs_json_int(ctx, "warnings", (long long)warn);
        cs_json_arr_begin(ctx, "results");
        for (size_t i = 0; i < n; i++) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "check", checks[i].name);
            cs_json_str(ctx, "status", checks[i].status);
            cs_json_str(ctx, "severity", cs_severity_name(checks[i].sev));
            cs_json_str(ctx, "detail", checks[i].detail);
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
        cs_findings_free(&findings);
        return CS_EXIT_OK;
    }

    cs_banner(ctx);
    cs_section(ctx, "Security configuration checks");
    cs_print(ctx, "  %-38s %-8s %s\n", "CHECK", "STATUS", "DETAIL");
    for (size_t i = 0; i < n; i++) {
        const char *color = CS_C_GREEN;
        if (!strcmp(checks[i].status, "FAIL"))
            color = CS_C_RED;
        else if (!strcmp(checks[i].status, "WARN"))
            color = CS_C_YELLOW;
        else if (!strcmp(checks[i].status, "UNKNOWN"))
            color = CS_C_DIM;
        cs_print(ctx, "  %-38.38s %s%-8s%s %s\n", checks[i].name,
                 cs_color(ctx, color), checks[i].status,
                 cs_color(ctx, CS_C_RESET), checks[i].detail);
    }
    cs_findings_print(ctx, &findings, "Configuration findings");
    cs_findings_summary(ctx, &findings);
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
