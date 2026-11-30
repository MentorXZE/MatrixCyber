/* CyberSift - Linux system information. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>

static void read_os_release(char *pretty, size_t plen)
{
    snprintf(pretty, plen, "unknown");
    char *text = cs_read_file("/etc/os-release", 65536, NULL);
    if (!text)
        text = cs_read_file("/usr/lib/os-release", 65536, NULL);
    if (!text)
        return;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (cs_starts_with(line, "PRETTY_NAME=")) {
            char *v = line + strlen("PRETTY_NAME=");
            if (*v == '"') {
                v++;
                char *q = strrchr(v, '"');
                if (q)
                    *q = '\0';
            }
            cs_strlcpy(pretty, v, plen);
            break;
        }
    }
    free(text);
}

static void read_cpu_model(char *buf, size_t len)
{
    snprintf(buf, len, "unknown");
    char *text = cs_read_file("/proc/cpuinfo", 262144, NULL);
    if (!text)
        return;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (cs_starts_with(line, "model name")) {
            char *colon = strchr(line, ':');
            if (colon) {
                char *v = colon + 1;
                cs_trim(v);
                cs_strlcpy(buf, v, len);
            }
            break;
        }
    }
    free(text);
}

static void read_meminfo(unsigned long long *total, unsigned long long *avail)
{
    *total = 0;
    *avail = 0;
    char *text = cs_read_file("/proc/meminfo", 65536, NULL);
    if (!text)
        return;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        unsigned long long v = 0;
        if (sscanf(line, "MemTotal: %llu kB", &v) == 1)
            *total = v * 1024ULL;
        else if (sscanf(line, "MemAvailable: %llu kB", &v) == 1)
            *avail = v * 1024ULL;
    }
    free(text);
}

static double read_uptime(void)
{
    char *text = cs_read_file("/proc/uptime", 4096, NULL);
    if (!text)
        return 0;
    double up = 0;
    sscanf(text, "%lf", &up);
    free(text);
    return up;
}

static void format_duration(double seconds, char *buf, size_t len)
{
    unsigned long long s = (unsigned long long)seconds;
    unsigned long long days = s / 86400;
    unsigned long long hours = (s % 86400) / 3600;
    unsigned long long mins = (s % 3600) / 60;
    if (days > 0)
        snprintf(buf, len, "%llu days, %llu hours, %llu minutes", days, hours,
                 mins);
    else if (hours > 0)
        snprintf(buf, len, "%llu hours, %llu minutes", hours, mins);
    else
        snprintf(buf, len, "%llu minutes", mins);
}

int cs_cmd_system_info(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)opt;
    (void)npos;
    (void)pos;

    struct utsname un;
    if (uname(&un) != 0) {
        cs_error(ctx, "uname() failed");
        return CS_EXIT_ERROR;
    }
    char hostname[256] = "unknown";
    gethostname(hostname, sizeof hostname);
    hostname[sizeof hostname - 1] = '\0';

    char os[256];
    read_os_release(os, sizeof os);
    char cpu[256];
    read_cpu_model(cpu, sizeof cpu);
    unsigned long long mem_total = 0, mem_avail = 0;
    read_meminfo(&mem_total, &mem_avail);
    double uptime = read_uptime();
    double load[3] = {0, 0, 0};
    getloadavg(load, 3);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    char uptime_str[128];
    format_duration(uptime, uptime_str, sizeof uptime_str);
    char mem_total_str[64], mem_avail_str[64];
    cs_human_bytes(mem_total, mem_total_str, sizeof mem_total_str);
    cs_human_bytes(mem_avail, mem_avail_str, sizeof mem_avail_str);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "info");
        cs_json_str(ctx, "hostname", hostname);
        cs_json_str(ctx, "distribution", os);
        cs_json_str(ctx, "kernel", un.release);
        cs_json_str(ctx, "kernel_version", un.version);
        cs_json_str(ctx, "architecture", un.machine);
        cs_json_str(ctx, "cpu_model", cpu);
        cs_json_int(ctx, "cpu_count", ncpu);
        cs_json_int(ctx, "memory_total_bytes", (long long)mem_total);
        cs_json_int(ctx, "memory_available_bytes", (long long)mem_avail);
        cs_json_int(ctx, "uptime_seconds", (long long)uptime);
        cs_json_num(ctx, "load_1m", load[0]);
        cs_json_num(ctx, "load_5m", load[1]);
        cs_json_num(ctx, "load_15m", load[2]);
        cs_json_bool(ctx, "root", cs_is_root());
        cs_json_root_end(ctx);
        return CS_EXIT_OK;
    }

    cs_banner(ctx);
    cs_section(ctx, "System information");
    cs_kv(ctx, "Hostname", "%s", hostname);
    cs_kv(ctx, "Distribution", "%s", os);
    cs_kv(ctx, "Kernel", "%s", un.release);
    cs_kv(ctx, "Architecture", "%s", un.machine);
    cs_kv(ctx, "CPU", "%s", cpu);
    cs_kv(ctx, "CPU cores", "%ld", ncpu);
    cs_kv(ctx, "Memory", "%s total, %s available", mem_total_str,
          mem_avail_str);
    cs_kv(ctx, "Uptime", "%s", uptime_str);
    cs_kv(ctx, "Load average", "%.2f %.2f %.2f", load[0], load[1], load[2]);
    cs_kv(ctx, "Privileges", "%s", cs_is_root() ? "root (full access)" :
                                                    "unprivileged user");
    return CS_EXIT_OK;
}
