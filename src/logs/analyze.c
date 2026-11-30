/* CyberSift - authentication log analysis. SPDX-License-Identifier: MIT */
#include "modules/logs.h"
#include "utils.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    char ip[64];
    int failures;
    int invalid;
    int successes;
    bool success_after_failure;
    char last_user[64];
} log_ip;

typedef struct {
    log_ip *v;
    size_t n, cap;
    int total_failures;
    int total_invalid;
    int total_success;
    int total_sudo;
    int root_success;
    int root_failures;
    int parsed_lines;
    int failed_lines;
    int hourly[24];
} log_state;

static log_ip *find_ip(log_state *st, const char *ip, bool create)
{
    for (size_t i = 0; i < st->n; i++)
        if (!strcmp(st->v[i].ip, ip))
            return &st->v[i];
    if (!create)
        return NULL;
    if (st->n == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 32;
        log_ip *nv = realloc(st->v, ncap * sizeof *nv);
        if (!nv)
            return NULL;
        st->v = nv;
        st->cap = ncap;
    }
    log_ip *item = &st->v[st->n++];
    memset(item, 0, sizeof *item);
    cs_strlcpy(item->ip, ip, sizeof item->ip);
    return item;
}

static void extract_for_from(const char *line, char *user, size_t ulen,
                             char *ip, size_t iplen)
{
    user[0] = ip[0] = '\0';
    const char *fp = strstr(line, " for ");
    const char *from = fp ? strstr(fp, " from ") : NULL;
    if (fp && from) {
        const char *us = fp + 5;
        if (!strncmp(us, "invalid user ", 13))
            us += 13;
        size_t ul = (size_t)(from - us);
        if (ul >= ulen)
            ul = ulen - 1;
        memcpy(user, us, ul);
        user[ul] = '\0';
        cs_trim(user);
        const char *is = from + 6;
        size_t il = 0;
        while (is[il] && !isspace((unsigned char)is[il]) && il + 1 < iplen)
            il++;
        memcpy(ip, is, il);
        ip[il] = '\0';
    }
}

static int month_index(const char *m)
{
    static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    for (int i = 0; i < 12; i++)
        if (!strcmp(m, months[i]))
            return i;
    return -1;
}

static int hour_of(const char *line)
{
    char mon[8] = "";
    int day = 0, h = 0, min = 0, sec = 0;
    if (sscanf(line, "%7s %d %d:%d:%d", mon, &day, &h, &min, &sec) == 5 &&
        month_index(mon) >= 0 && h >= 0 && h < 24)
        return h;
    return -1;
}

static void analyse_line(log_state *st, const char *line)
{
    log_ip *entry = NULL;
    char user[64], ip[64];
    bool matched = false;

    if (strstr(line, "Failed password") || strstr(line, "Failed publickey")) {
        extract_for_from(line, user, sizeof user, ip, sizeof ip);
        if (ip[0]) {
            entry = find_ip(st, ip, true);
            if (entry) {
                entry->failures++;
                cs_strlcpy(entry->last_user, user, sizeof entry->last_user);
            }
            st->total_failures++;
            if (!strcmp(user, "root"))
                st->root_failures++;
            int h = hour_of(line);
            if (h >= 0)
                st->hourly[h]++;
            matched = true;
        }
    }
    if (strstr(line, "Invalid user") || strstr(line, "invalid user")) {
        const char *p = strstr(line, "Invalid user ");
        if (!p)
            p = strstr(line, "invalid user ");
        char name[64] = "";
        const char *nm = p ? p + 13 : NULL;
        if (nm) {
            size_t i = 0;
            while (nm[i] && !isspace((unsigned char)nm[i]) && i + 1 < sizeof name) {
                name[i] = nm[i];
                i++;
            }
            name[i] = '\0';
        }
        const char *from = strstr(line, " from ");
        char src[64] = "";
        if (from) {
            const char *s = from + 6;
            size_t i = 0;
            while (s[i] && !isspace((unsigned char)s[i]) && i + 1 < sizeof src) {
                src[i] = s[i];
                i++;
            }
            src[i] = '\0';
        }
        if (src[0]) {
            entry = find_ip(st, src, true);
            if (entry) {
                entry->invalid++;
                if (!entry->last_user[0])
                    cs_strlcpy(entry->last_user, name,
                               sizeof entry->last_user);
            }
            st->total_invalid++;
            matched = true;
        }
    }
    if (strstr(line, "Accepted password") ||
        strstr(line, "Accepted publickey")) {
        extract_for_from(line, user, sizeof user, ip, sizeof ip);
        if (ip[0]) {
            entry = find_ip(st, ip, true);
            if (entry) {
                entry->successes++;
                if (entry->failures > 0 || entry->invalid > 0)
                    entry->success_after_failure = true;
            }
            st->total_success++;
            if (!strcmp(user, "root"))
                st->root_success++;
            matched = true;
        }
    }
    if (strstr(line, "authentication failure")) {
        const char *rh = strstr(line, "rhost=");
        if (rh) {
            char src[64] = "";
            size_t i = 0;
            const char *s = rh + 6;
            while (s[i] && !isspace((unsigned char)s[i]) && i + 1 < sizeof src) {
                src[i] = s[i];
                i++;
            }
            src[i] = '\0';
            if (src[0]) {
                entry = find_ip(st, src, true);
                if (entry)
                    entry->failures++;
                st->total_failures++;
                matched = true;
            }
        }
    }
    if (strstr(line, "sudo:") || strstr(line, "sudo["))
        st->total_sudo++;
    if (matched)
        st->parsed_lines++;
    else
        st->failed_lines++;
}

static int cmp_offender(const void *a, const void *b)
{
    const log_ip *x = a, *y = b;
    int sx = x->failures + x->invalid * 2;
    int sy = y->failures + y->invalid * 2;
    return sy - sx;
}

static const char *default_files[] = {"/var/log/auth.log", "/var/log/secure",
                                      NULL};

int cs_cmd_logs_analyze(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)npos;
    (void)pos;

    const char *chosen = NULL;
    if (opt->file) {
        chosen = opt->file;
    } else {
        for (size_t i = 0; default_files[i]; i++) {
            if (cs_file_exists(default_files[i])) {
                chosen = default_files[i];
                break;
            }
        }
    }
    if (!chosen) {
        cs_error(ctx, "no authentication log found (looked for /var/log/auth.log "
                      "and /var/log/secure)");
        cs_info(ctx, "Pass --file LOGFILE, or export the journal first: "
                     "journalctl -o short-iso > auth.log");
        return CS_EXIT_ERROR;
    }
    char *data = cs_read_file(chosen, 256u << 20, NULL);
    if (!data) {
        cs_error(ctx, "cannot read %s (permission denied? try sudo)", chosen);
        return CS_EXIT_ERROR;
    }

    log_state st;
    memset(&st, 0, sizeof st);
    char *save = NULL;
    for (char *line = strtok_r(data, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (line[0] == '\0')
            continue;
        analyse_line(&st, line);
    }
    free(data);

    cs_findings findings;
    cs_findings_init(&findings);

    for (size_t i = 0; i < st.n; i++) {
        log_ip *e = &st.v[i];
        int score = e->failures + e->invalid;
        if (score >= 10) {
            char detail[512];
            snprintf(detail, sizeof detail,
                     "%s: %d failed attempts, %d invalid usernames", e->ip,
                     e->failures, e->invalid);
            cs_findings_add(&findings, CS_SEV_HIGH,
                            "Brute-force authentication activity", detail,
                            "Block the source address, enforce rate limiting "
                            "and disable password authentication for SSH.",
                            NULL);
        } else if (score >= 5) {
            char detail[512];
            snprintf(detail, sizeof detail,
                     "%s: %d failed attempts, %d invalid usernames", e->ip,
                     e->failures, e->invalid);
            cs_findings_add(&findings, CS_SEV_MEDIUM,
                            "Repeated authentication failures", detail,
                            "Enable fail2ban or equivalent rate limiting.",
                            NULL);
        }
        if (e->invalid >= 5)
            cs_findings_add(&findings, CS_SEV_MEDIUM,
                            "Username enumeration attempts", e->ip,
                            "Reject invalid users uniformly and rate limit SSH.",
                            NULL);
        if (e->success_after_failure) {
            char detail[512];
            snprintf(detail, sizeof detail,
                     "%s succeeded after %d failure(s); last account: %s",
                     e->ip, e->failures + e->invalid, e->last_user);
            cs_findings_add(&findings, CS_SEV_CRITICAL,
                            "Successful login after failed attempts", detail,
                            "Treat as a possible compromise: review sessions, "
                            "rotate credentials and inspect the host.", NULL);
        }
    }

    if (st.root_success > 0)
        cs_findings_add(&findings, CS_SEV_HIGH,
                        "Successful root login recorded",
                        "Root authenticated directly over the network.",
                        "Disable direct root login and require sudo from named "
                        "accounts.", NULL);
    if (st.root_failures >= 3)
        cs_findings_add(&findings, CS_SEV_MEDIUM, "Root login attempts failed",
                        "Multiple failed attempts targeted the root account.",
                        "Set PermitRootLogin no.", NULL);

    int mean = 0, active_hours = 0, peak_hour = -1, peak = 0;
    for (int h = 0; h < 24; h++) {
        if (st.hourly[h] > 0) {
            mean += st.hourly[h];
            active_hours++;
        }
        if (st.hourly[h] > peak) {
            peak = st.hourly[h];
            peak_hour = h;
        }
    }
    mean = active_hours ? mean / active_hours : 0;
    if (peak >= 20 && peak > mean * 3) {
        char detail[256];
        snprintf(detail, sizeof detail,
                 "%d failures between %02d:00 and %02d:59 (average %d across "
                 "active hours)",
                 peak, peak_hour, peak_hour, mean);
        cs_findings_add(&findings, CS_SEV_MEDIUM,
                        "Anomalous spike in authentication failures", detail,
                        "Correlate with other telemetry; a spike often "
                        "indicates a distributed brute-force campaign.", NULL);
    }

    qsort(st.v, st.n, sizeof *st.v, cmp_offender);

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "logs");
        cs_json_str(ctx, "command", "analyze");
        cs_json_str(ctx, "file", chosen);
        cs_json_int(ctx, "failed_logins", st.total_failures);
        cs_json_int(ctx, "invalid_user_attempts", st.total_invalid);
        cs_json_int(ctx, "successful_logins", st.total_success);
        cs_json_int(ctx, "sudo_events", st.total_sudo);
        cs_json_int(ctx, "source_addresses", (long long)st.n);
        cs_json_arr_begin(ctx, "sources");
        for (size_t i = 0; i < st.n && i < 25; i++) {
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "ip", st.v[i].ip);
            cs_json_int(ctx, "failures", st.v[i].failures);
            cs_json_int(ctx, "invalid_users", st.v[i].invalid);
            cs_json_int(ctx, "successes", st.v[i].successes);
            cs_json_bool(ctx, "success_after_failure",
                         st.v[i].success_after_failure);
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Authentication log analysis");
        cs_kv(ctx, "Log file", "%s", chosen);
        cs_kv(ctx, "Failed logins", "%d", st.total_failures);
        cs_kv(ctx, "Invalid user attempts", "%d", st.total_invalid);
        cs_kv(ctx, "Successful logins", "%d", st.total_success);
        cs_kv(ctx, "sudo events", "%d", st.total_sudo);
        cs_kv(ctx, "Distinct sources", "%zu", st.n);
        if (st.n > 0) {
            cs_print(ctx, "\n  %s%-18s %-9s %-8s %s%s\n",
                     cs_color(ctx, CS_C_BOLD), "SOURCE", "FAILURES", "INVALID",
                     "SUCCESSES", cs_color(ctx, CS_C_RESET));
            for (size_t i = 0; i < st.n && i < 15; i++)
                cs_print(ctx, "  %-18s %-9d %-8d %d\n", st.v[i].ip,
                         st.v[i].failures, st.v[i].invalid, st.v[i].successes);
        }
        if (st.total_failures == 0 && st.total_success == 0)
            cs_info(ctx, "No authentication events matched; the log may be "
                         "empty or use an unsupported format");
        cs_findings_print(ctx, &findings, "Log findings");
        cs_findings_summary(ctx, &findings);
        cs_info(ctx, "%d parsed line(s), %d unrelated line(s)", st.parsed_lines,
                st.failed_lines);
    }
    cs_findings_free(&findings);
    free(st.v);
    return CS_EXIT_OK;
}
