/* CyberSift - full local security audit. SPDX-License-Identifier: MIT */
#include "modules/system.h"
#include "utils.h"

#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

int cs_cmd_system_audit(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)npos;
    (void)pos;

    cs_findings findings;
    cs_findings_init(&findings);

    int maxdepth = opt->depth >= 0 ? opt->depth : 8;
    cs_sys_collect_config(&findings, ctx);
    int suid_count = cs_sys_collect_suid(&findings, ctx, NULL, maxdepth);
    cs_sys_collect_exposure(&findings, ctx);

    struct utsname un;
    memset(&un, 0, sizeof un);
    uname(&un);
    char hostname[256] = "unknown";
    gethostname(hostname, sizeof hostname);
    hostname[sizeof hostname - 1] = '\0';

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "system");
        cs_json_str(ctx, "command", "audit");
        cs_json_str(ctx, "hostname", hostname);
        cs_json_str(ctx, "kernel", un.release);
        cs_json_bool(ctx, "root", cs_is_root());
        cs_json_int(ctx, "suid_binaries", suid_count);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
        cs_findings_free(&findings);
        return CS_EXIT_OK;
    }

    cs_banner(ctx);
    cs_section(ctx, "System audit");
    cs_kv(ctx, "Host", "%s", hostname);
    cs_kv(ctx, "Kernel", "%s", un.release);
    cs_kv(ctx, "Privileges", "%s", cs_is_root() ? "root" : "unprivileged");
    cs_kv(ctx, "SUID/SGID binaries", "%d", suid_count);
    cs_info(ctx, "checked configuration, SUID/SGID binaries and listening "
                 "exposure");

    cs_findings_print(ctx, &findings, "Audit findings");
    cs_findings_summary(ctx, &findings);

    if (!cs_is_root())
        cs_info(ctx, "Some checks require root; re-run with sudo for full "
                     "coverage");
    cs_findings_free(&findings);
    return CS_EXIT_OK;
}
