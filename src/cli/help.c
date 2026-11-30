/* CyberSift - help and version text. SPDX-License-Identifier: MIT */
#include "cli/cli_internal.h"

#include <stdio.h>
#include <string.h>

void cs_print_version(void)
{
    printf("%s v%s\n%s\n", CS_NAME, CS_VERSION, CS_TAGLINE);
}

void cs_print_legal(void)
{
    printf("\nLegal notice:\n"
           "  Use CyberSift only on systems you own or have explicit written\n"
           "  authorization to test. Network scanning, packet capture and log\n"
           "  inspection can be regulated by law. The authors accept no\n"
           "  liability for misuse or damage.\n");
}

void cs_print_help(void)
{
    printf("%s v%s - %s\n\n", CS_NAME, CS_VERSION, CS_TAGLINE);
    printf("USAGE\n"
           "  cybersift <module> <command> [options] [arguments]\n\n");
    printf("GLOBAL OPTIONS\n"
           "  -j, --json          Emit machine-readable JSON\n"
           "      --no-color      Disable ANSI colors\n"
           "  -v, --verbose       More detailed output\n"
           "  -y, --yes           Assume yes for confirmation prompts\n"
           "      --timeout N     Network timeout in seconds (default 10)\n"
           "      --report FILE   Write a copy of the output to FILE\n"
           "  -h, --help          Show help (also per command)\n"
           "  -V, --version       Show version information\n\n");
    printf("MODULES\n");
    const char *seen[16];
    int nseen = 0;
    for (size_t i = 0; cs_commands[i].group; i++) {
        bool dup = false;
        for (int k = 0; k < nseen; k++)
            if (!strcmp(seen[k], cs_commands[i].group))
                dup = true;
        if (dup)
            continue;
        if (nseen < 16)
            seen[nseen++] = cs_commands[i].group;
        printf("  %-14s\n", cs_commands[i].group);
        for (size_t k = 0; cs_commands[k].group; k++) {
            if (strcmp(cs_commands[k].group, cs_commands[i].group) != 0)
                continue;
            printf("      %-10s %s\n", cs_commands[k].name,
                   cs_commands[k].desc);
        }
        printf("\n");
    }
    printf("ALIASES\n"
           "  cybersift scan CIDR        = network discover CIDR\n"
           "  cybersift cve CVE-XXXX     = vulnerability cve CVE-XXXX\n"
           "  cybersift hash PATH        = file hash PATH\n\n");
    printf("EXAMPLES\n"
           "  cybersift system info\n"
           "  cybersift system audit --json\n"
           "  cybersift network interfaces\n"
           "  cybersift network ports 192.168.1.10 --ports 1-1024\n"
           "  cybersift network scan 192.168.1.0/24 --yes\n"
           "  cybersift network dns example.com\n"
           "  cybersift password audit\n"
           "  cybersift password generate --length 24\n"
           "  cybersift file hash /bin/ls\n"
           "  cybersift file integrity /etc --create --manifest etc.manifest\n"
           "  cybersift vulnerability inventory\n"
           "  cybersift vulnerability match --db data/advisories.tsv\n"
           "  cybersift web headers https://example.com\n"
           "  cybersift web tls example.com\n"
           "  cybersift logs analyze --file /var/log/auth.log\n\n");
    cs_print_legal();
    printf("\nDocumentation: docs/ in the source tree.\n");
}

void cs_print_module_help(const char *group)
{
    printf("%s v%s - module: %s\n\n", CS_NAME, CS_VERSION, group);
    printf("COMMANDS\n");
    for (size_t i = 0; cs_commands[i].group; i++) {
        if (strcmp(cs_commands[i].group, group) != 0)
            continue;
        printf("  %s\n      %s\n", cs_commands[i].usage, cs_commands[i].desc);
    }
    printf("\nRun 'cybersift help %s <command>' for command details.\n", group);
}

bool cs_print_command_help(const char *group, const char *name)
{
    for (size_t i = 0; cs_commands[i].group; i++) {
        if (strcmp(cs_commands[i].group, group) != 0 ||
            strcmp(cs_commands[i].name, name) != 0)
            continue;
        printf("%s v%s\n\n", CS_NAME, CS_VERSION);
        printf("USAGE\n  cybersift %s\n\n", cs_commands[i].usage);
        printf("DESCRIPTION\n  %s\n\n", cs_commands[i].desc);
        printf("GLOBAL OPTIONS\n"
               "  -j, --json, --no-color, -v, -y, --timeout N, --report FILE\n");
        return true;
    }
    return false;
}
