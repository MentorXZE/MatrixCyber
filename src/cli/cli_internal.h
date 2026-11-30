/* CyberSift - CLI internals shared by cli.c and help.c. SPDX-License-Identifier: MIT */
#ifndef CS_CLI_INTERNAL_H
#define CS_CLI_INTERNAL_H

#include "cybersift.h"

typedef int (*cs_cmd_fn)(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

typedef struct {
    const char *group;
    const char *name;
    const char *usage;
    const char *desc;
    cs_cmd_fn fn;
} cs_command;

extern const cs_command cs_commands[];

void cs_print_version(void);
void cs_print_help(void);
void cs_print_module_help(const char *group);
bool cs_print_command_help(const char *group, const char *name);
void cs_print_legal(void);

int cs_cli_run(int argc, char **argv);

#endif /* CS_CLI_INTERNAL_H */
