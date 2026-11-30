/* CyberSift system security module API. SPDX-License-Identifier: MIT */
#ifndef CS_MODULE_SYSTEM_H
#define CS_MODULE_SYSTEM_H

#include "cybersift.h"

int cs_cmd_system_info(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_processes(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_fds(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_listening(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_permissions(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_suid(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_config(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_system_audit(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

typedef struct {
    char proto[8];
    char laddr[64];
    int lport;
    unsigned long inode;
    int pid;
    char comm[64];
} cs_socket_info;

typedef struct {
    cs_socket_info *v;
    size_t n;
    size_t cap;
} cs_socket_list;

int cs_sys_collect_sockets(cs_socket_list *out);
void cs_socket_list_free(cs_socket_list *l);
void cs_sys_collect_exposure(cs_findings *f, cs_ctx *ctx);
void cs_sys_collect_config(cs_findings *f, cs_ctx *ctx);
int cs_sys_collect_suid(cs_findings *f, cs_ctx *ctx, const char *root, int maxdepth);

#endif /* CS_MODULE_SYSTEM_H */
