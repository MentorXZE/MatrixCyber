/* CyberSift network security module API. SPDX-License-Identifier: MIT */
#ifndef CS_MODULE_NETWORK_H
#define CS_MODULE_NETWORK_H

#include "cybersift.h"

int cs_cmd_net_interfaces(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_net_discover(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_net_ports(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_net_services(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_net_dns(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_net_diag(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_net_capture(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

/* Grab a short service banner; returns bytes read (0 if none). */
int cs_net_grab_banner(const char *host, int port, char *buf, size_t len,
                       int timeout_sec);
/* Connect-scan a single host. map[i] selects port i; results[i] set to true when open. */
int cs_net_scan_host(const char *host, const bool *map, bool *results,
                     int maxport, int timeout_ms);

#endif /* CS_MODULE_NETWORK_H */
