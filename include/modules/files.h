/* CyberSift file security module API. SPDX-License-Identifier: MIT */
#ifndef CS_MODULE_FILES_H
#define CS_MODULE_FILES_H

#include "cybersift.h"

int cs_cmd_file_hash(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_file_integrity(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_file_permissions(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_file_metadata(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

#endif /* CS_MODULE_FILES_H */
