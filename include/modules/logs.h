/* CyberSift log analysis module API. SPDX-License-Identifier: MIT */
#ifndef CS_MODULE_LOGS_H
#define CS_MODULE_LOGS_H

#include "cybersift.h"

int cs_cmd_logs_analyze(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

#endif /* CS_MODULE_LOGS_H */
