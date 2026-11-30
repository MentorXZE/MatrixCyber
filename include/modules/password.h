/* CyberSift password security module API. SPDX-License-Identifier: MIT */
#ifndef CS_MODULE_PASSWORD_H
#define CS_MODULE_PASSWORD_H

#include <stdbool.h>
#include <stddef.h>

#include "cybersift.h"

typedef struct {
    size_t length;
    int classes;
    double entropy_bits;
    int score; /* 0..100 */
    bool dictionary_hit;
    bool leet_hit;
    bool pattern_hit;
    bool username_hit;
    char patterns[256];
    char recommendation[512];
    double crack_seconds;
} cs_pw_result;

void cs_password_analyze(const char *pw, const char *username, cs_pw_result *out);
const char *cs_password_rating(int score);
void cs_password_human_time(double seconds, char *buf, size_t len);

int cs_cmd_password_audit(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);
int cs_cmd_password_generate(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos);

#endif /* CS_MODULE_PASSWORD_H */
