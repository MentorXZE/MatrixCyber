/* CyberSift - password analysis tests. SPDX-License-Identifier: MIT */
#include "modules/password.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL: %s\n", msg);                                       \
            failures++;                                                        \
        }                                                                      \
    } while (0)

int main(void)
{
    printf("test_password\n");
    cs_pw_result r;

    cs_password_analyze("password123", NULL, &r);
    CHECK(r.dictionary_hit, "common password detected");
    CHECK(r.score < 40, "common password scores weak");
    CHECK(r.patterns[0] != '\0', "weak patterns reported");

    cs_password_analyze("Summer2024!", NULL, &r);
    CHECK(r.pattern_hit, "year/suffix pattern detected");
    CHECK(r.score <= 45, "patterned password is not rated strong");

    cs_password_analyze("alice2024!", "alice", &r);
    CHECK(r.username_hit, "username inclusion detected");
    CHECK(r.score <= 45, "username-derived password capped");

    cs_password_analyze("9f!Kq2#Lm8@Zr4$Tv7", NULL, &r);
    CHECK(r.score >= 80, "random 18-character password rated strong");
    CHECK(r.entropy_bits > 80, "entropy estimate is plausible");
    CHECK(!r.dictionary_hit, "random password is not in the dictionary");

    cs_password_analyze("", NULL, &r);
    CHECK(r.length == 0 && r.score == 0, "empty password handled");

    cs_password_analyze("aaaaaa", NULL, &r);
    CHECK(r.score < 40, "repeated characters score weak");

    CHECK(!strcmp(cs_password_rating(10), "Very Weak"), "rating labels");
    CHECK(!strcmp(cs_password_rating(95), "Very Strong"), "rating labels strong");

    if (failures == 0)
        printf("  all password checks passed\n");
    return failures ? 1 : 0;
}
