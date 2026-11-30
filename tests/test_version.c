/* CyberSift - Debian version comparison tests. SPDX-License-Identifier: MIT */
#include "modules/vulnerability.h"

#include <stdio.h>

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
    printf("test_version\n");
    CHECK(cs_version_compare("1.0", "1.0") == 0, "equal versions");
    CHECK(cs_version_compare("1.0", "1.1") < 0, "simple ordering");
    CHECK(cs_version_compare("1.10", "1.9") > 0, "numeric ordering");
    CHECK(cs_version_compare("1.0-1", "1.0-2") < 0, "revision ordering");
    CHECK(cs_version_compare("1:0.1", "2.0") > 0, "epoch dominates");
    CHECK(cs_version_compare("1.0~rc1", "1.0") < 0, "tilde sorts before release");
    CHECK(cs_version_compare("1.0+b1", "1.0") > 0, "suffix ordering");
    CHECK(cs_version_compare("2.36-9", "2.36-9+deb12u3") < 0, "distro revision");
    CHECK(cs_version_compare("1.9.5p1", "1.9.5p2") < 0, "letter suffix numbers");
    CHECK(cs_version_compare("9.3p1", "1:9.3p2") < 0, "epoch versus none");

    CHECK(cs_cvss_severity(9.8) == CS_SEV_CRITICAL, "CVSS critical");
    CHECK(cs_cvss_severity(7.5) == CS_SEV_HIGH, "CVSS high");
    CHECK(cs_cvss_severity(5.0) == CS_SEV_MEDIUM, "CVSS medium");
    CHECK(cs_cvss_severity(2.0) == CS_SEV_LOW, "CVSS low");
    CHECK(cs_cvss_severity(0.0) == CS_SEV_INFO, "CVSS info");

    if (failures == 0)
        printf("  all version checks passed\n");
    return failures ? 1 : 0;
}
