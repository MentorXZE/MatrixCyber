/* CyberSift - JSON parser tests. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <math.h>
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
    printf("test_json\n");
    char err[128] = "";
    const char *doc =
        "{\"a\":{\"b\":[1,2,{\"c\":\"x\\ny\"}]},\"t\":true,\"f\":false,"
        "\"n\":null,\"u\":\"caf\\u00e9\",\"num\":-1.5e3}";
    cs_json *root = cs_json_parse(doc, strlen(doc), err, sizeof err);
    CHECK(root != NULL, "valid document parses");
    if (!root) {
        printf("  parse error: %s\n", err);
        return 1;
    }
    const char *c = cs_json_text(cs_json_get(root, "a.b.2.c"));
    CHECK(c && !strcmp(c, "x\ny"), "nested string with escape");
    CHECK(cs_json_count(cs_json_get(root, "a.b")) == 3, "array length");
    CHECK(cs_json_number(cs_json_get(root, "a.b.0")) == 1.0, "array number");
    CHECK(cs_json_number(cs_json_get(root, "num")) == -1500.0, "exponent number");
    CHECK(cs_json_get(root, "t") != NULL, "boolean present");
    CHECK(cs_json_get(root, "missing") == NULL, "missing key is NULL");
    const char *u = cs_json_text(cs_json_get(root, "u"));
    CHECK(u && strstr(u, "caf") != NULL, "unicode escape decoded");
    CHECK(cs_json_item(cs_json_get(root, "a.b"), 1) != NULL, "array index access");

    char bad[64] = "";
    CHECK(cs_json_parse("{\"a\":}", 6, bad, sizeof bad) == NULL,
          "invalid document rejected");
    CHECK(bad[0] != '\0', "error message populated");

    cs_json_free(root);
    if (failures == 0)
        printf("  all JSON checks passed\n");
    return failures ? 1 : 0;
}
