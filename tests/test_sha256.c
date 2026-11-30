/* CyberSift - SHA-256 tests (FIPS 180-4 test vectors). SPDX-License-Identifier: MIT */
#include "utils.h"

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
    char hex[65];
    printf("test_sha256\n");

    cs_sha256_buffer("", 0, hex);
    CHECK(!strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca49599"
                       "1b7852b855"),
          "empty string digest");

    cs_sha256_buffer("abc", 3, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff6"
                       "1f20015ad"),
          "abc digest");

    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    cs_sha256_buffer(two, strlen(two), hex);
    CHECK(!strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd4"
                       "19db06c1"),
          "two-block digest");

    /* Incremental updates must match a single-shot digest. */
    cs_sha256_ctx ctx;
    uint8_t digest[32];
    cs_sha256_init(&ctx);
    cs_sha256_update(&ctx, "abc", 3);
    cs_sha256_update(&ctx, "bc", 2);
    cs_sha256_final(&ctx, digest);
    char streamed[65];
    static const char *hexchars = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        streamed[i * 2] = hexchars[digest[i] >> 4];
        streamed[i * 2 + 1] = hexchars[digest[i] & 0xf];
    }
    streamed[64] = '\0';
    cs_sha256_buffer("abcbc", 5, hex);
    CHECK(!strcmp(streamed, hex), "incremental update");

    if (failures == 0)
        printf("  all SHA-256 checks passed\n");
    return failures ? 1 : 0;
}
