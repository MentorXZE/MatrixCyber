/* CyberSift - SHA-256 (FIPS 180-4) implementation. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <stdio.h>
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static void sha256_transform(cs_sha256_ctx *ctx, const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++)
        w[i] = w[i - 16] + SSIG0(w[i - 15]) + w[i - 7] + SSIG1(w[i - 2]);

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2],
             d = ctx->state[3], e = ctx->state[4], f = ctx->state[5],
             g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
        uint32_t t2 = BSIG0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void cs_sha256_init(cs_sha256_ctx *ctx)
{
    memset(ctx, 0, sizeof *ctx);
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

void cs_sha256_update(cs_sha256_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = data;
    ctx->bitlen += (uint64_t)len * 8;
    while (len > 0) {
        size_t space = 64 - ctx->buflen;
        size_t take = len < space ? len : space;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

void cs_sha256_final(cs_sha256_ctx *ctx, uint8_t out[32])
{
    uint64_t bitlen = ctx->bitlen;
    uint8_t pad = 0x80;
    cs_sha256_update(ctx, &pad, 1);
    ctx->bitlen -= 8; /* padding is not message data */
    uint8_t zero = 0;
    while (ctx->buflen != 56) {
        cs_sha256_update(ctx, &zero, 1);
        ctx->bitlen -= 8;
    }
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++)
        lenbuf[i] = (uint8_t)(bitlen >> (56 - 8 * i));
    cs_sha256_update(ctx, lenbuf, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static void to_hex(const uint8_t digest[32], char hexout[65])
{
    static const char *hex = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hexout[i * 2] = hex[digest[i] >> 4];
        hexout[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    hexout[64] = '\0';
}

int cs_sha256_buffer(const void *data, size_t len, char hexout[65])
{
    cs_sha256_ctx ctx;
    uint8_t digest[32];
    cs_sha256_init(&ctx);
    cs_sha256_update(&ctx, data, len);
    cs_sha256_final(&ctx, digest);
    to_hex(digest, hexout);
    return 0;
}

int cs_sha256_file(const char *path, char hexout[65])
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return -1;
    cs_sha256_ctx ctx;
    uint8_t digest[32];
    uint8_t buf[65536];
    size_t got;
    cs_sha256_init(&ctx);
    while ((got = fread(buf, 1, sizeof buf, fp)) > 0)
        cs_sha256_update(&ctx, buf, got);
    int err = ferror(fp);
    fclose(fp);
    if (err)
        return -1;
    cs_sha256_final(&ctx, digest);
    to_hex(digest, hexout);
    return 0;
}
