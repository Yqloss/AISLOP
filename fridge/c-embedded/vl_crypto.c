/*
 * VelvetLock Protocol v1 (VL1) - Zero-Malloc Embedded C99 Cryptographic Core
 *
 * Pure ISO C99 + POSIX /dev/urandom. ZERO dynamic allocation (no malloc/calloc/realloc).
 * All sensitive stack buffers wiped via volatile vl_memzero().
 */
#define _POSIX_C_SOURCE 200809L

#include "vl_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

const char * const VL_EMOJI_TABLE[32] = {
    "\xF0\x9F\x94\x92",         /* 🔒 */
    "\xF0\x9F\xA6\x8A",         /* 🦊 */
    "\xF0\x9F\x8C\x99",         /* 🌙 */
    "\xF0\x9F\x8C\xB9",         /* 🌹 */
    "\xE2\x9A\xA1",             /* ⚡ */
    "\xF0\x9F\x8D\x93",         /* 🍓 */
    "\xF0\x9F\xA6\x8B",         /* 🦋 */
    "\xF0\x9F\x92\x8E",         /* 💎 */
    "\xF0\x9F\x94\xA5",         /* 🔥 */
    "\xE2\x9D\x84\xEF\xB8\x8F", /* ❄️ */
    "\xF0\x9F\x90\xB1",         /* 🐱 */
    "\xF0\x9F\x90\xB0",         /* 🐰 */
    "\xF0\x9F\x8E\x80",         /* 🎀 */
    "\xF0\x9F\x8D\x92",         /* 🍒 */
    "\xF0\x9F\x8C\x8C",         /* 🌌 */
    "\xF0\x9F\x94\xAE",         /* 🔮 */
    "\xF0\x9F\x97\x9D\xEF\xB8\x8F", /* 🗝️ */
    "\xF0\x9F\x9B\xA1\xEF\xB8\x8F", /* 🛡️ */
    "\xF0\x9F\x8E\xA7",         /* 🎧 */
    "\xF0\x9F\x8C\xB8",         /* 🌸 */
    "\xF0\x9F\x95\x8A\xEF\xB8\x8F", /* 🕊️ */
    "\xF0\x9F\x96\xA4",         /* 🖤 */
    "\xF0\x9F\x92\xAB",         /* 💫 */
    "\xF0\x9F\x8D\xB7",         /* 🍷 */
    "\xF0\x9F\xA7\xB8",         /* 🧸 */
    "\xF0\x9F\x8E\xAD",         /* 🎭 */
    "\xF0\x9F\x91\x91",         /* 👑 */
    "\xF0\x9F\x8C\x8A",         /* 🌊 */
    "\xF0\x9F\x8D\x80",         /* 🍀 */
    "\xF0\x9F\xA6\x84",         /* 🦄 */
    "\xF0\x9F\x92\x8C",         /* 💌 */
    "\xF0\x9F\x94\x94"          /* 🔔 */
};

/* =========================================================================
 * Endianness, Memory Safety & CSPRNG Helpers
 * ========================================================================= */

static uint32_t load32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) |
           ((uint32_t)p[3]);
}

static void store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

static void store64_be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8);
    p[7] = (uint8_t)(v);
}

static uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] <<  8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >>  8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >>  8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

void vl_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

int vl_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0 ? 1 : 0;
}

int vl_random_bytes(uint8_t *out, size_t len) {
    int fd;
    size_t got = 0;

    if (len == 0) {
        return 0;
    }
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            vl_memzero(out, len);
            return -1;
        }
        if (n == 0) {
            close(fd);
            vl_memzero(out, len);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

void vl_hex_encode(char *out_hex, const uint8_t *in, size_t len) {
    static const char LUT[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; ++i) {
        out_hex[2 * i]     = LUT[(in[i] >> 4) & 0x0f];
        out_hex[2 * i + 1] = LUT[in[i] & 0x0f];
    }
    out_hex[2 * len] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int vl_hex_decode(uint8_t *out, size_t out_cap, const char *hex, size_t *out_len) {
    size_t slen = strlen(hex);
    size_t i;
    if ((slen & 1U) != 0) {
        return -1;
    }
    if (slen / 2 > out_cap) {
        return -1;
    }
    for (i = 0; i < slen / 2; ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    if (out_len) {
        *out_len = slen / 2;
    }
    return 0;
}

/* =========================================================================
 * FIPS 180-4 SHA-256
 * ========================================================================= */

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static void sha256_compress(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; ++i) {
        w[i] = load32_be(blk + 4 * i);
    }
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = st[0]; b = st[1]; c = st[2]; d = st[3];
    e = st[4]; f = st[5]; g = st[6]; h = st[7];

    for (i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;

    vl_memzero(w, sizeof(w));
}

void vl_sha256_init(vl_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->total_len = 0;
    ctx->buf_used = 0;
}

void vl_sha256_update(vl_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0) {
        return;
    }
    ctx->total_len += (uint64_t)len;

    if (ctx->buf_used > 0) {
        size_t need = 64 - ctx->buf_used;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_used, data, len);
            ctx->buf_used += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_used, data, need);
        sha256_compress(ctx->state, ctx->buf);
        data += need;
        len  -= need;
        ctx->buf_used = 0;
    }

    while (len >= 64) {
        sha256_compress(ctx->state, data);
        data += 64;
        len  -= 64;
    }

    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_used = len;
    }
}

void vl_sha256_final(vl_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    int i;

    ctx->buf[ctx->buf_used++] = 0x80;
    if (ctx->buf_used > 56) {
        memset(ctx->buf + ctx->buf_used, 0, 64 - ctx->buf_used);
        sha256_compress(ctx->state, ctx->buf);
        ctx->buf_used = 0;
    }
    memset(ctx->buf + ctx->buf_used, 0, 56 - ctx->buf_used);
    store64_be(ctx->buf + 56, bit_len);
    sha256_compress(ctx->state, ctx->buf);

    for (i = 0; i < 8; ++i) {
        store32_be(out + 4 * i, ctx->state[i]);
    }
    vl_memzero(ctx, sizeof(*ctx));
}

void vl_sha256(uint8_t out[32], const uint8_t *data, size_t len) {
    vl_sha256_ctx_t ctx;
    vl_sha256_init(&ctx);
    vl_sha256_update(&ctx, data, len);
    vl_sha256_final(&ctx, out);
}

/* =========================================================================
 * RFC 2104 HMAC-SHA256 (Streaming)
 * ========================================================================= */

void vl_hmac_init(vl_hmac_ctx_t *ctx, const uint8_t *key, size_t key_len) {
    uint8_t kblk[64];
    uint8_t pad[64];
    size_t i;

    memset(kblk, 0, sizeof(kblk));
    if (key_len > 64) {
        vl_sha256(kblk, key, key_len);
    } else if (key_len > 0) {
        memcpy(kblk, key, key_len);
    }

    for (i = 0; i < 64; ++i) {
        pad[i] = (uint8_t)(kblk[i] ^ 0x36U);
    }
    vl_sha256_init(&ctx->inner);
    vl_sha256_update(&ctx->inner, pad, 64);

    for (i = 0; i < 64; ++i) {
        pad[i] = (uint8_t)(kblk[i] ^ 0x5cU);
    }
    vl_sha256_init(&ctx->outer);
    vl_sha256_update(&ctx->outer, pad, 64);

    vl_memzero(kblk, sizeof(kblk));
    vl_memzero(pad, sizeof(pad));
}

void vl_hmac_update(vl_hmac_ctx_t *ctx, const uint8_t *data, size_t len) {
    vl_sha256_update(&ctx->inner, data, len);
}

void vl_hmac_final(vl_hmac_ctx_t *ctx, uint8_t out[32]) {
    uint8_t inner_hash[32];
    vl_sha256_final(&ctx->inner, inner_hash);
    vl_sha256_update(&ctx->outer, inner_hash, 32);
    vl_sha256_final(&ctx->outer, out);
    vl_memzero(inner_hash, sizeof(inner_hash));
}

void vl_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len) {
    vl_hmac_ctx_t ctx;
    vl_hmac_init(&ctx, key, key_len);
    vl_hmac_update(&ctx, data, data_len);
    vl_hmac_final(&ctx, out);
}

/* =========================================================================
 * RFC 5869 HKDF-SHA256
 * ========================================================================= */

void vl_hkdf_extract(uint8_t prk[32], const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len) {
    uint8_t zero_salt[32];
    if (salt == NULL || salt_len == 0) {
        memset(zero_salt, 0, sizeof(zero_salt));
        vl_hmac_sha256(prk, zero_salt, sizeof(zero_salt), ikm, ikm_len);
    } else {
        vl_hmac_sha256(prk, salt, salt_len, ikm, ikm_len);
    }
}

int vl_hkdf_expand(uint8_t *okm, size_t okm_len, const uint8_t prk[32],
                   const uint8_t *info, size_t info_len) {
    uint8_t t[32];
    size_t pos = 0;
    uint32_t counter = 1;
    vl_hmac_ctx_t base;

    if (okm_len > 255U * 32U) {
        return -1;
    }
    vl_hmac_init(&base, prk, 32);

    while (pos < okm_len) {
        vl_hmac_ctx_t ctx = base;
        uint8_t c = (uint8_t)counter;
        size_t take;

        if (counter > 1) {
            vl_hmac_update(&ctx, t, 32);
        }
        if (info && info_len > 0) {
            vl_hmac_update(&ctx, info, info_len);
        }
        vl_hmac_update(&ctx, &c, 1);
        vl_hmac_final(&ctx, t);

        take = okm_len - pos;
        if (take > 32) {
            take = 32;
        }
        memcpy(okm + pos, t, take);
        pos += take;
        counter++;
    }

    vl_memzero(&base, sizeof(base));
    vl_memzero(t, sizeof(t));
    return 0;
}

int vl_hkdf_sha256(uint8_t *okm, size_t okm_len,
                   const uint8_t *salt, size_t salt_len,
                   const uint8_t *ikm, size_t ikm_len,
                   const uint8_t *info, size_t info_len) {
    uint8_t prk[32];
    int rc;
    vl_hkdf_extract(prk, salt, salt_len, ikm, ikm_len);
    rc = vl_hkdf_expand(okm, okm_len, prk, info, info_len);
    vl_memzero(prk, sizeof(prk));
    return rc;
}

/* =========================================================================
 * RFC 2898 PBKDF2-HMAC-SHA256 (Precomputed midstate, zero-malloc)
 * ========================================================================= */

int vl_pbkdf2_hmac_sha256(uint8_t *dk, size_t dk_len,
                          const uint8_t *password, size_t password_len,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations) {
    vl_hmac_ctx_t base;
    uint8_t u[32];
    uint8_t t[32];
    uint8_t blk_be[4];
    uint32_t blk = 1;
    size_t pos = 0;

    if (iterations == 0 || dk_len == 0) {
        return -1;
    }

    vl_hmac_init(&base, password, password_len);

    while (pos < dk_len) {
        vl_hmac_ctx_t ctx = base;
        uint32_t iter;
        size_t take, k;

        store32_be(blk_be, blk);
        if (salt && salt_len > 0) {
            vl_hmac_update(&ctx, salt, salt_len);
        }
        vl_hmac_update(&ctx, blk_be, 4);
        vl_hmac_final(&ctx, u);
        memcpy(t, u, 32);

        for (iter = 1; iter < iterations; ++iter) {
            ctx = base;
            vl_hmac_update(&ctx, u, 32);
            vl_hmac_final(&ctx, u);
            for (k = 0; k < 32; ++k) {
                t[k] ^= u[k];
            }
        }

        take = dk_len - pos;
        if (take > 32) {
            take = 32;
        }
        memcpy(dk + pos, t, take);
        pos += take;
        blk++;
    }

    vl_memzero(&base, sizeof(base));
    vl_memzero(u, sizeof(u));
    vl_memzero(t, sizeof(t));
    return 0;
}

/* =========================================================================
 * RFC 7748 X25519 (TweetNaCl 16-limb int64_t[16] constant-time ladder)
 * ========================================================================= */

typedef int64_t gf[16];

static const gf GF_121665 = { 0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

static int64_t asr16(int64_t v) {
    if (v >= 0) {
        return (int64_t)((uint64_t)v >> 16);
    }
    return (int64_t)(~((~(uint64_t)v) >> 16));
}

static void car25519(gf o) {
    int i;
    for (i = 0; i < 16; ++i) {
        int64_t c;
        o[i] += 65536LL;
        c = asr16(o[i]);
        o[(i + 1) * (i < 15)] += (c - 1) + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536LL;
    }
}

static void sel25519(gf p, gf q, int b) {
    uint64_t mask = (uint64_t)(-(int64_t)(b & 1));
    int i;
    for (i = 0; i < 16; ++i) {
        uint64_t t = mask & ((uint64_t)p[i] ^ (uint64_t)q[i]);
        p[i] = (int64_t)((uint64_t)p[i] ^ t);
        q[i] = (int64_t)((uint64_t)q[i] ^ t);
    }
}

static void unpack25519(gf o, const uint8_t n[32]) {
    int i;
    for (i = 0; i < 16; ++i) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void pack25519(uint8_t o[32], const gf n) {
    int i, j, b;
    gf m, t;

    for (i = 0; i < 16; ++i) {
        t[i] = n[i];
    }
    car25519(t);
    car25519(t);
    car25519(t);

    for (j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; ++i) {
            int64_t borrow = (int64_t)(((uint64_t)m[i - 1] >> 16) & 1U);
            m[i] = t[i] - 0xffff - borrow;
            m[i - 1] &= 0xffff;
        }
        {
            int64_t borrow = (int64_t)(((uint64_t)m[14] >> 16) & 1U);
            m[15] = t[15] - 0x7fff - borrow;
        }
        b = (int)(((uint64_t)m[15] >> 16) & 1U);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }

    for (i = 0; i < 16; ++i) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(((uint64_t)t[i] >> 8) & 0xff);
    }

    vl_memzero(m, sizeof(m));
    vl_memzero(t, sizeof(t));
}

static void gf_add(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    int i, j;

    for (i = 0; i < 31; ++i) t[i] = 0;
    for (i = 0; i < 16; ++i) {
        for (j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (i = 0; i < 16; ++i) {
        o[i] = t[i];
    }
    car25519(o);
    car25519(o);
    vl_memzero(t, sizeof(t));
}

static void gf_sqr(gf o, const gf a) {
    gf_mul(o, a, a);
}

static void inv25519(gf o, const gf in) {
    gf c;
    int a;
    for (a = 0; a < 16; ++a) c[a] = in[a];
    for (a = 253; a >= 0; --a) {
        gf_sqr(c, c);
        if (a != 2 && a != 4) {
            gf_mul(c, c, in);
        }
    }
    for (a = 0; a < 16; ++a) o[a] = c[a];
    vl_memzero(c, sizeof(c));
}

int vl_x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    gf a, b, c, d, e, f, x;
    int i;
    uint8_t acc = 0;

    memcpy(z, scalar, 32);
    z[0]  &= 248U;
    z[31] &= 127U;
    z[31] |= 64U;

    unpack25519(x, point);
    for (i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = 1;
    d[0] = 1;

    for (i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sqr(d, e);
        gf_sqr(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sqr(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, GF_121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sqr(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }

    inv25519(c, c);
    gf_mul(a, a, c);
    pack25519(out, a);

    for (i = 0; i < 32; ++i) {
        acc |= out[i];
    }

    vl_memzero(z, sizeof(z));
    vl_memzero(a, sizeof(a));
    vl_memzero(b, sizeof(b));
    vl_memzero(c, sizeof(c));
    vl_memzero(d, sizeof(d));
    vl_memzero(e, sizeof(e));
    vl_memzero(f, sizeof(f));
    vl_memzero(x, sizeof(x));

    if (acc == 0) {
        return -1;
    }
    return 0;
}

int vl_x25519_base(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t BASEPOINT[32] = { 9 };
    return vl_x25519_scalarmult(pub, priv, BASEPOINT);
}

int vl_x25519_keygen(uint8_t priv[32], uint8_t pub[32]) {
    if (vl_random_bytes(priv, 32) != 0) {
        return -1;
    }
    if (vl_x25519_base(pub, priv) != 0) {
        vl_memzero(priv, 32);
        return -1;
    }
    return 0;
}

/* =========================================================================
 * RFC 8439 ChaCha20 + 26-bit 5-Limb Poly1305 AEAD
 * ========================================================================= */

#define CHACHA_QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d,  8); \
    c += d; b ^= c; b = rotl32(b,  7); \
} while (0)

static void chacha20_block(uint8_t out[64], const uint8_t key[32],
                           uint32_t counter, const uint8_t nonce[12]) {
    uint32_t state[16];
    uint32_t x[16];
    int i;

    state[0]  = 0x61707865U;
    state[1]  = 0x3320646eU;
    state[2]  = 0x79622d32U;
    state[3]  = 0x6b206574U;
    for (i = 0; i < 8; ++i) {
        state[4 + i] = load32_le(key + 4 * i);
    }
    state[12] = counter;
    state[13] = load32_le(nonce + 0);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    memcpy(x, state, sizeof(x));

    for (i = 0; i < 10; ++i) {
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);

        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }

    for (i = 0; i < 16; ++i) {
        store32_le(out + 4 * i, x[i] + state[i]);
    }

    vl_memzero(state, sizeof(state));
    vl_memzero(x, sizeof(x));
}

static void chacha20_xor(uint8_t *out, const uint8_t *in, size_t len,
                         const uint8_t key[32], uint32_t counter,
                         const uint8_t nonce[12]) {
    uint8_t ks[64];
    size_t pos = 0;

    while (pos < len) {
        size_t chunk = len - pos;
        size_t i;
        if (chunk > 64) {
            chunk = 64;
        }
        chacha20_block(ks, key, counter++, nonce);
        for (i = 0; i < chunk; ++i) {
            out[pos + i] = (uint8_t)(in[pos + i] ^ ks[i]);
        }
        pos += chunk;
    }

    vl_memzero(ks, sizeof(ks));
}

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    size_t   buf_used;
} poly1305_ctx_t;

static void poly1305_init(poly1305_ctx_t *st, const uint8_t key[32]) {
    st->r[0] = (load32_le(key +  0)     ) & 0x03ffffffU;
    st->r[1] = (load32_le(key +  3) >> 2) & 0x03ffff03U;
    st->r[2] = (load32_le(key +  6) >> 4) & 0x03ffc0ffU;
    st->r[3] = (load32_le(key +  9) >> 6) & 0x03f03fffU;
    st->r[4] = (load32_le(key + 12) >> 8) & 0x000fffffU;

    st->h[0] = 0; st->h[1] = 0; st->h[2] = 0; st->h[3] = 0; st->h[4] = 0;

    st->pad[0] = load32_le(key + 16);
    st->pad[1] = load32_le(key + 20);
    st->pad[2] = load32_le(key + 24);
    st->pad[3] = load32_le(key + 28);

    st->buf_used = 0;
}

static void poly1305_blocks(poly1305_ctx_t *st, const uint8_t *m, size_t bytes, uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5U,  s2 = r2 * 5U,  s3 = r3 * 5U,  s4 = r4 * 5U;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;

        h0 += (load32_le(m +  0)     ) & 0x03ffffffU;
        h1 += (load32_le(m +  3) >> 2) & 0x03ffffffU;
        h2 += (load32_le(m +  6) >> 4) & 0x03ffffffU;
        h3 += (load32_le(m +  9) >> 6) & 0x03ffffffU;
        h4 += (load32_le(m + 12) >> 8) | hibit;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x03ffffffU;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x03ffffffU;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x03ffffffU;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x03ffffffU;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x03ffffffU;
        h0 += c * 5U; c = h0 >> 26; h0 &= 0x03ffffffU;
        h1 += c;

        m += 16;
        bytes -= 16;
    }

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update(poly1305_ctx_t *st, const uint8_t *m, size_t bytes) {
    if (bytes == 0) {
        return;
    }
    if (st->buf_used > 0) {
        size_t want = 16 - st->buf_used;
        if (bytes < want) {
            memcpy(st->buf + st->buf_used, m, bytes);
            st->buf_used += bytes;
            return;
        }
        memcpy(st->buf + st->buf_used, m, want);
        poly1305_blocks(st, st->buf, 16, 1U << 24);
        m += want;
        bytes -= want;
        st->buf_used = 0;
    }
    if (bytes >= 16) {
        size_t full = bytes & ~(size_t)15U;
        poly1305_blocks(st, m, full, 1U << 24);
        m += full;
        bytes -= full;
    }
    if (bytes > 0) {
        memcpy(st->buf, m, bytes);
        st->buf_used = bytes;
    }
}

static void poly1305_final(poly1305_ctx_t *st, uint8_t mac[16]) {
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4;
    uint32_t mask;
    uint64_t f;

    if (st->buf_used > 0) {
        st->buf[st->buf_used] = 1;
        if (st->buf_used + 1 < 16) {
            memset(st->buf + st->buf_used + 1, 0, 15 - st->buf_used);
        }
        poly1305_blocks(st, st->buf, 16, 0);
    }

    h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];

    c = h1 >> 26; h1 &= 0x03ffffffU;
    h2 += c; c = h2 >> 26; h2 &= 0x03ffffffU;
    h3 += c; c = h3 >> 26; h3 &= 0x03ffffffU;
    h4 += c; c = h4 >> 26; h4 &= 0x03ffffffU;
    h0 += c * 5U; c = h0 >> 26; h0 &= 0x03ffffffU;
    h1 += c;

    g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x03ffffffU;
    g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03ffffffU;
    g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03ffffffU;
    g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03ffffffU;
    g4 = h4 + c - (1U << 26);

    mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0      ) | (h1 << 26);
    h1 = (h1 >>  6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 <<  8);

    f = (uint64_t)h0 + st->pad[0];               h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32);   h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32);   h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32);   h3 = (uint32_t)f;

    store32_le(mac +  0, h0);
    store32_le(mac +  4, h1);
    store32_le(mac +  8, h2);
    store32_le(mac + 12, h3);

    vl_memzero(st, sizeof(*st));
}

static void aead_compute_tag(uint8_t tag[16],
                             const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len) {
    static const uint8_t ZEROS[16] = { 0 };
    uint8_t otk_blk[64];
    uint8_t lens[16];
    poly1305_ctx_t pctx;
    size_t pad_aad = (16U - (aad_len & 15U)) & 15U;
    size_t pad_ct  = (16U - (ct_len & 15U)) & 15U;

    chacha20_block(otk_blk, key, 0, nonce);
    poly1305_init(&pctx, otk_blk);
    vl_memzero(otk_blk, sizeof(otk_blk));

    if (aad && aad_len > 0) {
        poly1305_update(&pctx, aad, aad_len);
        if (pad_aad > 0) {
            poly1305_update(&pctx, ZEROS, pad_aad);
        }
    }
    if (ct && ct_len > 0) {
        poly1305_update(&pctx, ct, ct_len);
        if (pad_ct > 0) {
            poly1305_update(&pctx, ZEROS, pad_ct);
        }
    }

    store64_le(lens, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_update(&pctx, lens, 16);
    poly1305_final(&pctx, tag);
}

int vl_aead_encrypt(uint8_t *ct_and_tag, const uint8_t *pt, size_t pt_len,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t key[32], const uint8_t nonce[12]) {
    chacha20_xor(ct_and_tag, pt, pt_len, key, 1, nonce);
    aead_compute_tag(ct_and_tag + pt_len, key, nonce, aad, aad_len, ct_and_tag, pt_len);
    return 0;
}

int vl_aead_decrypt(uint8_t *pt, const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t key[32], const uint8_t nonce[12]) {
    uint8_t expected_tag[16];
    size_t ct_len;

    if (ct_and_tag_len < VL_TAG_LEN) {
        return -1;
    }
    ct_len = ct_and_tag_len - VL_TAG_LEN;
    aead_compute_tag(expected_tag, key, nonce, aad, aad_len, ct_and_tag, ct_len);
    if (!vl_ct_eq(expected_tag, ct_and_tag + ct_len, VL_TAG_LEN)) {
        vl_memzero(expected_tag, sizeof(expected_tag));
        if (pt && ct_len > 0) {
            vl_memzero(pt, ct_len);
        }
        return -1;
    }
    vl_memzero(expected_tag, sizeof(expected_tag));
    chacha20_xor(pt, ct_and_tag, ct_len, key, 1, nonce);
    return 0;
}

/* =========================================================================
 * VL1 Traffic Padding (Fixed-Bucket)
 * ========================================================================= */

size_t vl_padded_len(size_t plain_len) {
    static const size_t BUCKETS[5] = { 256, 1024, 4096, 16384, 65536 };
    size_t need = 4 + plain_len;
    size_t i;

    for (i = 0; i < 5; ++i) {
        if (BUCKETS[i] >= need) {
            return BUCKETS[i];
        }
    }
    return ((need + 4095U) / 4096U) * 4096U;
}

int vl_pad(uint8_t *out, size_t out_cap, const uint8_t *in, size_t in_len,
           int deterministic, size_t *out_len) {
    size_t b = vl_padded_len(in_len);
    size_t pad_bytes;

    if (b > out_cap || in_len > 0xffffffffU) {
        return -1;
    }
    store32_be(out, (uint32_t)in_len);
    if (in_len > 0) {
        memmove(out + 4, in, in_len);
    }
    pad_bytes = b - 4 - in_len;
    if (pad_bytes > 0) {
        if (deterministic) {
            memset(out + 4 + in_len, 0, pad_bytes);
        } else {
            if (vl_random_bytes(out + 4 + in_len, pad_bytes) != 0) {
                return -1;
            }
        }
    }
    if (out_len) {
        *out_len = b;
    }
    return 0;
}

int vl_unpad(const uint8_t *in, size_t in_len, const uint8_t **out_ptr, size_t *out_len) {
    uint32_t l;
    if (in_len < 4) {
        return -1;
    }
    l = load32_be(in);
    if ((size_t)l > in_len - 4) {
        return -1;
    }
    *out_ptr = in + 4;
    *out_len = (size_t)l;
    return 0;
}

/* =========================================================================
 * VL1 Identity, Blinded Mailbox & Safety Numbers
 * ========================================================================= */

void vl_mailbox_id(uint8_t out[32], const uint8_t ik_pub[32]) {
    static const char PREFIX[] = "VL1:MAILBOX:";
    vl_sha256_ctx_t ctx;
    vl_sha256_init(&ctx);
    vl_sha256_update(&ctx, (const uint8_t *)PREFIX, sizeof(PREFIX) - 1);
    vl_sha256_update(&ctx, ik_pub, 32);
    vl_sha256_final(&ctx, out);
}

int vl_safety_number(char out_num[VL_SAFETY_NUM_SZ], uint8_t out_emoji_idx[8],
                     const uint8_t ik_a[32], const uint8_t ik_b[32]) {
    uint8_t combined[64];
    uint8_t buf[48];
    uint8_t ebuf[32];
    vl_sha256_ctx_t sctx;
    int g, pos = 0;

    if (memcmp(ik_a, ik_b, 32) <= 0) {
        memcpy(combined, ik_a, 32);
        memcpy(combined + 32, ik_b, 32);
    } else {
        memcpy(combined, ik_b, 32);
        memcpy(combined + 32, ik_a, 32);
    }

    if (vl_hkdf_sha256(buf, 48, NULL, 0, combined, 64,
                       (const uint8_t *)"VL1:SAFETY_NUM", 14) != 0) {
        return -1;
    }

    for (g = 0; g < 12; ++g) {
        uint32_t val = load32_be(buf + 4 * g) % 100000U;
        if (g > 0) {
            out_num[pos++] = ' ';
        }
        out_num[pos++] = (char)('0' + (val / 10000U) % 10U);
        out_num[pos++] = (char)('0' + (val /  1000U) % 10U);
        out_num[pos++] = (char)('0' + (val /   100U) % 10U);
        out_num[pos++] = (char)('0' + (val /    10U) % 10U);
        out_num[pos++] = (char)('0' + (val          ) % 10U);
    }
    out_num[pos] = '\0';

    if (out_emoji_idx) {
        vl_sha256_init(&sctx);
        vl_sha256_update(&sctx, (const uint8_t *)"VL1:SAFETY_EMOJI:", 17);
        vl_sha256_update(&sctx, combined, 64);
        vl_sha256_final(&sctx, ebuf);
        for (g = 0; g < 8; ++g) {
            out_emoji_idx[g] = (uint8_t)(ebuf[g] % 32U);
        }
        vl_memzero(ebuf, sizeof(ebuf));
    }

    vl_memzero(buf, sizeof(buf));
    vl_memzero(combined, sizeof(combined));
    return 0;
}

/* =========================================================================
 * VL1 X3DH + PQ-PSK Hybrid Init & Double Ratchet
 * ========================================================================= */

static int kdf_rk(uint8_t new_rk[32], uint8_t new_ck[32],
                  const uint8_t rk[32], const uint8_t dh_out[32]) {
    uint8_t okm[64];
    int rc = vl_hkdf_sha256(okm, 64, rk, 32, dh_out, 32,
                            (const uint8_t *)"VL1:RATCHET_RK", 14);
    if (rc == 0) {
        memcpy(new_rk, okm, 32);
        memcpy(new_ck, okm + 32, 32);
    }
    vl_memzero(okm, sizeof(okm));
    return rc;
}

static void kdf_ck(uint8_t mk[32], uint8_t next_ck[32], const uint8_t ck[32]) {
    static const uint8_t ONE[1] = { 0x01 };
    static const uint8_t TWO[1] = { 0x02 };
    uint8_t tmp_mk[32], tmp_ck[32];

    vl_hmac_sha256(tmp_mk, ck, 32, ONE, 1);
    vl_hmac_sha256(tmp_ck, ck, 32, TWO, 1);
    memcpy(mk, tmp_mk, 32);
    memcpy(next_ck, tmp_ck, 32);
    vl_memzero(tmp_mk, sizeof(tmp_mk));
    vl_memzero(tmp_ck, sizeof(tmp_ck));
}

static int msg_nonce(uint8_t nonce[12], const uint8_t mk[32]) {
    return vl_hkdf_sha256(nonce, 12, NULL, 0, mk, 32,
                          (const uint8_t *)"VL1:MSG_NONCE", 13);
}

int vl_x3dh_rk0(uint8_t rk0[32],
                const uint8_t ik_priv[32], const uint8_t ek_or_spk_priv[32],
                const uint8_t peer_ik_pub[32], const uint8_t peer_spk_or_ek_pub[32],
                const uint8_t *psk32, int is_initiator) {
    uint8_t ikm[128];
    uint8_t zero_salt[32];
    int rc = 0;

    memset(zero_salt, 0, sizeof(zero_salt));
    if (is_initiator) {
        if (vl_x25519_scalarmult(ikm +  0, ik_priv, peer_spk_or_ek_pub) != 0 ||
            vl_x25519_scalarmult(ikm + 32, ek_or_spk_priv, peer_ik_pub) != 0 ||
            vl_x25519_scalarmult(ikm + 64, ek_or_spk_priv, peer_spk_or_ek_pub) != 0) {
            rc = -1;
        }
    } else {
        if (vl_x25519_scalarmult(ikm +  0, ek_or_spk_priv, peer_ik_pub) != 0 ||
            vl_x25519_scalarmult(ikm + 32, ik_priv, peer_spk_or_ek_pub) != 0 ||
            vl_x25519_scalarmult(ikm + 64, ek_or_spk_priv, peer_spk_or_ek_pub) != 0) {
            rc = -1;
        }
    }

    if (rc == 0) {
        if (psk32) {
            memcpy(ikm + 96, psk32, 32);
        } else {
            memset(ikm + 96, 0, 32);
        }
        rc = vl_hkdf_sha256(rk0, 32, zero_salt, 32, ikm, 128,
                            (const uint8_t *)"VL1:X3DH_INIT", 13);
    }

    vl_memzero(ikm, sizeof(ikm));
    return rc;
}

int vl_ratchet_init_initiator(vl_ratchet_t *st,
                              const uint8_t ik_priv[32], const uint8_t *ek_priv_opt,
                              const uint8_t peer_ik_pub[32], const uint8_t peer_spk_pub[32],
                              const uint8_t *psk32) {
    uint8_t rk0[32];
    uint8_t dh_out[32];

    vl_memzero(st, sizeof(*st));
    if (ek_priv_opt) {
        memcpy(st->dhs_priv, ek_priv_opt, 32);
        if (vl_x25519_base(st->dhs_pub, st->dhs_priv) != 0) {
            vl_ratchet_wipe(st);
            return -1;
        }
    } else {
        if (vl_x25519_keygen(st->dhs_priv, st->dhs_pub) != 0) {
            vl_ratchet_wipe(st);
            return -1;
        }
    }

    if (vl_x3dh_rk0(rk0, ik_priv, st->dhs_priv, peer_ik_pub, peer_spk_pub, psk32, 1) != 0) {
        vl_memzero(rk0, sizeof(rk0));
        vl_ratchet_wipe(st);
        return -1;
    }

    memcpy(st->dhr, peer_spk_pub, 32);
    st->has_dhr = 1;

    if (vl_x25519_scalarmult(dh_out, st->dhs_priv, st->dhr) != 0 ||
        kdf_rk(st->rk, st->cks, rk0, dh_out) != 0) {
        vl_memzero(rk0, sizeof(rk0));
        vl_memzero(dh_out, sizeof(dh_out));
        vl_ratchet_wipe(st);
        return -1;
    }

    st->has_cks = 1;
    st->has_ckr = 0;
    st->ns = 0;
    st->nr = 0;
    st->pn = 0;

    vl_memzero(rk0, sizeof(rk0));
    vl_memzero(dh_out, sizeof(dh_out));
    return 0;
}

int vl_ratchet_init_responder(vl_ratchet_t *st,
                              const uint8_t ik_priv[32], const uint8_t spk_priv[32],
                              const uint8_t peer_ik_pub[32], const uint8_t peer_ek_pub[32],
                              const uint8_t *psk32) {
    vl_memzero(st, sizeof(*st));
    memcpy(st->dhs_priv, spk_priv, 32);
    if (vl_x25519_base(st->dhs_pub, st->dhs_priv) != 0) {
        vl_ratchet_wipe(st);
        return -1;
    }
    if (vl_x3dh_rk0(st->rk, ik_priv, spk_priv, peer_ik_pub, peer_ek_pub, psk32, 0) != 0) {
        vl_ratchet_wipe(st);
        return -1;
    }
    st->has_dhr = 0;
    st->has_cks = 0;
    st->has_ckr = 0;
    st->ns = 0;
    st->nr = 0;
    st->pn = 0;
    return 0;
}

int vl_ratchet_encrypt(vl_ratchet_t *st,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *out, size_t out_cap, size_t *out_len,
                       int deterministic_pad) {
    uint8_t mk[32];
    uint8_t nonce[12];
    size_t padded_sz;
    size_t total_sz;

    if (!st->has_cks) {
        return -1;
    }

    padded_sz = vl_padded_len(pt_len);
    total_sz  = VL_HEADER_LEN + padded_sz + VL_TAG_LEN;
    if (total_sz > out_cap) {
        return -1;
    }

    /* Build padded plaintext directly inside out + VL_HEADER_LEN (zero-malloc) */
    if (vl_pad(out + VL_HEADER_LEN, out_cap - VL_HEADER_LEN, pt, pt_len,
               deterministic_pad, &padded_sz) != 0) {
        return -1;
    }

    /* Build 40-byte header */
    memcpy(out, st->dhs_pub, 32);
    store32_be(out + 32, st->pn);
    store32_be(out + 36, st->ns);

    kdf_ck(mk, st->cks, st->cks);
    st->ns += 1;

    if (msg_nonce(nonce, mk) != 0) {
        vl_memzero(mk, sizeof(mk));
        return -1;
    }

    vl_aead_encrypt(out + VL_HEADER_LEN, out + VL_HEADER_LEN, padded_sz,
                    out, VL_HEADER_LEN, mk, nonce);

    vl_memzero(mk, sizeof(mk));
    vl_memzero(nonce, sizeof(nonce));

    *out_len = VL_HEADER_LEN + padded_sz + VL_TAG_LEN;
    return 0;
}

static int skip_message_keys(vl_ratchet_t *st, uint32_t until) {
    if (!st->has_ckr) {
        return 0;
    }
    if (until < st->nr) {
        return -1;
    }
    if ((until - st->nr) > VL_MAX_SKIP) {
        return -1;
    }
    while (st->nr < until) {
        uint8_t mk[32];
        vl_skipped_key_t *slot = &st->skipped[st->skip_write_idx % VL_MAX_SKIP];
        kdf_ck(mk, st->ckr, st->ckr);
        memcpy(slot->dh_pub, st->dhr, 32);
        slot->n = st->nr;
        memcpy(slot->mk, mk, 32);
        slot->used = 1;
        st->skip_write_idx = (st->skip_write_idx + 1U) % VL_MAX_SKIP;
        st->nr += 1;
        vl_memzero(mk, sizeof(mk));
    }
    return 0;
}

int vl_ratchet_decrypt_ex(vl_ratchet_t *st,
                          const uint8_t *msg, size_t msg_len,
                          uint8_t *out, size_t out_cap, size_t *out_len,
                          const uint8_t *forced_next_dhs_priv) {
    const uint8_t *header;
    const uint8_t *dh_pub;
    const uint8_t *ct;
    size_t ct_len, pt_padded_len;
    uint32_t pn, n;
    uint8_t mk[32];
    uint8_t nonce[12];
    uint8_t dh_out[32];
    const uint8_t *unpadded_ptr = NULL;
    size_t unpadded_len = 0;
    vl_ratchet_t tmp;
    int i;

    if (msg_len < VL_HEADER_LEN + VL_TAG_LEN + 4) {
        return -1;
    }

    header = msg;
    dh_pub = msg;
    pn     = load32_be(msg + 32);
    n      = load32_be(msg + 36);
    ct     = msg + VL_HEADER_LEN;
    ct_len = msg_len - VL_HEADER_LEN;
    pt_padded_len = ct_len - VL_TAG_LEN;

    if (pt_padded_len > out_cap) {
        return -1;
    }

    /* 1. Check skipped message keys ring buffer first */
    for (i = 0; i < VL_MAX_SKIP; ++i) {
        if (st->skipped[i].used &&
            st->skipped[i].n == n &&
            vl_ct_eq(st->skipped[i].dh_pub, dh_pub, 32)) {
            if (msg_nonce(nonce, st->skipped[i].mk) != 0) {
                return -1;
            }
            if (vl_aead_decrypt(out, ct, ct_len, header, VL_HEADER_LEN,
                                st->skipped[i].mk, nonce) != 0) {
                vl_memzero(nonce, sizeof(nonce));
                return -1;
            }
            vl_memzero(nonce, sizeof(nonce));
            if (vl_unpad(out, pt_padded_len, &unpadded_ptr, &unpadded_len) != 0) {
                vl_memzero(out, pt_padded_len);
                return -1;
            }
            memmove(out, unpadded_ptr, unpadded_len);
            if (pt_padded_len > unpadded_len) {
                vl_memzero(out + unpadded_len, pt_padded_len - unpadded_len);
            }
            vl_memzero(&st->skipped[i], sizeof(st->skipped[i]));
            *out_len = unpadded_len;
            return 0;
        }
    }

    /* 2. Work on a stack copy so forged packets never corrupt live ratchet state */
    tmp = *st;

    if (!tmp.has_dhr || !vl_ct_eq(tmp.dhr, dh_pub, 32)) {
        if (tmp.has_ckr) {
            if (skip_message_keys(&tmp, pn) != 0) {
                vl_memzero(&tmp, sizeof(tmp));
                return -1;
            }
        }
        tmp.pn = tmp.ns;
        tmp.ns = 0;
        tmp.nr = 0;
        memcpy(tmp.dhr, dh_pub, 32);
        tmp.has_dhr = 1;

        if (vl_x25519_scalarmult(dh_out, tmp.dhs_priv, tmp.dhr) != 0 ||
            kdf_rk(tmp.rk, tmp.ckr, tmp.rk, dh_out) != 0) {
            vl_memzero(dh_out, sizeof(dh_out));
            vl_memzero(&tmp, sizeof(tmp));
            return -1;
        }
        tmp.has_ckr = 1;

        if (forced_next_dhs_priv) {
            memcpy(tmp.dhs_priv, forced_next_dhs_priv, 32);
            if (vl_x25519_base(tmp.dhs_pub, tmp.dhs_priv) != 0) {
                vl_memzero(dh_out, sizeof(dh_out));
                vl_memzero(&tmp, sizeof(tmp));
                return -1;
            }
        } else {
            if (vl_x25519_keygen(tmp.dhs_priv, tmp.dhs_pub) != 0) {
                vl_memzero(dh_out, sizeof(dh_out));
                vl_memzero(&tmp, sizeof(tmp));
                return -1;
            }
        }

        if (vl_x25519_scalarmult(dh_out, tmp.dhs_priv, tmp.dhr) != 0 ||
            kdf_rk(tmp.rk, tmp.cks, tmp.rk, dh_out) != 0) {
            vl_memzero(dh_out, sizeof(dh_out));
            vl_memzero(&tmp, sizeof(tmp));
            return -1;
        }
        tmp.has_cks = 1;
        vl_memzero(dh_out, sizeof(dh_out));
    }

    if (!tmp.has_ckr || skip_message_keys(&tmp, n) != 0) {
        vl_memzero(&tmp, sizeof(tmp));
        return -1;
    }

    kdf_ck(mk, tmp.ckr, tmp.ckr);
    tmp.nr += 1;

    if (msg_nonce(nonce, mk) != 0 ||
        vl_aead_decrypt(out, ct, ct_len, header, VL_HEADER_LEN, mk, nonce) != 0) {
        vl_memzero(mk, sizeof(mk));
        vl_memzero(nonce, sizeof(nonce));
        vl_memzero(&tmp, sizeof(tmp));
        return -1;
    }

    vl_memzero(mk, sizeof(mk));
    vl_memzero(nonce, sizeof(nonce));

    if (vl_unpad(out, pt_padded_len, &unpadded_ptr, &unpadded_len) != 0) {
        vl_memzero(out, pt_padded_len);
        vl_memzero(&tmp, sizeof(tmp));
        return -1;
    }

    memmove(out, unpadded_ptr, unpadded_len);
    if (pt_padded_len > unpadded_len) {
        vl_memzero(out + unpadded_len, pt_padded_len - unpadded_len);
    }

    *st = tmp;
    vl_memzero(&tmp, sizeof(tmp));
    *out_len = unpadded_len;
    return 0;
}

int vl_ratchet_decrypt(vl_ratchet_t *st,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t *out, size_t out_cap, size_t *out_len) {
    return vl_ratchet_decrypt_ex(st, msg, msg_len, out, out_cap, out_len, NULL);
}

void vl_ratchet_wipe(vl_ratchet_t *st) {
    vl_memzero(st, sizeof(*st));
}

/* =========================================================================
 * VL1 Sealed Sender (VL1S)
 * ========================================================================= */

int vl_seal_ex(uint8_t *out, size_t out_cap, size_t *out_len,
               const uint8_t recipient_ik_pub[32],
               const uint8_t sender_ik_pub[32],
               uint8_t flags,
               const uint8_t *inner_msg, size_t inner_len,
               const uint8_t *forced_eph_priv,
               int deterministic_pad) {
    uint8_t eph_priv[32];
    uint8_t eph_pub[32];
    uint8_t shared[32];
    uint8_t salt[64];
    uint8_t okm[44];
    uint8_t recipient_mailbox[32];
    uint8_t aad[68];
    size_t inner_env_len = 34 + inner_len;
    size_t padded_sz = vl_padded_len(inner_env_len);
    size_t total_sz  = 4 + 32 + padded_sz + VL_TAG_LEN;
    size_t pad_bytes;

    if (total_sz > out_cap || inner_env_len > 0xffffffffU) {
        return -1;
    }

    if (forced_eph_priv) {
        memcpy(eph_priv, forced_eph_priv, 32);
        if (vl_x25519_base(eph_pub, eph_priv) != 0) {
            vl_memzero(eph_priv, sizeof(eph_priv));
            return -1;
        }
    } else {
        if (vl_x25519_keygen(eph_priv, eph_pub) != 0) {
            return -1;
        }
    }

    if (vl_x25519_scalarmult(shared, eph_priv, recipient_ik_pub) != 0) {
        vl_memzero(eph_priv, sizeof(eph_priv));
        return -1;
    }
    vl_memzero(eph_priv, sizeof(eph_priv));

    memcpy(salt, eph_pub, 32);
    memcpy(salt + 32, recipient_ik_pub, 32);
    if (vl_hkdf_sha256(okm, 44, salt, 64, shared, 32,
                       (const uint8_t *)"VL1:SEALED_SENDER", 17) != 0) {
        vl_memzero(shared, sizeof(shared));
        return -1;
    }
    vl_memzero(shared, sizeof(shared));

    vl_mailbox_id(recipient_mailbox, recipient_ik_pub);
    memcpy(aad, "VL1S", 4);
    memcpy(aad + 4, eph_pub, 32);
    memcpy(aad + 36, recipient_mailbox, 32);

    /* Build padded inner envelope in-place inside out + 36 */
    if (inner_len > 0) {
        memmove(out + 36 + 4 + 34, inner_msg, inner_len);
    }
    memcpy(out, "VL1S", 4);
    memcpy(out + 4, eph_pub, 32);
    store32_be(out + 36, (uint32_t)inner_env_len);
    out[40] = 0x01;
    out[41] = flags;
    memcpy(out + 42, sender_ik_pub, 32);

    pad_bytes = padded_sz - 4 - inner_env_len;
    if (pad_bytes > 0) {
        if (deterministic_pad) {
            memset(out + 74 + inner_len, 0, pad_bytes);
        } else {
            if (vl_random_bytes(out + 74 + inner_len, pad_bytes) != 0) {
                vl_memzero(okm, sizeof(okm));
                return -1;
            }
        }
    }

    vl_aead_encrypt(out + 36, out + 36, padded_sz, aad, 68, okm, okm + 32);
    vl_memzero(okm, sizeof(okm));

    *out_len = total_sz;
    return 0;
}

int vl_seal(uint8_t *out, size_t out_cap, size_t *out_len,
            const uint8_t recipient_ik_pub[32],
            const uint8_t sender_ik_pub[32],
            uint8_t flags,
            const uint8_t *inner_msg, size_t inner_len) {
    return vl_seal_ex(out, out_cap, out_len, recipient_ik_pub, sender_ik_pub,
                      flags, inner_msg, inner_len, NULL, 0);
}

int vl_unseal(uint8_t *out, size_t out_cap, size_t *out_len,
              uint8_t *out_flags, uint8_t out_sender_ik_pub[32],
              const uint8_t recipient_ik_priv[32], const uint8_t recipient_ik_pub[32],
              const uint8_t *blob, size_t blob_len) {
    const uint8_t *eph_pub;
    const uint8_t *ct;
    size_t ct_len, pt_padded_len;
    uint8_t shared[32];
    uint8_t salt[64];
    uint8_t okm[44];
    uint8_t recipient_mailbox[32];
    uint8_t aad[68];
    const uint8_t *inner_env = NULL;
    size_t inner_env_len = 0;
    size_t payload_len;

    if (blob_len < 4 + 32 + 4 + VL_TAG_LEN || memcmp(blob, "VL1S", 4) != 0) {
        return -1;
    }

    eph_pub = blob + 4;
    ct      = blob + 36;
    ct_len  = blob_len - 36;
    pt_padded_len = ct_len - VL_TAG_LEN;

    if (pt_padded_len > out_cap) {
        return -1;
    }

    if (vl_x25519_scalarmult(shared, recipient_ik_priv, eph_pub) != 0) {
        return -1;
    }

    memcpy(salt, eph_pub, 32);
    memcpy(salt + 32, recipient_ik_pub, 32);
    if (vl_hkdf_sha256(okm, 44, salt, 64, shared, 32,
                       (const uint8_t *)"VL1:SEALED_SENDER", 17) != 0) {
        vl_memzero(shared, sizeof(shared));
        return -1;
    }
    vl_memzero(shared, sizeof(shared));

    vl_mailbox_id(recipient_mailbox, recipient_ik_pub);
    memcpy(aad, "VL1S", 4);
    memcpy(aad + 4, eph_pub, 32);
    memcpy(aad + 36, recipient_mailbox, 32);

    if (vl_aead_decrypt(out, ct, ct_len, aad, 68, okm, okm + 32) != 0) {
        vl_memzero(okm, sizeof(okm));
        return -1;
    }
    vl_memzero(okm, sizeof(okm));

    if (vl_unpad(out, pt_padded_len, &inner_env, &inner_env_len) != 0 ||
        inner_env_len < 34 || inner_env[0] != 0x01) {
        vl_memzero(out, pt_padded_len);
        return -1;
    }

    if (out_flags) {
        *out_flags = inner_env[1];
    }
    if (out_sender_ik_pub) {
        memcpy(out_sender_ik_pub, inner_env + 2, 32);
    }

    payload_len = inner_env_len - 34;
    memmove(out, inner_env + 34, payload_len);
    if (pt_padded_len > payload_len) {
        vl_memzero(out + payload_len, pt_padded_len - payload_len);
    }
    *out_len = payload_len;
    return 0;
}

/* =========================================================================
 * VL1 Multi-Hop Onion Routing (VL1O)
 * ========================================================================= */

static int onion_encrypt_inner(uint8_t *out, size_t out_cap, size_t *out_len,
                               const uint8_t relay_pub[32],
                               size_t inner_len,
                               const uint8_t *forced_eph_priv) {
    uint8_t eph_priv[32];
    uint8_t eph_pub[32];
    uint8_t shared[32];
    uint8_t salt[64];
    uint8_t okm[44];
    uint8_t aad[36];
    size_t total_sz = 36 + inner_len + VL_TAG_LEN;

    if (total_sz > out_cap) {
        return -1;
    }

    if (forced_eph_priv) {
        memcpy(eph_priv, forced_eph_priv, 32);
        if (vl_x25519_base(eph_pub, eph_priv) != 0) {
            vl_memzero(eph_priv, sizeof(eph_priv));
            return -1;
        }
    } else {
        if (vl_x25519_keygen(eph_priv, eph_pub) != 0) {
            return -1;
        }
    }

    if (vl_x25519_scalarmult(shared, eph_priv, relay_pub) != 0) {
        vl_memzero(eph_priv, sizeof(eph_priv));
        return -1;
    }
    vl_memzero(eph_priv, sizeof(eph_priv));

    memcpy(salt, eph_pub, 32);
    memcpy(salt + 32, relay_pub, 32);
    if (vl_hkdf_sha256(okm, 44, salt, 64, shared, 32,
                       (const uint8_t *)"VL1:ONION_HOP", 13) != 0) {
        vl_memzero(shared, sizeof(shared));
        return -1;
    }
    vl_memzero(shared, sizeof(shared));

    memcpy(out, "VL1O", 4);
    memcpy(out + 4, eph_pub, 32);
    memcpy(aad, "VL1O", 4);
    memcpy(aad + 4, eph_pub, 32);

    vl_aead_encrypt(out + 36, out + 36, inner_len, aad, 36, okm, okm + 32);
    vl_memzero(okm, sizeof(okm));

    *out_len = total_sz;
    return 0;
}

int vl_onion_wrap_deliver_ex(uint8_t *out, size_t out_cap, size_t *out_len,
                             const uint8_t relay_pub[32],
                             const uint8_t dest_mailbox[32],
                             const uint8_t *inner_vl1s, size_t inner_vl1s_len,
                             const uint8_t *forced_eph_priv) {
    size_t inner_len = 1 + 32 + inner_vl1s_len;
    if (36 + inner_len + VL_TAG_LEN > out_cap) {
        return -1;
    }
    if (inner_vl1s_len > 0) {
        memmove(out + 36 + 33, inner_vl1s, inner_vl1s_len);
    }
    out[36] = VL_ONION_DELIVER;
    memcpy(out + 37, dest_mailbox, 32);
    return onion_encrypt_inner(out, out_cap, out_len, relay_pub, inner_len, forced_eph_priv);
}

int vl_onion_wrap_deliver(uint8_t *out, size_t out_cap, size_t *out_len,
                          const uint8_t relay_pub[32],
                          const uint8_t dest_mailbox[32],
                          const uint8_t *inner_vl1s, size_t inner_vl1s_len) {
    return vl_onion_wrap_deliver_ex(out, out_cap, out_len, relay_pub, dest_mailbox,
                                    inner_vl1s, inner_vl1s_len, NULL);
}

int vl_onion_wrap_forward_ex(uint8_t *out, size_t out_cap, size_t *out_len,
                             const uint8_t relay_pub[32],
                             const char *next_addr, uint8_t next_addr_len,
                             const uint8_t *inner_vl1o, size_t inner_vl1o_len,
                             const uint8_t *forced_eph_priv) {
    size_t inner_len = 2 + (size_t)next_addr_len + inner_vl1o_len;
    if (36 + inner_len + VL_TAG_LEN > out_cap) {
        return -1;
    }
    if (inner_vl1o_len > 0) {
        memmove(out + 36 + 2 + next_addr_len, inner_vl1o, inner_vl1o_len);
    }
    out[36] = VL_ONION_FORWARD;
    out[37] = next_addr_len;
    memcpy(out + 38, next_addr, next_addr_len);
    return onion_encrypt_inner(out, out_cap, out_len, relay_pub, inner_len, forced_eph_priv);
}

int vl_onion_unwrap(uint8_t *out, size_t out_cap, size_t *out_len,
                    uint8_t *out_mode, uint8_t out_dest_mailbox[32],
                    char out_next_addr[256],
                    const uint8_t relay_priv[32], const uint8_t relay_pub[32],
                    const uint8_t *blob, size_t blob_len) {
    const uint8_t *eph_pub;
    const uint8_t *ct;
    size_t ct_len, pt_len;
    uint8_t shared[32];
    uint8_t salt[64];
    uint8_t okm[44];
    uint8_t aad[36];
    uint8_t mode;

    if (blob_len < 36 + 1 + VL_TAG_LEN || memcmp(blob, "VL1O", 4) != 0) {
        return -1;
    }

    eph_pub = blob + 4;
    ct      = blob + 36;
    ct_len  = blob_len - 36;
    pt_len  = ct_len - VL_TAG_LEN;

    if (pt_len > out_cap) {
        return -1;
    }

    if (vl_x25519_scalarmult(shared, relay_priv, eph_pub) != 0) {
        return -1;
    }
    memcpy(salt, eph_pub, 32);
    memcpy(salt + 32, relay_pub, 32);
    if (vl_hkdf_sha256(okm, 44, salt, 64, shared, 32,
                       (const uint8_t *)"VL1:ONION_HOP", 13) != 0) {
        vl_memzero(shared, sizeof(shared));
        return -1;
    }
    vl_memzero(shared, sizeof(shared));

    memcpy(aad, "VL1O", 4);
    memcpy(aad + 4, eph_pub, 32);

    if (vl_aead_decrypt(out, ct, ct_len, aad, 36, okm, okm + 32) != 0) {
        vl_memzero(okm, sizeof(okm));
        return -1;
    }
    vl_memzero(okm, sizeof(okm));

    mode = out[0];
    if (out_mode) {
        *out_mode = mode;
    }

    if (mode == VL_ONION_DELIVER) {
        size_t payload_len;
        if (pt_len < 33) {
            vl_memzero(out, pt_len);
            return -1;
        }
        if (out_dest_mailbox) {
            memcpy(out_dest_mailbox, out + 1, 32);
        }
        payload_len = pt_len - 33;
        memmove(out, out + 33, payload_len);
        vl_memzero(out + payload_len, 33);
        *out_len = payload_len;
        return 0;
    } else if (mode == VL_ONION_FORWARD) {
        uint8_t alen;
        size_t payload_len;
        if (pt_len < 2) {
            vl_memzero(out, pt_len);
            return -1;
        }
        alen = out[1];
        if (pt_len < (size_t)2 + (size_t)alen) {
            vl_memzero(out, pt_len);
            return -1;
        }
        if (out_next_addr) {
            memcpy(out_next_addr, out + 2, alen);
            out_next_addr[alen] = '\0';
        }
        payload_len = pt_len - 2 - alen;
        memmove(out, out + 2 + alen, payload_len);
        vl_memzero(out + payload_len, 2 + alen);
        *out_len = payload_len;
        return 0;
    }

    vl_memzero(out, pt_len);
    return -1;
}

/* =========================================================================
 * VL1 Encrypted Local Vault (VL1V)
 * ========================================================================= */

int vl_vault_encrypt_ex(uint8_t *out, size_t out_cap, size_t *out_len,
                        const uint8_t *password, size_t password_len,
                        const uint8_t salt[16], uint32_t iterations,
                        const uint8_t nonce[12],
                        const uint8_t *pt, size_t pt_len) {
    uint8_t key[32];
    size_t total_sz = 36 + pt_len + VL_TAG_LEN;

    if (total_sz > out_cap || iterations == 0) {
        return -1;
    }
    if (vl_pbkdf2_hmac_sha256(key, 32, password, password_len,
                              salt, 16, iterations) != 0) {
        return -1;
    }

    if (pt_len > 0) {
        memmove(out + 36, pt, pt_len);
    }
    memcpy(out, "VL1V", 4);
    memcpy(out + 4, salt, 16);
    store32_be(out + 20, iterations);
    memcpy(out + 24, nonce, 12);

    vl_aead_encrypt(out + 36, out + 36, pt_len, out, 36, key, nonce);
    vl_memzero(key, sizeof(key));

    *out_len = total_sz;
    return 0;
}

int vl_vault_encrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                     const uint8_t *password, size_t password_len,
                     uint32_t iterations,
                     const uint8_t *pt, size_t pt_len) {
    uint8_t salt[16];
    uint8_t nonce[12];
    int rc;

    if (vl_random_bytes(salt, sizeof(salt)) != 0 ||
        vl_random_bytes(nonce, sizeof(nonce)) != 0) {
        return -1;
    }
    rc = vl_vault_encrypt_ex(out, out_cap, out_len, password, password_len,
                             salt, iterations, nonce, pt, pt_len);
    vl_memzero(salt, sizeof(salt));
    vl_memzero(nonce, sizeof(nonce));
    return rc;
}

int vl_vault_decrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                     const uint8_t *password, size_t password_len,
                     const uint8_t *blob, size_t blob_len) {
    uint8_t key[32];
    uint32_t iterations;
    size_t ct_len, pt_len;

    if (blob_len < 36 + VL_TAG_LEN || memcmp(blob, "VL1V", 4) != 0) {
        return -1;
    }
    iterations = load32_be(blob + 20);
    if (iterations == 0) {
        return -1;
    }
    ct_len = blob_len - 36;
    pt_len = ct_len - VL_TAG_LEN;
    if (pt_len > out_cap) {
        return -1;
    }

    if (vl_pbkdf2_hmac_sha256(key, 32, password, password_len,
                              blob + 4, 16, iterations) != 0) {
        return -1;
    }

    if (vl_aead_decrypt(out, blob + 36, ct_len, blob, 36, key, blob + 24) != 0) {
        vl_memzero(key, sizeof(key));
        return -1;
    }
    vl_memzero(key, sizeof(key));

    *out_len = pt_len;
    return 0;
}
