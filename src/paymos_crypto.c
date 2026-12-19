/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64,
 * branchless constant-time comparison, UTF-8/string utilities, and memory helpers.
 */

#include "paymos_internal.h"

#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Memory Helpers & Dynamic Buffer
 * ------------------------------------------------------------------------- */

void *paymos_malloc_internal(size_t size)
{
    size_t n = (size == 0U) ? 1U : size;
#if defined(__RTTHREAD__) && defined(RT_USING_HEAP)
    return rt_malloc(n);
#else
    return malloc(n);
#endif
}

void *paymos_realloc_internal(void *ptr, size_t size)
{
    size_t n = (size == 0U) ? 1U : size;
#if defined(__RTTHREAD__) && defined(RT_USING_HEAP)
    return rt_realloc(ptr, n);
#else
    return realloc(ptr, n);
#endif
}

void paymos_free_internal(void *ptr)
{
    if (ptr == NULL) {
        return;
    }
#if defined(__RTTHREAD__) && defined(RT_USING_HEAP)
    rt_free(ptr);
#else
    free(ptr);
#endif
}

size_t paymos_format_u64(uint64_t val, char *buf, size_t cap)
{
    char tmp[24];
    size_t n = 0U;
    size_t i;

    if (buf == NULL || cap < 2U) {
        return 0U;
    }
    if (val == 0U) {
        buf[0] = '0';
        buf[1] = '\0';
        return 1U;
    }
    while (val > 0U && n < sizeof(tmp)) {
        tmp[n++] = (char)('0' + (char)(val % 10U));
        val /= 10U;
    }
    if (n + 1U > cap) {
        buf[0] = '\0';
        return 0U;
    }
    for (i = 0U; i < n; ++i) {
        buf[i] = tmp[n - 1U - i];
    }
    buf[n] = '\0';
    return n;
}

size_t paymos_format_i64(int64_t val, char *buf, size_t cap)
{
    uint64_t mag;
    size_t written;

    if (buf == NULL || cap < 2U) {
        return 0U;
    }
    if (val < 0) {
        if (cap < 3U) {
            buf[0] = '\0';
            return 0U;
        }
        /* Overflow-safe magnitude for INT64_MIN */
        mag = (uint64_t)(-(val + 1)) + 1U;
        buf[0] = '-';
        written = paymos_format_u64(mag, buf + 1U, cap - 1U);
        if (written == 0U) {
            buf[0] = '\0';
            return 0U;
        }
        return written + 1U;
    }
    return paymos_format_u64((uint64_t)val, buf, cap);
}

void paymos_free(void *ptr)
{
    paymos_free_internal(ptr);
}

void paymos_sbuf_init(paymos_sbuf_t *b)
{
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

void paymos_sbuf_free(paymos_sbuf_t *b)
{
    if (b->data != NULL) {
        paymos_free_internal(b->data);
    }
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

int paymos_sbuf_reserve(paymos_sbuf_t *b, size_t extra)
{
    size_t need;
    size_t new_cap;
    char *next;

    if (extra > (SIZE_MAX - 1U) - b->len) {
        return 0;
    }
    need = b->len + extra + 1U;
    if (need <= b->cap) {
        return 1;
    }
    new_cap = (b->cap == 0U) ? 64U : b->cap;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = need;
            break;
        }
        new_cap *= 2U;
    }
    next = (char *)paymos_realloc_internal(b->data, new_cap);
    if (next == NULL) {
        return 0;
    }
    b->data = next;
    b->cap = new_cap;
    return 1;
}

int paymos_sbuf_push(paymos_sbuf_t *b, char c)
{
    if (!paymos_sbuf_reserve(b, 1U)) {
        return 0;
    }
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return 1;
}

int paymos_sbuf_append(paymos_sbuf_t *b, const char *s, size_t n)
{
    if (n == 0U) {
        if (b->data == NULL) {
            if (!paymos_sbuf_reserve(b, 0U)) {
                return 0;
            }
            b->data[0] = '\0';
        }
        return 1;
    }
    if (s == NULL) {
        return 0;
    }
    if (!paymos_sbuf_reserve(b, n)) {
        return 0;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 1;
}

int paymos_sbuf_append_cstr(paymos_sbuf_t *b, const char *s)
{
    if (s == NULL) {
        return 0;
    }
    return paymos_sbuf_append(b, s, strlen(s));
}

paymos_status_t paymos_sbuf_copy_out(const paymos_sbuf_t *b,
                                     char *out, size_t out_cap, size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = b->len;
    }
    if (out == NULL || out_cap <= b->len) {
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    if (b->len > 0U && b->data != NULL) {
        memcpy(out, b->data, b->len);
    }
    out[b->len] = '\0';
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * Secure Zero & Branchless Constant-Time Equality
 * ------------------------------------------------------------------------- */

void paymos_secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;

    if (p == NULL) {
        return;
    }
    for (i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

int paymos_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0U;
    size_t i;

    if (len == 0U) {
        return 1;
    }
    if (a == NULL || b == NULL) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)(((uint32_t)diff - 1U) >> 31U);
}

int paymos_ct_streq(const char *a, size_t a_len, const char *b, size_t b_len)
{
    if (a_len != b_len) {
        return 0;
    }
    return paymos_ct_memeq((const uint8_t *)a, (const uint8_t *)b, a_len);
}

/* -------------------------------------------------------------------------
 * FIPS 180-4 / RFC 6234 SHA-256
 * ------------------------------------------------------------------------- */

static const uint32_t k_sha256_k[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
    0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
    0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
    0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
    0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
    0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
    0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
    0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
    0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
    0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
    0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

static inline uint32_t sha256_rotr(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0U; i < 16U; ++i) {
        w[i] = ((uint32_t)block[i * 4U] << 24U) |
               ((uint32_t)block[i * 4U + 1U] << 16U) |
               ((uint32_t)block[i * 4U + 2U] << 8U) |
               ((uint32_t)block[i * 4U + 3U]);
    }
    for (i = 16U; i < 64U; ++i) {
        uint32_t s0 = sha256_rotr(w[i - 15U], 7U) ^ sha256_rotr(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = sha256_rotr(w[i - 2U], 17U) ^ sha256_rotr(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    for (i = 0U; i < 64U; ++i) {
        uint32_t S1 = sha256_rotr(e, 6U) ^ sha256_rotr(e, 11U) ^ sha256_rotr(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k_sha256_k[i] + w[i];
        uint32_t S0 = sha256_rotr(a, 2U) ^ sha256_rotr(a, 13U) ^ sha256_rotr(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    paymos_secure_zero(w, sizeof(w));
}

void paymos_sha256_init(paymos_sha256_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }
    ctx->state[0] = 0x6a09e667UL;
    ctx->state[1] = 0xbb67ae85UL;
    ctx->state[2] = 0x3c6ef372UL;
    ctx->state[3] = 0xa54ff53aUL;
    ctx->state[4] = 0x510e527fUL;
    ctx->state[5] = 0x9b05688cUL;
    ctx->state[6] = 0x1f83d9abUL;
    ctx->state[7] = 0x5be0cd19UL;
    memset(ctx->block, 0, sizeof(ctx->block));
    ctx->block_len = 0U;
    ctx->total_bytes = 0U;
    ctx->finalized = 0;
}

void paymos_sha256_update(paymos_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t offset = 0U;

    if (ctx == NULL) {
        return;
    }
    if (ctx->finalized) {
        paymos_sha256_init(ctx);
    }
    if (data == NULL || len == 0U) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;

    if (ctx->block_len > 0U) {
        size_t need = PAYMOS_SHA256_BLOCK_SIZE - ctx->block_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == PAYMOS_SHA256_BLOCK_SIZE) {
            sha256_compress(ctx->state, ctx->block);
            ctx->block_len = 0U;
        }
    }

    while (len - offset >= PAYMOS_SHA256_BLOCK_SIZE) {
        sha256_compress(ctx->state, data + offset);
        offset += PAYMOS_SHA256_BLOCK_SIZE;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->block, data + offset, rem);
        ctx->block_len = rem;
    }
}

void paymos_sha256_final(paymos_sha256_ctx_t *ctx, uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE])
{
    uint64_t bit_len;
    size_t i;

    if (ctx == NULL || digest == NULL) {
        return;
    }
    if (ctx->finalized) {
        paymos_sha256_init(ctx);
    }

    bit_len = ctx->total_bytes << 3U;
    ctx->block[ctx->block_len++] = 0x80U;
    if (ctx->block_len > 56U) {
        memset(ctx->block + ctx->block_len, 0, PAYMOS_SHA256_BLOCK_SIZE - ctx->block_len);
        sha256_compress(ctx->state, ctx->block);
        ctx->block_len = 0U;
    }
    memset(ctx->block + ctx->block_len, 0, 56U - ctx->block_len);
    for (i = 0U; i < 8U; ++i) {
        ctx->block[56U + i] = (uint8_t)((bit_len >> (56U - i * 8U)) & 0xFFU);
    }
    sha256_compress(ctx->state, ctx->block);

    for (i = 0U; i < 8U; ++i) {
        digest[i * 4U] = (uint8_t)((ctx->state[i] >> 24U) & 0xFFU);
        digest[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16U) & 0xFFU);
        digest[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8U) & 0xFFU);
        digest[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }

    paymos_secure_zero(ctx->state, sizeof(ctx->state));
    paymos_secure_zero(ctx->block, sizeof(ctx->block));
    ctx->block_len = 0U;
    ctx->total_bytes = 0U;
    ctx->finalized = 1;
}

void paymos_sha256(const uint8_t *data, size_t len, uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE])
{
    paymos_sha256_ctx_t ctx;
    paymos_sha256_init(&ctx);
    paymos_sha256_update(&ctx, data, len);
    paymos_sha256_final(&ctx, digest);
}

void paymos_sha256_hex_lower(const uint8_t *data, size_t len, char out_hex[PAYMOS_SHA256_HEX_SIZE])
{
    uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE];
    if (out_hex == NULL) {
        return;
    }
    paymos_sha256(data, len, digest);
    (void)paymos_bytes_to_hex_lower(digest, sizeof(digest), out_hex, PAYMOS_SHA256_HEX_SIZE);
    paymos_secure_zero(digest, sizeof(digest));
}

/* -------------------------------------------------------------------------
 * RFC 2104 / RFC 4231 HMAC-SHA256
 * ------------------------------------------------------------------------- */

void paymos_hmac_sha256_init(paymos_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t key_block[PAYMOS_SHA256_BLOCK_SIZE];
    uint8_t ipad[PAYMOS_SHA256_BLOCK_SIZE];
    size_t i;

    if (ctx == NULL) {
        return;
    }
    memset(key_block, 0, sizeof(key_block));
    if (key != NULL && key_len > 0U) {
        if (key_len > PAYMOS_SHA256_BLOCK_SIZE) {
            paymos_sha256(key, key_len, key_block);
        } else {
            memcpy(key_block, key, key_len);
        }
    }

    for (i = 0U; i < PAYMOS_SHA256_BLOCK_SIZE; ++i) {
        ipad[i] = (uint8_t)(key_block[i] ^ 0x36U);
        ctx->opad[i] = (uint8_t)(key_block[i] ^ 0x5CU);
    }

    paymos_sha256_init(&ctx->inner);
    paymos_sha256_update(&ctx->inner, ipad, sizeof(ipad));
    ctx->finalized = 0;

    paymos_secure_zero(key_block, sizeof(key_block));
    paymos_secure_zero(ipad, sizeof(ipad));
}

void paymos_hmac_sha256_update(paymos_hmac_sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    if (ctx == NULL || ctx->finalized) {
        return;
    }
    paymos_sha256_update(&ctx->inner, data, len);
}

void paymos_hmac_sha256_final(paymos_hmac_sha256_ctx_t *ctx, uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE])
{
    uint8_t inner_digest[PAYMOS_SHA256_DIGEST_SIZE];
    paymos_sha256_ctx_t outer;

    if (ctx == NULL || digest == NULL) {
        return;
    }
    if (ctx->finalized) {
        memset(digest, 0, PAYMOS_SHA256_DIGEST_SIZE);
        return;
    }

    paymos_sha256_final(&ctx->inner, inner_digest);

    paymos_sha256_init(&outer);
    paymos_sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
    paymos_sha256_update(&outer, inner_digest, sizeof(inner_digest));
    paymos_sha256_final(&outer, digest);

    paymos_secure_zero(inner_digest, sizeof(inner_digest));
    paymos_secure_zero(ctx->opad, sizeof(ctx->opad));
    ctx->finalized = 1;
}

void paymos_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE])
{
    paymos_hmac_sha256_ctx_t ctx;
    paymos_hmac_sha256_init(&ctx, key, key_len);
    paymos_hmac_sha256_update(&ctx, msg, msg_len);
    paymos_hmac_sha256_final(&ctx, digest);
}

void paymos_hmac_sha256_hex_lower(const uint8_t *key, size_t key_len,
                                  const uint8_t *msg, size_t msg_len,
                                  char out_hex[PAYMOS_SHA256_HEX_SIZE])
{
    uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE];
    if (out_hex == NULL) {
        return;
    }
    paymos_hmac_sha256(key, key_len, msg, msg_len, digest);
    (void)paymos_bytes_to_hex_lower(digest, sizeof(digest), out_hex, PAYMOS_SHA256_HEX_SIZE);
    paymos_secure_zero(digest, sizeof(digest));
}

/* -------------------------------------------------------------------------
 * Hex & RFC 4648 Base64 Encoders
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_bytes_to_hex_lower(const uint8_t *data, size_t len,
                                          char *out, size_t out_cap)
{
    static const char k_hex[] = "0123456789abcdef";
    size_t i;

    if (out == NULL || (len > 0U && data == NULL)) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (len > (SIZE_MAX - 1U) / 2U || out_cap < len * 2U + 1U) {
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0U; i < len; ++i) {
        out[i * 2U] = k_hex[(data[i] >> 4U) & 0x0FU];
        out[i * 2U + 1U] = k_hex[data[i] & 0x0FU];
    }
    out[len * 2U] = '\0';
    return PAYMOS_OK;
}

int paymos_hex_decode_lower_32(const char *hex, size_t hex_len,
                               uint8_t out[PAYMOS_SHA256_DIGEST_SIZE])
{
    size_t i;

    if (hex == NULL || out == NULL || hex_len != 64U) {
        return 0;
    }
    for (i = 0U; i < PAYMOS_SHA256_DIGEST_SIZE; ++i) {
        uint8_t hi_c = (uint8_t)hex[i * 2U];
        uint8_t lo_c = (uint8_t)hex[i * 2U + 1U];
        uint8_t hi_v;
        uint8_t lo_v;

        if (hi_c >= '0' && hi_c <= '9') {
            hi_v = (uint8_t)(hi_c - '0');
        } else if (hi_c >= 'a' && hi_c <= 'f') {
            hi_v = (uint8_t)(10U + (hi_c - 'a'));
        } else {
            return 0;
        }
        if (lo_c >= '0' && lo_c <= '9') {
            lo_v = (uint8_t)(lo_c - '0');
        } else if (lo_c >= 'a' && lo_c <= 'f') {
            lo_v = (uint8_t)(10U + (lo_c - 'a'));
        } else {
            return 0;
        }
        out[i] = (uint8_t)((hi_v << 4U) | lo_v);
    }
    return 1;
}

paymos_status_t paymos_base64_encode(const uint8_t *data, size_t len,
                                     char *out, size_t out_cap, size_t *out_len)
{
    static const char k_b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t needed;
    size_t i = 0U;
    size_t o = 0U;

    if (len > 0U && data == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (len > (SIZE_MAX - 2U) / 4U * 3U) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    needed = ((len + 2U) / 3U) * 4U;
    if (out_len != NULL) {
        *out_len = needed;
    }
    if (out == NULL || out_cap <= needed) {
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }

    while (i + 3U <= len) {
        uint32_t v = ((uint32_t)data[i] << 16U) |
                     ((uint32_t)data[i + 1U] << 8U) |
                     ((uint32_t)data[i + 2U]);
        out[o++] = k_b64[(v >> 18U) & 0x3FU];
        out[o++] = k_b64[(v >> 12U) & 0x3FU];
        out[o++] = k_b64[(v >> 6U) & 0x3FU];
        out[o++] = k_b64[v & 0x3FU];
        i += 3U;
    }
    if (i < len) {
        uint32_t v = (uint32_t)data[i] << 16U;
        if (i + 1U < len) {
            v |= (uint32_t)data[i + 1U] << 8U;
        }
        out[o++] = k_b64[(v >> 18U) & 0x3FU];
        out[o++] = k_b64[(v >> 12U) & 0x3FU];
        out[o++] = (i + 1U < len) ? k_b64[(v >> 6U) & 0x3FU] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * Shared UTF-8, ASCII, Decimal & Prefix Helpers
 * ------------------------------------------------------------------------- */

int paymos_starts_with_ci(const char *s, size_t s_len, size_t offset, const char *lower_prefix)
{
    size_t p_len;
    size_t k;

    if (s == NULL || lower_prefix == NULL) {
        return 0;
    }
    p_len = strlen(lower_prefix);
    if (offset > s_len || s_len - offset < p_len) {
        return 0;
    }
    for (k = 0U; k < p_len; ++k) {
        if (paymos_ascii_lower(s[offset + k]) != lower_prefix[k]) {
            return 0;
        }
    }
    return 1;
}

int paymos_equals_ci(const char *s, size_t s_len, const char *lower_target)
{
    size_t t_len;
    if (s == NULL || lower_target == NULL) {
        return 0;
    }
    t_len = strlen(lower_target);
    if (s_len != t_len) {
        return 0;
    }
    return paymos_starts_with_ci(s, s_len, 0U, lower_target);
}

int paymos_decode_utf8(const uint8_t *s, size_t len, size_t pos,
                       uint32_t *out_cp, size_t *out_seq_len)
{
    uint8_t b0;

    if (s == NULL || pos >= len) {
        return 0;
    }
    b0 = s[pos];
    if (b0 <= 0x7FU) {
        *out_cp = (uint32_t)b0;
        *out_seq_len = 1U;
        return 1;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        uint8_t b1;
        if (len - pos < 2U) {
            return 0;
        }
        b1 = s[pos + 1U];
        if ((b1 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x1FU)) << 6U) | (uint32_t)(b1 & 0x3FU);
        *out_seq_len = 2U;
        return 1;
    }
    if (b0 == 0xE0U) {
        uint8_t b1, b2;
        if (len - pos < 3U) {
            return 0;
        }
        b1 = s[pos + 1U];
        b2 = s[pos + 2U];
        if (b1 < 0xA0U || b1 > 0xBFU || (b2 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x0FU)) << 12U) |
                  (((uint32_t)(b1 & 0x3FU)) << 6U) |
                  (uint32_t)(b2 & 0x3FU);
        *out_seq_len = 3U;
        return 1;
    }
    if ((b0 >= 0xE1U && b0 <= 0xECU) || (b0 >= 0xEEU && b0 <= 0xEFU)) {
        uint8_t b1, b2;
        if (len - pos < 3U) {
            return 0;
        }
        b1 = s[pos + 1U];
        b2 = s[pos + 2U];
        if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x0FU)) << 12U) |
                  (((uint32_t)(b1 & 0x3FU)) << 6U) |
                  (uint32_t)(b2 & 0x3FU);
        *out_seq_len = 3U;
        return 1;
    }
    if (b0 == 0xEDU) {
        uint8_t b1, b2;
        if (len - pos < 3U) {
            return 0;
        }
        b1 = s[pos + 1U];
        b2 = s[pos + 2U];
        if (b1 < 0x80U || b1 > 0x9FU || (b2 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x0FU)) << 12U) |
                  (((uint32_t)(b1 & 0x3FU)) << 6U) |
                  (uint32_t)(b2 & 0x3FU);
        *out_seq_len = 3U;
        return 1;
    }
    if (b0 == 0xF0U) {
        uint8_t b1, b2, b3;
        if (len - pos < 4U) {
            return 0;
        }
        b1 = s[pos + 1U];
        b2 = s[pos + 2U];
        b3 = s[pos + 3U];
        if (b1 < 0x90U || b1 > 0xBFU || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x07U)) << 18U) |
                  (((uint32_t)(b1 & 0x3FU)) << 12U) |
                  (((uint32_t)(b2 & 0x3FU)) << 6U) |
                  (uint32_t)(b3 & 0x3FU);
        *out_seq_len = 4U;
        return 1;
    }
    if (b0 >= 0xF1U && b0 <= 0xF3U) {
        uint8_t b1, b2, b3;
        if (len - pos < 4U) {
            return 0;
        }
        b1 = s[pos + 1U];
        b2 = s[pos + 2U];
        b3 = s[pos + 3U];
        if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x07U)) << 18U) |
                  (((uint32_t)(b1 & 0x3FU)) << 12U) |
                  (((uint32_t)(b2 & 0x3FU)) << 6U) |
                  (uint32_t)(b3 & 0x3FU);
        *out_seq_len = 4U;
        return 1;
    }
    if (b0 == 0xF4U) {
        uint8_t b1, b2, b3;
        if (len - pos < 4U) {
            return 0;
        }
        b1 = s[pos + 1U];
        b2 = s[pos + 2U];
        b3 = s[pos + 3U];
        if (b1 < 0x80U || b1 > 0x8FU || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
            return 0;
        }
        *out_cp = (((uint32_t)(b0 & 0x07U)) << 18U) |
                  (((uint32_t)(b1 & 0x3FU)) << 12U) |
                  (((uint32_t)(b2 & 0x3FU)) << 6U) |
                  (uint32_t)(b3 & 0x3FU);
        *out_seq_len = 4U;
        return 1;
    }
    return 0;
}

int paymos_is_valid_utf8(const uint8_t *s, size_t len)
{
    size_t i = 0U;
    if (len == 0U) {
        return 1;
    }
    if (s == NULL) {
        return 0;
    }
    while (i < len) {
        uint32_t cp = 0U;
        size_t seq_len = 0U;
        if (!paymos_decode_utf8(s, len, i, &cp, &seq_len)) {
            return 0;
        }
        i += seq_len;
    }
    return 1;
}

int paymos_utf8_codepoint_count(const uint8_t *s, size_t len, size_t *out_count)
{
    size_t i = 0U;
    size_t count = 0U;
    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (len == 0U) {
        return 1;
    }
    if (s == NULL) {
        return 0;
    }
    while (i < len) {
        uint32_t cp = 0U;
        size_t seq_len = 0U;
        if (!paymos_decode_utf8(s, len, i, &cp, &seq_len)) {
            return 0;
        }
        ++count;
        i += seq_len;
    }
    if (out_count != NULL) {
        *out_count = count;
    }
    return 1;
}

int paymos_has_control_or_c1(const uint8_t *s, size_t len)
{
    size_t i = 0U;
    if (len == 0U) {
        return 0;
    }
    if (s == NULL) {
        return 1;
    }
    while (i < len) {
        uint32_t cp = 0U;
        size_t seq_len = 0U;
        if (!paymos_decode_utf8(s, len, i, &cp, &seq_len)) {
            return 1;
        }
        if (cp <= 0x1FU || cp == 0x7FU || (cp >= 0x80U && cp <= 0x9FU) ||
            cp == 0x2028U || cp == 0x2029U) {
            return 1;
        }
        i += seq_len;
    }
    return 0;
}

int paymos_is_printable_ascii_only(const uint8_t *s, size_t len)
{
    size_t i;
    if (len > 0U && s == NULL) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (s[i] < 0x21U || s[i] > 0x7EU) {
            return 0;
        }
    }
    return 1;
}

int paymos_contains_anchored_secret_prefix(const char *s, size_t len)
{
    static const char *const k_prefixes[] = {
        "pk_live_", "pk_test_",
        "rk_live_", "rk_test_",
        "sk_live_", "sk_test_",
        "rs_live_", "rs_test_",
        "whsec_",   "wgt_"
    };
    size_t i;
    size_t k;

    if (s == NULL || len < 4U) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (i > 0U && paymos_is_ascii_alnum((uint8_t)s[i - 1U])) {
            continue;
        }
        for (k = 0U; k < sizeof(k_prefixes) / sizeof(k_prefixes[0]); ++k) {
            if (paymos_starts_with_ci(s, len, i, k_prefixes[k])) {
                return 1;
            }
        }
    }
    return 0;
}

int paymos_contains_embedded_key_prefix(const char *s, size_t len)
{
    /* Require a word/delimiter boundary (start of string or preceded by non-alnum) for
     * 2-letter key prefixes (pk_/rk_/sk_/rs_) so legitimate English identifiers such as
     * "orders_test_1001", "users_live_42", "prj_kiosk_live_1", "inv_Park_test_1" are accepted. */
    static const char *const k_anchored[] = {
        "pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_"
    };
    static const char *const k_unanchored[] = {
        "whsec_", "wgt_"
    };
    size_t i;
    size_t k;

    if (s == NULL || len < 3U) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (i == 0U || !paymos_is_ascii_alnum((uint8_t)s[i - 1U])) {
            for (k = 0U; k < sizeof(k_anchored) / sizeof(k_anchored[0]); ++k) {
                if (paymos_starts_with_ci(s, len, i, k_anchored[k])) {
                    return 1;
                }
            }
        }
        for (k = 0U; k < sizeof(k_unanchored) / sizeof(k_unanchored[0]); ++k) {
            if (paymos_starts_with_ci(s, len, i, k_unanchored[k])) {
                return 1;
            }
        }
    }
    return 0;
}

int paymos_parse_decimal_str(const char *s, size_t len, int max_frac_digits, int *out_is_positive)
{
    size_t dot_pos = SIZE_MAX;
    size_t int_len;
    size_t frac_len = 0U;
    size_t i;
    int has_nonzero = 0;

    if (out_is_positive != NULL) {
        *out_is_positive = 0;
    }
    if (s == NULL || len == 0U || len > 40U || max_frac_digits < 0) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (s[i] == '.') {
            if (dot_pos != SIZE_MAX) {
                return 0;
            }
            dot_pos = i;
        } else if (!paymos_is_ascii_digit((uint8_t)s[i])) {
            return 0;
        }
    }
    if (dot_pos != SIZE_MAX) {
        int_len = dot_pos;
        frac_len = len - dot_pos - 1U;
        if (int_len == 0U || frac_len == 0U || frac_len > (size_t)max_frac_digits) {
            return 0;
        }
    } else {
        int_len = len;
    }
    if (int_len == 0U || int_len > 20U) {
        return 0;
    }
    if (int_len > 1U && s[0] == '0') {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (s[i] != '.' && s[i] != '0') {
            has_nonzero = 1;
        }
    }
    if (out_is_positive != NULL) {
        *out_is_positive = has_nonzero;
    }
    return 1;
}
