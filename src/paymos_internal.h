/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Internal helpers shared across Paymos RT-Thread C99 translation units.
 */

#ifndef PAYMOS_INTERNAL_H
#define PAYMOS_INTERNAL_H

#include "paymos.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __RTTHREAD__
#include <rtthread.h>
#endif

/* Internal allocator wrapping rt_malloc/rt_realloc/rt_free on RT-Thread
 * and standard C99 malloc/realloc/free on hosted platforms. */
void *paymos_malloc_internal(size_t size);
void *paymos_realloc_internal(void *ptr, size_t size);
void paymos_free_internal(void *ptr);

/* Dynamic growable byte buffer with overflow checks. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} paymos_sbuf_t;

void paymos_sbuf_init(paymos_sbuf_t *b);
void paymos_sbuf_free(paymos_sbuf_t *b);
int paymos_sbuf_reserve(paymos_sbuf_t *b, size_t extra);
int paymos_sbuf_push(paymos_sbuf_t *b, char c);
int paymos_sbuf_append(paymos_sbuf_t *b, const char *s, size_t n);
int paymos_sbuf_append_cstr(paymos_sbuf_t *b, const char *s);
paymos_status_t paymos_sbuf_copy_out(const paymos_sbuf_t *b,
                                     char *out, size_t out_cap, size_t *out_len);

/* Pure C99 64-bit decimal formatters (safe on ARM Cortex-M newlib-nano without 64-bit printf). */
size_t paymos_format_u64(uint64_t val, char *buf, size_t cap);
size_t paymos_format_i64(int64_t val, char *buf, size_t cap);

/* ASCII & Hex helpers. */
static inline char paymos_ascii_lower(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static inline char paymos_ascii_upper(char c)
{
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

static inline int paymos_is_ascii_alpha(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static inline int paymos_is_ascii_digit(uint8_t c)
{
    return (c >= '0' && c <= '9');
}

static inline int paymos_is_ascii_alnum(uint8_t c)
{
    return paymos_is_ascii_alpha(c) || paymos_is_ascii_digit(c);
}

static inline int paymos_is_ascii_space(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0x0BU || c == 0x0CU;
}

static inline int paymos_hex_nibble(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(10 + (c - 'a'));
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(10 + (c - 'A'));
    }
    return -1;
}

int paymos_starts_with_ci(const char *s, size_t s_len, size_t offset, const char *lower_prefix);
int paymos_equals_ci(const char *s, size_t s_len, const char *lower_target);

/* Strict RFC 3629 UTF-8 & control character validation. */
int paymos_decode_utf8(const uint8_t *s, size_t len, size_t pos,
                       uint32_t *out_cp, size_t *out_seq_len);
int paymos_is_valid_utf8(const uint8_t *s, size_t len);
int paymos_utf8_codepoint_count(const uint8_t *s, size_t len, size_t *out_count);
int paymos_has_control_or_c1(const uint8_t *s, size_t len);
int paymos_is_printable_ascii_only(const uint8_t *s, size_t len);

/* Anchored / embedded Paymos credential prefix checks. */
int paymos_contains_anchored_secret_prefix(const char *s, size_t len);
int paymos_contains_embedded_key_prefix(const char *s, size_t len);

/* Canonical decimal parser (used by payload validators). */
int paymos_parse_decimal_str(const char *s, size_t len, int max_frac_digits, int *out_is_positive);

/* Multi-pass percent-decoding inspector (up to PAYMOS_MAX_DECODE_PASSES = 6). */
typedef struct {
    char *passes[PAYMOS_MAX_DECODE_PASSES + 1U];
    size_t lens[PAYMOS_MAX_DECODE_PASSES + 1U];
    size_t count;
    int exceeded;
} paymos_percent_passes_t;

void paymos_percent_passes_free(paymos_percent_passes_t *p);
paymos_status_t paymos_inspect_multi_pass_percent(const char *s, size_t len,
                                                  int strict_first_pass,
                                                  paymos_percent_passes_t *out);

/* Multi-pass escaped variant helper for secret leak detection in signing. */
int paymos_contains_secret_in_variants(const char *component, size_t comp_len,
                                       const char *secret, size_t secret_len);

/* Length-aware internal ProblemDetails helpers. */
int paymos_problem_is_safe_code_len(const char *code, size_t len);
int paymos_problem_is_valid_type_uri_len(const char *uri, size_t len);

#endif /* PAYMOS_INTERNAL_H */
