/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Locked API host validation, credential classification, 6-pass percent-decoded
 * path and route-vs-role/env validation, RFC 3986 encode-before-sort query
 * canonicalization, canonical HMAC-SHA256 request signing, and strict Hosted
 * Checkout URL allowlist.
 */

#include "paymos_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Multi-Pass Percent Decoding (up to PAYMOS_MAX_DECODE_PASSES = 6)
 * ------------------------------------------------------------------------- */

void paymos_percent_passes_free(paymos_percent_passes_t *p)
{
    size_t i;
    if (p == NULL) {
        return;
    }
    for (i = 0U; i < p->count; ++i) {
        paymos_free_internal(p->passes[i]);
        p->passes[i] = NULL;
        p->lens[i] = 0U;
    }
    p->count = 0U;
    p->exceeded = 0;
}

static paymos_status_t percent_decode_once_strict(const char *s, size_t len,
                                                  char **out_buf, size_t *out_len,
                                                  int *out_changed)
{
    char *buf;
    size_t i = 0U;
    size_t o = 0U;
    int changed = 0;

    buf = (char *)paymos_malloc_internal(len + 1U);
    if (buf == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    while (i < len) {
        if (s[i] == '%') {
            int hi, lo;
            if (len - i < 3U) {
                paymos_free_internal(buf);
                return PAYMOS_ERR_INVALID_PATH;
            }
            hi = paymos_hex_nibble((uint8_t)s[i + 1U]);
            lo = paymos_hex_nibble((uint8_t)s[i + 2U]);
            if (hi < 0 || lo < 0) {
                paymos_free_internal(buf);
                return PAYMOS_ERR_INVALID_PATH;
            }
            buf[o++] = (char)((uint8_t)((hi << 4) | lo));
            changed = 1;
            i += 3U;
        } else {
            buf[o++] = s[i++];
        }
    }
    buf[o] = '\0';
    if (!paymos_is_valid_utf8((const uint8_t *)buf, o)) {
        paymos_free_internal(buf);
        return PAYMOS_ERR_INVALID_PATH;
    }
    *out_buf = buf;
    *out_len = o;
    *out_changed = changed;
    return PAYMOS_OK;
}

static paymos_status_t percent_decode_once_lenient(const char *s, size_t len,
                                                   char **out_buf, size_t *out_len,
                                                   int *out_changed)
{
    char *buf;
    size_t i = 0U;
    size_t o = 0U;
    int changed = 0;

    buf = (char *)paymos_malloc_internal(len + 1U);
    if (buf == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    while (i < len) {
        if (s[i] == '%' && len - i >= 3U) {
            int hi = paymos_hex_nibble((uint8_t)s[i + 1U]);
            int lo = paymos_hex_nibble((uint8_t)s[i + 2U]);
            if (hi >= 0 && lo >= 0) {
                buf[o++] = (char)((uint8_t)((hi << 4) | lo));
                changed = 1;
                i += 3U;
                continue;
            }
        }
        buf[o++] = s[i++];
    }
    buf[o] = '\0';
    *out_buf = buf;
    *out_len = o;
    *out_changed = changed;
    return PAYMOS_OK;
}

paymos_status_t paymos_inspect_multi_pass_percent(const char *s, size_t len,
                                                  int strict_first_pass,
                                                  paymos_percent_passes_t *out)
{
    char *copy;
    size_t pass;

    if (out == NULL || (len > 0U && s == NULL)) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    if (!paymos_is_valid_utf8((const uint8_t *)s, len)) {
        return PAYMOS_ERR_INVALID_PATH;
    }

    copy = (char *)paymos_malloc_internal(len + 1U);
    if (copy == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    if (len > 0U) {
        memcpy(copy, s, len);
    }
    copy[len] = '\0';
    out->passes[0] = copy;
    out->lens[0] = len;
    out->count = 1U;

    if (len == 0U || memchr(s, '%', len) == NULL) {
        return PAYMOS_OK;
    }

    for (pass = 0U; pass < PAYMOS_MAX_DECODE_PASSES; ++pass) {
        const char *cur = out->passes[out->count - 1U];
        size_t cur_len = out->lens[out->count - 1U];
        char *next = NULL;
        size_t next_len = 0U;
        int changed = 0;
        paymos_status_t st;

        if (memchr(cur, '%', cur_len) == NULL) {
            return PAYMOS_OK;
        }
        if (strict_first_pass) {
            st = percent_decode_once_strict(cur, cur_len, &next, &next_len, &changed);
        } else {
            st = percent_decode_once_lenient(cur, cur_len, &next, &next_len, &changed);
        }
        if (st != PAYMOS_OK) {
            paymos_percent_passes_free(out);
            return st;
        }
        if (!changed || (next_len == cur_len && memcmp(next, cur, cur_len) == 0)) {
            paymos_free_internal(next);
            return PAYMOS_OK;
        }
        out->passes[out->count] = next;
        out->lens[out->count] = next_len;
        out->count++;
    }

    /* Probe pass 7: if it would still change, fail closed as exceeded! */
    {
        const char *cur = out->passes[out->count - 1U];
        size_t cur_len = out->lens[out->count - 1U];
        if (memchr(cur, '%', cur_len) != NULL) {
            char *probe = NULL;
            size_t probe_len = 0U;
            int changed = 0;
            paymos_status_t st = strict_first_pass
                ? percent_decode_once_strict(cur, cur_len, &probe, &probe_len, &changed)
                : percent_decode_once_lenient(cur, cur_len, &probe, &probe_len, &changed);
            if (st != PAYMOS_OK) {
                paymos_percent_passes_free(out);
                return st;
            }
            if (changed && (probe_len != cur_len || memcmp(probe, cur, cur_len) != 0)) {
                out->exceeded = 1;
            }
            paymos_free_internal(probe);
        }
    }

    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * Locked API Base URL Validator
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_validate_api_base_url(const char *base_url,
                                             int allow_loopback_http,
                                             char *out_normalized,
                                             size_t out_cap)
{
    size_t len;
    size_t i;

    if (base_url == NULL) {
        return PAYMOS_ERR_INVALID_HOST;
    }
    len = strlen(base_url);
    if (len == 0U || len > PAYMOS_MAX_URL_LEN) {
        return PAYMOS_ERR_INVALID_HOST;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)base_url, len)) {
        return PAYMOS_ERR_INVALID_HOST;
    }
    for (i = 0U; i < len; ++i) {
        char c = base_url[i];
        if (c == '?' || c == '#' || c == '\\' || c == '@' || c == ';') {
            return PAYMOS_ERR_INVALID_HOST;
        }
    }

    if (strcmp(base_url, PAYMOS_API_BASE_URL) == 0 ||
        strcmp(base_url, PAYMOS_API_BASE_URL "/") == 0) {
        if (out_normalized != NULL) {
            size_t canon_len = strlen(PAYMOS_API_BASE_URL);
            if (out_cap <= canon_len) {
                return PAYMOS_ERR_BUFFER_TOO_SMALL;
            }
            memmove(out_normalized, PAYMOS_API_BASE_URL, canon_len + 1U);
        }
        return PAYMOS_OK;
    }

    if (allow_loopback_http) {
        static const char *const k_loopback_prefixes[3] = {
            "http://127.0.0.1:",
            "http://localhost:",
            "http://[::1]:"
        };
        size_t k;
        for (k = 0U; k < 3U; ++k) {
            size_t plen = strlen(k_loopback_prefixes[k]);
            if (len > plen && memcmp(base_url, k_loopback_prefixes[k], plen) == 0) {
                size_t port_start = plen;
                size_t port_end = len;
                size_t port_len;
                uint32_t port = 0U;
                size_t p;

                if (base_url[port_end - 1U] == '/') {
                    port_end--;
                }
                port_len = port_end - port_start;
                if (port_len == 0U || port_len > 5U || base_url[port_start] == '0') {
                    return PAYMOS_ERR_INVALID_HOST;
                }
                for (p = port_start; p < port_end; ++p) {
                    if (!paymos_is_ascii_digit((uint8_t)base_url[p])) {
                        return PAYMOS_ERR_INVALID_HOST;
                    }
                    port = port * 10U + (uint32_t)(base_url[p] - '0');
                }
                if (port < 1U || port > 65535U) {
                    return PAYMOS_ERR_INVALID_HOST;
                }
                if (out_normalized != NULL) {
                    if (out_cap <= port_end) {
                        return PAYMOS_ERR_BUFFER_TOO_SMALL;
                    }
                    memmove(out_normalized, base_url, port_end);
                    out_normalized[port_end] = '\0';
                }
                return PAYMOS_OK;
            }
        }
    }

    return PAYMOS_ERR_INVALID_HOST;
}

/* -------------------------------------------------------------------------
 * Credential Classification & Validation
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_classify_api_key(const char *api_key, paymos_key_meta_t *out_meta)
{
    size_t len;

    if (api_key == NULL) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    len = strlen(api_key);
    if (len == 0U || len > PAYMOS_MAX_CREDENTIAL_LEN) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)api_key, len)) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (memchr(api_key, ':', len) != NULL) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (paymos_starts_with_ci(api_key, len, 0U, "wgt_")) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (len > 8U && memcmp(api_key, "pk_live_", 8U) == 0) {
        if (out_meta != NULL) {
            out_meta->role = PAYMOS_KEY_ROLE_PAYMENT;
            out_meta->env = PAYMOS_KEY_ENV_LIVE;
        }
        return PAYMOS_OK;
    }
    if (len > 8U && memcmp(api_key, "pk_test_", 8U) == 0) {
        if (out_meta != NULL) {
            out_meta->role = PAYMOS_KEY_ROLE_PAYMENT;
            out_meta->env = PAYMOS_KEY_ENV_SANDBOX;
        }
        return PAYMOS_OK;
    }
    if (len > 8U && memcmp(api_key, "rk_live_", 8U) == 0) {
        if (out_meta != NULL) {
            out_meta->role = PAYMOS_KEY_ROLE_PAYOUT;
            out_meta->env = PAYMOS_KEY_ENV_LIVE;
        }
        return PAYMOS_OK;
    }
    if (len > 8U && memcmp(api_key, "rk_test_", 8U) == 0) {
        if (out_meta != NULL) {
            out_meta->role = PAYMOS_KEY_ROLE_PAYOUT;
            out_meta->env = PAYMOS_KEY_ENV_SANDBOX;
        }
        return PAYMOS_OK;
    }
    return PAYMOS_ERR_INVALID_CREDENTIAL;
}

paymos_status_t paymos_validate_api_secret(const char *api_secret, paymos_key_env_t *out_env)
{
    size_t len;

    if (api_secret == NULL) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    len = strlen(api_secret);
    if (len == 0U || len > PAYMOS_MAX_CREDENTIAL_LEN) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)api_secret, len)) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (len > 8U && memcmp(api_secret, "sk_live_", 8U) == 0) {
        if (out_env != NULL) {
            *out_env = PAYMOS_KEY_ENV_LIVE;
        }
        return PAYMOS_OK;
    }
    if (len > 8U && memcmp(api_secret, "sk_test_", 8U) == 0) {
        if (out_env != NULL) {
            *out_env = PAYMOS_KEY_ENV_SANDBOX;
        }
        return PAYMOS_OK;
    }
    return PAYMOS_ERR_INVALID_CREDENTIAL;
}

paymos_status_t paymos_validate_credentials(const char *api_key,
                                            const char *api_secret,
                                            paymos_key_meta_t *out_meta)
{
    paymos_key_meta_t meta;
    paymos_key_env_t sec_env;
    paymos_status_t st;

    st = paymos_classify_api_key(api_key, &meta);
    if (st != PAYMOS_OK) {
        return st;
    }
    st = paymos_validate_api_secret(api_secret, &sec_env);
    if (st != PAYMOS_OK) {
        return st;
    }
    if (meta.env != sec_env) {
        return PAYMOS_ERR_ENV_MISMATCH;
    }
    if (out_meta != NULL) {
        *out_meta = meta;
    }
    return PAYMOS_OK;
}

paymos_status_t paymos_validate_webhook_secret(const char *secret)
{
    size_t len;

    if (secret == NULL) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    len = strlen(secret);
    if (len <= 6U || len > PAYMOS_MAX_CREDENTIAL_LEN) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)secret, len)) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (memcmp(secret, "whsec_", 6U) != 0) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (paymos_equals_ci(secret, len, "whsec_live_") ||
        paymos_equals_ci(secret, len, "whsec_test_")) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * Path & Route-vs-Role/Environment Validation
 * ------------------------------------------------------------------------- */

static int has_malformed_or_forbidden_path_percent(const char *s, size_t len)
{
    size_t i;
    for (i = 0U; i < len; ++i) {
        if (s[i] == '%') {
            int hi, lo;
            uint8_t b;
            if (len - i < 3U) {
                return 1;
            }
            hi = paymos_hex_nibble((uint8_t)s[i + 1U]);
            lo = paymos_hex_nibble((uint8_t)s[i + 2U]);
            if (hi < 0 || lo < 0) {
                return 1;
            }
            b = (uint8_t)((hi << 4) | lo);
            /* Reject encoded '.', '/', ';', '\', '?', '#', C0 controls, DEL */
            if (b == '.' || b == '/' || b == ';' || b == '\\' ||
                b == '?' || b == '#' || b <= 0x1FU || b == 0x7FU) {
                return 1;
            }
        }
    }
    return 0;
}

static int check_single_path_candidate(const char *p, size_t len)
{
    size_t i;
    size_t seg_start;

    if (len == 0U || len > PAYMOS_MAX_PATH_LEN || p[0] != '/') {
        return 0;
    }
    if (paymos_has_control_or_c1((const uint8_t *)p, len)) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        uint8_t c = (uint8_t)p[i];
        if (c <= 0x20U || c == 0x7FU ||
            c == '?' || c == '#' || c == '\\' || c == ';') {
            return 0;
        }
        if (c == '/' && i + 1U < len && p[i + 1U] == '/') {
            return 0;
        }
    }

    seg_start = 1U;
    for (i = 1U; i <= len; ++i) {
        if (i == len || p[i] == '/') {
            size_t seg_len = i - seg_start;
            if ((seg_len == 1U && p[seg_start] == '.') ||
                (seg_len == 2U && p[seg_start] == '.' && p[seg_start + 1U] == '.')) {
                return 0;
            }
            seg_start = i + 1U;
        }
    }

    return 1;
}

paymos_status_t paymos_validate_api_path(const char *path)
{
    size_t len;
    paymos_percent_passes_t passes;
    size_t i;

    if (path == NULL) {
        return PAYMOS_ERR_INVALID_PATH;
    }
    len = strlen(path);
    if (len == 0U || len > PAYMOS_MAX_PATH_LEN || path[0] != '/') {
        return PAYMOS_ERR_INVALID_PATH;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)path, len)) {
        return PAYMOS_ERR_INVALID_PATH;
    }
    if (has_malformed_or_forbidden_path_percent(path, len)) {
        return PAYMOS_ERR_INVALID_PATH;
    }
    if (!check_single_path_candidate(path, len)) {
        return PAYMOS_ERR_INVALID_PATH;
    }

    /* Check multi-pass percent decoding on full path (up to 6 passes, reject >6). */
    if (paymos_inspect_multi_pass_percent(path, len, 1, &passes) != PAYMOS_OK) {
        return PAYMOS_ERR_INVALID_PATH;
    }
    if (passes.exceeded) {
        paymos_percent_passes_free(&passes);
        return PAYMOS_ERR_INVALID_PATH;
    }
    for (i = 0U; i < passes.count; ++i) {
        if (has_malformed_or_forbidden_path_percent(passes.passes[i], passes.lens[i]) ||
            !check_single_path_candidate(passes.passes[i], passes.lens[i]) ||
            paymos_contains_anchored_secret_prefix(passes.passes[i], passes.lens[i]) ||
            paymos_contains_embedded_key_prefix(passes.passes[i], passes.lens[i])) {
            paymos_percent_passes_free(&passes);
            return PAYMOS_ERR_INVALID_PATH;
        }
    }
    paymos_percent_passes_free(&passes);
    return PAYMOS_OK;
}

static int matches_route_prefix_lower(const char *lower_path, size_t len, const char *prefix)
{
    size_t plen = strlen(prefix);
    if (len < plen) {
        return 0;
    }
    if (memcmp(lower_path, prefix, plen) != 0) {
        return 0;
    }
    return (len == plen) || (lower_path[plen] == '/');
}

static void normalize_lower_route(const char *src, size_t len, char *dst, size_t *out_len)
{
    size_t i;
    size_t n = len;
    if (n > 1U && src[n - 1U] == '/') {
        n--;
    }
    for (i = 0U; i < n; ++i) {
        dst[i] = paymos_ascii_lower(src[i]);
    }
    dst[n] = '\0';
    *out_len = n;
}

int paymos_is_unsigned_route(const char *path)
{
    paymos_percent_passes_t passes;
    size_t len;
    size_t i;
    int is_unsigned = 0;

    if (paymos_validate_api_path(path) != PAYMOS_OK) {
        return 0;
    }
    len = strlen(path);
    if (paymos_inspect_multi_pass_percent(path, len, 1, &passes) != PAYMOS_OK) {
        return 0;
    }
    if (!passes.exceeded) {
        char *norm = (char *)paymos_malloc_internal(PAYMOS_MAX_PATH_LEN + 1U);
        if (norm != NULL) {
            for (i = 0U; i < passes.count; ++i) {
                size_t norm_len = 0U;
                if (passes.lens[i] > PAYMOS_MAX_PATH_LEN) {
                    break;
                }
                normalize_lower_route(passes.passes[i], passes.lens[i], norm, &norm_len);
                if (matches_route_prefix_lower(norm, norm_len, "/v1/time")) {
                    is_unsigned = 1;
                    break;
                }
            }
            paymos_free_internal(norm);
        }
    }
    paymos_percent_passes_free(&passes);
    return is_unsigned;
}

static paymos_status_t validate_single_route_pass(const paymos_key_meta_t *meta,
                                                  const char *candidate,
                                                  size_t len)
{
    char *norm;
    size_t norm_len = 0U;
    paymos_status_t st = PAYMOS_OK;

    if (len > PAYMOS_MAX_PATH_LEN) {
        return PAYMOS_ERR_INVALID_PATH;
    }
    if (memchr(candidate, ';', len) != NULL) {
        return PAYMOS_ERR_INVALID_PATH;
    }

    norm = (char *)paymos_malloc_internal(len + 1U);
    if (norm == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    normalize_lower_route(candidate, len, norm, &norm_len);

    if (matches_route_prefix_lower(norm, norm_len, "/v1/time")) {
        st = PAYMOS_ERR_UNSIGNED_ROUTE;
    } else if (matches_route_prefix_lower(norm, norm_len, "/v1/sandbox")) {
        if (meta->env != PAYMOS_KEY_ENV_SANDBOX) {
            st = PAYMOS_ERR_ENV_MISMATCH;
        } else if (matches_route_prefix_lower(norm, norm_len, "/v1/sandbox/withdrawals") ||
                   matches_route_prefix_lower(norm, norm_len, "/v1/sandbox/balances")) {
            if (meta->role != PAYMOS_KEY_ROLE_PAYOUT) {
                st = PAYMOS_ERR_ROLE_MISMATCH;
            }
        } else if (matches_route_prefix_lower(norm, norm_len, "/v1/sandbox/invoices") ||
                   matches_route_prefix_lower(norm, norm_len, "/v1/sandbox/payment-channels") ||
                   matches_route_prefix_lower(norm, norm_len, "/v1/sandbox/payment-channel-deposits") ||
                   matches_route_prefix_lower(norm, norm_len, "/v1/sandbox/refunds")) {
            if (meta->role != PAYMOS_KEY_ROLE_PAYMENT) {
                st = PAYMOS_ERR_ROLE_MISMATCH;
            }
        }
    } else if (matches_route_prefix_lower(norm, norm_len, "/v1/balances") ||
               matches_route_prefix_lower(norm, norm_len, "/v1/withdrawals")) {
        if (meta->role != PAYMOS_KEY_ROLE_PAYOUT) {
            st = PAYMOS_ERR_ROLE_MISMATCH;
        }
    } else if (matches_route_prefix_lower(norm, norm_len, "/v1/invoices") ||
               matches_route_prefix_lower(norm, norm_len, "/v1/payment-channels") ||
               matches_route_prefix_lower(norm, norm_len, "/v1/payment-channel-deposits") ||
               matches_route_prefix_lower(norm, norm_len, "/v1/refunds")) {
        if (meta->role != PAYMOS_KEY_ROLE_PAYMENT) {
            st = PAYMOS_ERR_ROLE_MISMATCH;
        }
    }

    paymos_free_internal(norm);
    return st;
}

paymos_status_t paymos_validate_key_for_route(const paymos_key_meta_t *meta, const char *path)
{
    paymos_percent_passes_t passes;
    paymos_status_t st;
    size_t i;

    if (meta == NULL || path == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    st = paymos_validate_api_path(path);
    if (st != PAYMOS_OK) {
        return st;
    }
    st = paymos_inspect_multi_pass_percent(path, strlen(path), 1, &passes);
    if (st != PAYMOS_OK) {
        return st;
    }
    if (passes.exceeded) {
        paymos_percent_passes_free(&passes);
        return PAYMOS_ERR_INVALID_PATH;
    }
    for (i = 0U; i < passes.count; ++i) {
        st = validate_single_route_pass(meta, passes.passes[i], passes.lens[i]);
        if (st != PAYMOS_OK) {
            paymos_percent_passes_free(&passes);
            return st;
        }
    }
    paymos_percent_passes_free(&passes);
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * RFC 3986 Percent-Encoding & Encode-Before-Sort Query Canonicalization
 * ------------------------------------------------------------------------- */

static int is_rfc3986_unreserved(uint8_t b)
{
    return paymos_is_ascii_alnum(b) || b == '-' || b == '.' || b == '_' || b == '~';
}

paymos_status_t paymos_rfc3986_encode(const char *input, size_t input_len,
                                      char *out, size_t out_cap, size_t *out_len)
{
    static const char k_hex_upper[] = "0123456789ABCDEF";
    size_t i;
    size_t needed = 0U;
    size_t o = 0U;

    if (input_len > 0U && input == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (!paymos_is_valid_utf8((const uint8_t *)input, input_len)) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    for (i = 0U; i < input_len; ++i) {
        size_t add = is_rfc3986_unreserved((uint8_t)input[i]) ? 1U : 3U;
        if (needed > SIZE_MAX - 1U - add) {
            return PAYMOS_ERR_INVALID_ARG;
        }
        needed += add;
    }
    if (out_len != NULL) {
        *out_len = needed;
    }
    if (out == NULL || out_cap <= needed) {
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0U; i < input_len; ++i) {
        uint8_t b = (uint8_t)input[i];
        if (is_rfc3986_unreserved(b)) {
            out[o++] = (char)b;
        } else {
            out[o++] = '%';
            out[o++] = k_hex_upper[(b >> 4U) & 0x0FU];
            out[o++] = k_hex_upper[b & 0x0FU];
        }
    }
    out[o] = '\0';
    return PAYMOS_OK;
}

typedef struct {
    char *enc_key;
    char *enc_val;
} encoded_kv_t;

static int cmp_encoded_kv(const void *pa, const void *pb)
{
    const encoded_kv_t *a = (const encoded_kv_t *)pa;
    const encoded_kv_t *b = (const encoded_kv_t *)pb;
    int c = strcmp(a->enc_key, b->enc_key);
    if (c != 0) {
        return c;
    }
    return strcmp(a->enc_val, b->enc_val);
}

static int reject_query_component(const char *s, size_t len)
{
    paymos_percent_passes_t passes;
    size_t i;

    if (len == 0U || !paymos_is_valid_utf8((const uint8_t *)s, len) ||
        paymos_has_control_or_c1((const uint8_t *)s, len)) {
        return 1;
    }
    if (paymos_contains_anchored_secret_prefix(s, len)) {
        return 1;
    }
    if (paymos_inspect_multi_pass_percent(s, len, 0, &passes) != PAYMOS_OK) {
        return 1;
    }
    if (passes.exceeded) {
        paymos_percent_passes_free(&passes);
        return 1;
    }
    for (i = 0U; i < passes.count; ++i) {
        if (paymos_has_control_or_c1((const uint8_t *)passes.passes[i], passes.lens[i]) ||
            paymos_contains_anchored_secret_prefix(passes.passes[i], passes.lens[i])) {
            paymos_percent_passes_free(&passes);
            return 1;
        }
    }
    paymos_percent_passes_free(&passes);
    return 0;
}

static char *rfc3986_encode_alloc(const char *s, size_t len)
{
    size_t needed = 0U;
    char *buf;
    paymos_status_t st = paymos_rfc3986_encode(s, len, NULL, 0U, &needed);
    if (st != PAYMOS_ERR_BUFFER_TOO_SMALL && st != PAYMOS_OK) {
        return NULL;
    }
    buf = (char *)paymos_malloc_internal(needed + 1U);
    if (buf == NULL) {
        return NULL;
    }
    if (paymos_rfc3986_encode(s, len, buf, needed + 1U, &needed) != PAYMOS_OK) {
        paymos_free_internal(buf);
        return NULL;
    }
    return buf;
}

paymos_status_t paymos_canonicalize_query(const paymos_query_param_t *params,
                                          size_t param_count,
                                          char *out, size_t out_cap, size_t *out_len)
{
    encoded_kv_t *items = NULL;
    paymos_sbuf_t sb;
    size_t i;
    paymos_status_t st = PAYMOS_OK;

    if (param_count == 0U) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        if (out == NULL || out_cap == 0U) {
            return PAYMOS_ERR_BUFFER_TOO_SMALL;
        }
        out[0] = '\0';
        return PAYMOS_OK;
    }
    if (params == NULL || param_count > SIZE_MAX / sizeof(encoded_kv_t)) {
        return PAYMOS_ERR_INVALID_QUERY;
    }

    items = (encoded_kv_t *)paymos_malloc_internal(param_count * sizeof(encoded_kv_t));
    if (items == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    memset(items, 0, param_count * sizeof(encoded_kv_t));

    for (i = 0U; i < param_count; ++i) {
        size_t klen, vlen;
        if (params[i].key == NULL || params[i].value == NULL) {
            st = PAYMOS_ERR_INVALID_QUERY;
            goto cleanup;
        }
        klen = strlen(params[i].key);
        vlen = strlen(params[i].value);
        if (reject_query_component(params[i].key, klen) ||
            reject_query_component(params[i].value, vlen)) {
            st = PAYMOS_ERR_INVALID_QUERY;
            goto cleanup;
        }
        items[i].enc_key = rfc3986_encode_alloc(params[i].key, klen);
        items[i].enc_val = rfc3986_encode_alloc(params[i].value, vlen);
        if (items[i].enc_key == NULL || items[i].enc_val == NULL) {
            st = PAYMOS_ERR_ALLOC;
            goto cleanup;
        }
    }

    qsort(items, param_count, sizeof(encoded_kv_t), cmp_encoded_kv);

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_push(&sb, '?')) {
        st = PAYMOS_ERR_ALLOC;
        paymos_sbuf_free(&sb);
        goto cleanup;
    }
    for (i = 0U; i < param_count; ++i) {
        if (i > 0U && !paymos_sbuf_push(&sb, '&')) {
            st = PAYMOS_ERR_ALLOC;
            paymos_sbuf_free(&sb);
            goto cleanup;
        }
        if (!paymos_sbuf_append_cstr(&sb, items[i].enc_key) ||
            !paymos_sbuf_push(&sb, '=') ||
            !paymos_sbuf_append_cstr(&sb, items[i].enc_val)) {
            st = PAYMOS_ERR_ALLOC;
            paymos_sbuf_free(&sb);
            goto cleanup;
        }
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);

cleanup:
    for (i = 0U; i < param_count; ++i) {
        paymos_free_internal(items[i].enc_key);
        paymos_free_internal(items[i].enc_val);
    }
    paymos_free_internal(items);
    return st;
}

static int has_bad_or_ctrl_percent_in_query(const char *s, size_t len)
{
    size_t i;
    for (i = 0U; i < len; ++i) {
        if (s[i] == '%') {
            int hi, lo;
            uint8_t b;
            if (len - i < 3U) {
                return 1;
            }
            hi = paymos_hex_nibble((uint8_t)s[i + 1U]);
            lo = paymos_hex_nibble((uint8_t)s[i + 2U]);
            if (hi < 0 || lo < 0) {
                return 1;
            }
            b = (uint8_t)((hi << 4) | lo);
            if (b <= 0x1FU || b == 0x7FU) {
                return 1;
            }
        }
    }
    return 0;
}

paymos_status_t paymos_canonicalize_query_string(const char *raw_query,
                                                 char *out, size_t out_cap, size_t *out_len)
{
    size_t len;
    const char *body;
    size_t body_len;
    size_t pair_count = 1U;
    size_t i;
    encoded_kv_t *items = NULL;
    size_t item_idx = 0U;
    size_t pos = 0U;
    paymos_sbuf_t sb;
    paymos_status_t st = PAYMOS_OK;

    if (raw_query == NULL || raw_query[0] == '\0') {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        if (out == NULL || out_cap == 0U) {
            return PAYMOS_ERR_BUFFER_TOO_SMALL;
        }
        out[0] = '\0';
        return PAYMOS_OK;
    }
    len = strlen(raw_query);
    if (len > 4096U || !paymos_is_printable_ascii_only((const uint8_t *)raw_query, len)) {
        return PAYMOS_ERR_INVALID_QUERY;
    }
    if (memchr(raw_query, '#', len) != NULL) {
        return PAYMOS_ERR_INVALID_QUERY;
    }
    if (raw_query[0] == '?') {
        if (len == 1U) {
            return PAYMOS_ERR_INVALID_QUERY;
        }
        body = raw_query + 1U;
        body_len = len - 1U;
    } else {
        body = raw_query;
        body_len = len;
    }
    if (memchr(body, '?', body_len) != NULL) {
        return PAYMOS_ERR_INVALID_QUERY;
    }

    for (i = 0U; i < body_len; ++i) {
        if (body[i] == '&') {
            if (pair_count >= SIZE_MAX / sizeof(encoded_kv_t)) {
                return PAYMOS_ERR_INVALID_QUERY;
            }
            pair_count++;
        }
    }
    items = (encoded_kv_t *)paymos_malloc_internal(pair_count * sizeof(encoded_kv_t));
    if (items == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    memset(items, 0, pair_count * sizeof(encoded_kv_t));

    while (pos <= body_len) {
        size_t amp = pos;
        size_t eq = SIZE_MAX;
        size_t rk_len, rv_len;
        const char *rk;
        const char *rv;
        char *dk = NULL;
        char *dv = NULL;
        size_t dk_len = 0U;
        size_t dv_len = 0U;
        int dummy_changed = 0;

        while (amp < body_len && body[amp] != '&') {
            if (body[amp] == '=' && eq == SIZE_MAX) {
                eq = amp;
            }
            amp++;
        }
        if (amp == pos || eq == SIZE_MAX || eq == pos || eq + 1U >= amp) {
            st = PAYMOS_ERR_INVALID_QUERY;
            goto cleanup;
        }
        rk = body + pos;
        rk_len = eq - pos;
        rv = body + eq + 1U;
        rv_len = amp - (eq + 1U);

        if (has_bad_or_ctrl_percent_in_query(rk, rk_len) ||
            has_bad_or_ctrl_percent_in_query(rv, rv_len)) {
            st = PAYMOS_ERR_INVALID_QUERY;
            goto cleanup;
        }
        if (percent_decode_once_strict(rk, rk_len, &dk, &dk_len, &dummy_changed) != PAYMOS_OK ||
            percent_decode_once_strict(rv, rv_len, &dv, &dv_len, &dummy_changed) != PAYMOS_OK) {
            paymos_free_internal(dk);
            paymos_free_internal(dv);
            st = PAYMOS_ERR_INVALID_QUERY;
            goto cleanup;
        }
        if (reject_query_component(rk, rk_len) || reject_query_component(dk, dk_len) ||
            reject_query_component(rv, rv_len) || reject_query_component(dv, dv_len)) {
            paymos_free_internal(dk);
            paymos_free_internal(dv);
            st = PAYMOS_ERR_INVALID_QUERY;
            goto cleanup;
        }

        items[item_idx].enc_key = rfc3986_encode_alloc(dk, dk_len);
        items[item_idx].enc_val = rfc3986_encode_alloc(dv, dv_len);
        paymos_free_internal(dk);
        paymos_free_internal(dv);
        if (items[item_idx].enc_key == NULL || items[item_idx].enc_val == NULL) {
            st = PAYMOS_ERR_ALLOC;
            goto cleanup;
        }
        item_idx++;

        if (amp == body_len) {
            break;
        }
        pos = amp + 1U;
    }

    qsort(items, item_idx, sizeof(encoded_kv_t), cmp_encoded_kv);

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_push(&sb, '?')) {
        st = PAYMOS_ERR_ALLOC;
        paymos_sbuf_free(&sb);
        goto cleanup;
    }
    for (i = 0U; i < item_idx; ++i) {
        if (i > 0U && !paymos_sbuf_push(&sb, '&')) {
            st = PAYMOS_ERR_ALLOC;
            paymos_sbuf_free(&sb);
            goto cleanup;
        }
        if (!paymos_sbuf_append_cstr(&sb, items[i].enc_key) ||
            !paymos_sbuf_push(&sb, '=') ||
            !paymos_sbuf_append_cstr(&sb, items[i].enc_val)) {
            st = PAYMOS_ERR_ALLOC;
            paymos_sbuf_free(&sb);
            goto cleanup;
        }
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);

cleanup:
    for (i = 0U; i < pair_count; ++i) {
        paymos_free_internal(items[i].enc_key);
        paymos_free_internal(items[i].enc_val);
    }
    paymos_free_internal(items);
    return st;
}

/* -------------------------------------------------------------------------
 * Canonical Request Signing (`Authorization: HMAC-SHA256 {api_key}:{base64}`)
 * ------------------------------------------------------------------------- */

static int contains_substr(const char *hay, size_t hay_len, const char *needle, size_t needle_len)
{
    size_t i;
    if (needle_len == 0U || needle_len > hay_len) {
        return 0;
    }
    for (i = 0U; i + needle_len <= hay_len; ++i) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int component_leaks_secret(const char *comp, size_t comp_len,
                                  const char *secret, size_t secret_len)
{
    char *enc_upper = NULL;
    char *enc_lower = NULL;
    size_t enc_len = 0U;
    size_t i;
    int leaked = 0;

    if (comp == NULL || comp_len == 0U || secret == NULL || secret_len == 0U) {
        return 0;
    }
    if (contains_substr(comp, comp_len, secret, secret_len)) {
        return 1;
    }
    enc_upper = rfc3986_encode_alloc(secret, secret_len);
    if (enc_upper != NULL) {
        enc_len = strlen(enc_upper);
        enc_lower = (char *)paymos_malloc_internal(enc_len + 1U);
        if (enc_lower != NULL) {
            memcpy(enc_lower, enc_upper, enc_len + 1U);
            /* Only lowercase the 2 hex nibbles immediately after '%'; preserve literal secret case. */
            for (i = 0U; i + 2U < enc_len; ++i) {
                if (enc_lower[i] == '%') {
                    enc_lower[i + 1U] = paymos_ascii_lower(enc_lower[i + 1U]);
                    enc_lower[i + 2U] = paymos_ascii_lower(enc_lower[i + 2U]);
                    i += 2U;
                }
            }
        }
        if (contains_substr(comp, comp_len, enc_upper, enc_len) ||
            (enc_lower != NULL && contains_substr(comp, comp_len, enc_lower, enc_len))) {
            leaked = 1;
        }
    }
    if (!leaked && paymos_contains_secret_in_variants(comp, comp_len, secret, secret_len)) {
        leaked = 1;
    }
    if (!leaked && enc_upper != NULL &&
        paymos_contains_secret_in_variants(comp, comp_len, enc_upper, enc_len)) {
        leaked = 1;
    }
    if (!leaked && enc_lower != NULL &&
        paymos_contains_secret_in_variants(comp, comp_len, enc_lower, enc_len)) {
        leaked = 1;
    }
    if (enc_upper != NULL) {
        paymos_secure_zero(enc_upper, enc_len);
        paymos_free_internal(enc_upper);
    }
    if (enc_lower != NULL) {
        paymos_secure_zero(enc_lower, enc_len);
        paymos_free_internal(enc_lower);
    }
    return leaked;
}

paymos_status_t paymos_sign_request(const char *method,
                                    const char *path,
                                    const char *canonical_query,
                                    const uint8_t *body,
                                    size_t body_len,
                                    int64_t timestamp,
                                    const char *api_key,
                                    const char *api_secret,
                                    paymos_signed_headers_t *out_headers)
{
    paymos_key_meta_t meta;
    char upper_method[32];
    size_t method_len;
    size_t path_len;
    size_t query_len = 0U;
    size_t i;
    char ts_buf[24];
    size_t ts_written;
    char body_hash[PAYMOS_SHA256_HEX_SIZE];
    uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE];
    char sig_b64[PAYMOS_HMAC_B64_SIZE];
    size_t b64_len = 0U;
    paymos_hmac_sha256_ctx_t hmac_ctx;
    paymos_status_t st;
    int auth_written;
    static const uint8_t k_nl = (uint8_t)'\n';

    if (out_headers == NULL || method == NULL || path == NULL ||
        api_key == NULL || api_secret == NULL || (body_len > 0U && body == NULL)) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    memset(out_headers, 0, sizeof(*out_headers));

    st = paymos_validate_credentials(api_key, api_secret, &meta);
    if (st != PAYMOS_OK) {
        return st;
    }

    if (timestamp <= 0 || timestamp > PAYMOS_MAX_UNIX_TIMESTAMP) {
        return PAYMOS_ERR_INVALID_ARG;
    }

    method_len = strlen(method);
    if (method_len == 0U || method_len >= sizeof(upper_method)) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    for (i = 0U; i < method_len; ++i) {
        if (!paymos_is_ascii_alpha((uint8_t)method[i])) {
            return PAYMOS_ERR_INVALID_ARG;
        }
        upper_method[i] = paymos_ascii_upper(method[i]);
    }
    upper_method[method_len] = '\0';

    st = paymos_validate_key_for_route(&meta, path);
    if (st != PAYMOS_OK) {
        return st;
    }
    path_len = strlen(path);

    if (canonical_query != NULL && canonical_query[0] != '\0') {
        size_t vq_cap;
        char *validated_q;
        size_t vq_len = 0U;

        query_len = strlen(canonical_query);
        if (canonical_query[0] != '?' || query_len > 4096U) {
            return PAYMOS_ERR_INVALID_QUERY;
        }
        vq_cap = query_len * 3U + 2U;
        validated_q = (char *)paymos_malloc_internal(vq_cap);
        if (validated_q == NULL) {
            return PAYMOS_ERR_ALLOC;
        }
        st = paymos_canonicalize_query_string(canonical_query, validated_q, vq_cap, &vq_len);
        if (st != PAYMOS_OK) {
            paymos_free_internal(validated_q);
            return st;
        }
        if (vq_len != query_len || memcmp(validated_q, canonical_query, vq_len) != 0) {
            paymos_free_internal(validated_q);
            return PAYMOS_ERR_INVALID_QUERY;
        }
        paymos_free_internal(validated_q);
    } else {
        canonical_query = "";
        query_len = 0U;
    }

    if (component_leaks_secret(path, path_len, api_secret, strlen(api_secret)) ||
        component_leaks_secret(canonical_query, query_len, api_secret, strlen(api_secret))) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }

    /* Empty body => "" (NEVER sha256("") = e3b0c442...) */
    if (body_len == 0U) {
        body_hash[0] = '\0';
    } else {
        paymos_sha256_hex_lower(body, body_len, body_hash);
    }

    ts_written = paymos_format_i64(timestamp, ts_buf, sizeof(ts_buf));
    if (ts_written == 0U) {
        return PAYMOS_ERR_INVALID_ARG;
    }

    /* Stream canonical 5-line string directly into HMAC-SHA256:
     * {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash} */
    paymos_hmac_sha256_init(&hmac_ctx, (const uint8_t *)api_secret, strlen(api_secret));
    paymos_hmac_sha256_update(&hmac_ctx, (const uint8_t *)ts_buf, ts_written);
    paymos_hmac_sha256_update(&hmac_ctx, &k_nl, 1U);
    paymos_hmac_sha256_update(&hmac_ctx, (const uint8_t *)upper_method, method_len);
    paymos_hmac_sha256_update(&hmac_ctx, &k_nl, 1U);
    paymos_hmac_sha256_update(&hmac_ctx, (const uint8_t *)path, path_len);
    paymos_hmac_sha256_update(&hmac_ctx, &k_nl, 1U);
    if (query_len > 0U) {
        paymos_hmac_sha256_update(&hmac_ctx, (const uint8_t *)canonical_query, query_len);
    }
    paymos_hmac_sha256_update(&hmac_ctx, &k_nl, 1U);
    if (body_len > 0U) {
        paymos_hmac_sha256_update(&hmac_ctx, (const uint8_t *)body_hash, 64U);
    }
    paymos_hmac_sha256_final(&hmac_ctx, digest);

    st = paymos_base64_encode(digest, sizeof(digest), sig_b64, sizeof(sig_b64), &b64_len);
    paymos_secure_zero(digest, sizeof(digest));
    if (st != PAYMOS_OK) {
        return st;
    }

    auth_written = snprintf(out_headers->authorization, sizeof(out_headers->authorization),
                            "%s%s:%s", PAYMOS_AUTH_SCHEME_PREFIX, api_key, sig_b64);
    if (auth_written <= 0 || (size_t)auth_written >= sizeof(out_headers->authorization)) {
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_headers->request_timestamp, ts_buf, ts_written + 1U);
    memcpy(out_headers->signature, sig_b64, b64_len + 1U);
    memcpy(out_headers->body_sha256, body_hash, strlen(body_hash) + 1U);
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * Hosted Checkout URL Strict Allowlist
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_validate_invoice_id(const char *invoice_id)
{
    size_t len;
    size_t i;

    if (invoice_id == NULL) {
        return PAYMOS_ERR_INVALID_URL;
    }
    len = strlen(invoice_id);
    if (len < 1U || len > PAYMOS_MAX_INVOICE_ID_LEN) {
        return PAYMOS_ERR_INVALID_URL;
    }
    for (i = 0U; i < len; ++i) {
        uint8_t c = (uint8_t)invoice_id[i];
        if (!paymos_is_ascii_alnum(c) && c != '_' && c != '-') {
            return PAYMOS_ERR_INVALID_URL;
        }
    }
    if (paymos_contains_embedded_key_prefix(invoice_id, len)) {
        return PAYMOS_ERR_INVALID_URL;
    }
    return PAYMOS_OK;
}

paymos_status_t paymos_validate_checkout_url(const char *url,
                                             char *out_invoice_id,
                                             size_t out_id_cap)
{
    size_t len;
    const char *id_part = NULL;
    size_t id_len;
    size_t p1 = strlen(PAYMOS_CHECKOUT_INVOICE_PREFIX);
    size_t p2 = strlen(PAYMOS_PAY_INVOICE_PREFIX);
    paymos_status_t st;

    if (url == NULL) {
        return PAYMOS_ERR_INVALID_URL;
    }
    len = strlen(url);
    if (len == 0U || len > PAYMOS_MAX_URL_LEN) {
        return PAYMOS_ERR_INVALID_URL;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)url, len)) {
        return PAYMOS_ERR_INVALID_URL;
    }

    /* Strictly case-sensitive lowercase host and scheme:
     * ONLY https://checkout.paymos.io/invoice/{id} OR https://pay.paymos.io/i/{id}. */
    if (len > p1 && memcmp(url, PAYMOS_CHECKOUT_INVOICE_PREFIX, p1) == 0) {
        id_part = url + p1;
        id_len = len - p1;
    } else if (len > p2 && memcmp(url, PAYMOS_PAY_INVOICE_PREFIX, p2) == 0) {
        id_part = url + p2;
        id_len = len - p2;
    } else {
        return PAYMOS_ERR_INVALID_URL;
    }

    /* Reject any trailing slash, ?, #, %, @, :, ., \, whitespace, non-id chars, or key prefixes. */
    st = paymos_validate_invoice_id(id_part);
    if (st != PAYMOS_OK) {
        return st;
    }

    if (out_invoice_id != NULL) {
        if (out_id_cap <= id_len) {
            return PAYMOS_ERR_BUFFER_TOO_SMALL;
        }
        memmove(out_invoice_id, id_part, id_len);
        out_invoice_id[id_len] = '\0';
    }
    return PAYMOS_OK;
}

int paymos_is_valid_checkout_url(const char *url)
{
    return paymos_validate_checkout_url(url, NULL, 0U) == PAYMOS_OK ? 1 : 0;
}

paymos_status_t paymos_build_checkout_url(const char *invoice_id,
                                          int short_form,
                                          char *out_url,
                                          size_t out_cap)
{
    const char *prefix;
    size_t plen;
    size_t id_len;
    paymos_status_t st;

    if (out_url == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    st = paymos_validate_invoice_id(invoice_id);
    if (st != PAYMOS_OK) {
        return st;
    }
    prefix = short_form ? PAYMOS_PAY_INVOICE_PREFIX : PAYMOS_CHECKOUT_INVOICE_PREFIX;
    plen = strlen(prefix);
    id_len = strlen(invoice_id);
    if (out_cap <= plen + id_len) {
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    /* Move suffix first so overlapping invoice_id == out_url buffers are alias-safe. */
    memmove(out_url + plen, invoice_id, id_len + 1U);
    memmove(out_url, prefix, plen);
    return PAYMOS_OK;
}
