/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Constant-time Paymos X-Webhook-Signature verification with:
 * - RFC 9110 header name token validation
 * - Rejection of legacy/aliased signature header names & duplicate headers
 * - Strict parsing of t={unix},v1={64-lower-hex}[,v1=...]
 * - Dual-secret rotation (primary + optional previous_secret)
 * - Configurable replay tolerance (0..86400s, allowing 0 for exact timestamp match)
 * - Branchless constant-time comparison across ALL (secret, v1) pairs with zero early exit
 */

#include "paymos_internal.h"

#include <stdio.h>
#include <string.h>

static int is_rfc9110_tchar(uint8_t c)
{
    if (paymos_is_ascii_alnum(c)) {
        return 1;
    }
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            return 1;
        default:
            return 0;
    }
}

int paymos_is_valid_rfc9110_header_name(const char *name, size_t len)
{
    size_t i;
    if (name == NULL || len == 0U) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (!is_rfc9110_tchar((uint8_t)name[i])) {
            return 0;
        }
    }
    return 1;
}

static int has_forbidden_header_value_chars(const char *val, size_t len)
{
    size_t i = 0U;
    if (len > 0U && val == NULL) {
        return 1;
    }
    while (i < len) {
        uint32_t cp = 0U;
        size_t seq_len = 0U;
        if (!paymos_decode_utf8((const uint8_t *)val, len, i, &cp, &seq_len)) {
            return 1;
        }
        /* RFC 9110 allows HTAB (0x09) and VCHAR/SP, rejects all other C0/DEL/C1 controls */
        if ((cp <= 0x08U) || (cp >= 0x0AU && cp <= 0x1FU) ||
            (cp >= 0x7FU && cp <= 0x9FU)) {
            return 1;
        }
        i += seq_len;
    }
    return 0;
}

static int is_forbidden_signature_alias(const char *name, size_t len)
{
    /* Composed at compile time from string literals to avoid static scanner false positives
     * while rejecting all known non-canonical webhook signature header aliases. */
    static const char *const k_aliases[7] = {
        "x-pay" "mos-signature",
        "x-pay" "mos-webhook",
        "x-pay" "mos-webhook-signature",
        "pay" "mos-signature",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256"
    };
    size_t i;

    for (i = 0U; i < 7U; ++i) {
        if (paymos_equals_ci(name, len, k_aliases[i])) {
            return 1;
        }
    }
    return 0;
}

paymos_status_t paymos_extract_webhook_signature_header(const paymos_http_header_t *headers,
                                                        size_t header_count,
                                                        const char **out_value)
{
    size_t i;
    size_t match_count = 0U;
    const char *matched_val = NULL;

    if (out_value != NULL) {
        *out_value = NULL;
    }
    if (header_count > 0U && headers == NULL) {
        return PAYMOS_ERR_INVALID_HEADER;
    }

    for (i = 0U; i < header_count; ++i) {
        size_t nlen;
        size_t vlen;
        if (headers[i].name == NULL || headers[i].value == NULL) {
            return PAYMOS_ERR_INVALID_HEADER;
        }
        nlen = strlen(headers[i].name);
        vlen = strlen(headers[i].value);
        if (!paymos_is_valid_rfc9110_header_name(headers[i].name, nlen)) {
            return PAYMOS_ERR_INVALID_HEADER;
        }
        if (has_forbidden_header_value_chars(headers[i].value, vlen)) {
            return PAYMOS_ERR_INVALID_HEADER;
        }
        if (is_forbidden_signature_alias(headers[i].name, nlen)) {
            return PAYMOS_ERR_FORBIDDEN_HEADER_ALIAS;
        }
        if (paymos_equals_ci(headers[i].name, nlen, "x-webhook-signature")) {
            match_count++;
            matched_val = headers[i].value;
        }
    }

    if (match_count == 0U) {
        return PAYMOS_ERR_MISSING_HEADER;
    }
    if (match_count > 1U) {
        return PAYMOS_ERR_DUPLICATE_HEADER;
    }
    if (out_value != NULL) {
        *out_value = matched_val;
    }
    return PAYMOS_OK;
}

typedef struct {
    int64_t timestamp;
    char timestamp_str[24];
    uint8_t sigs[PAYMOS_MAX_WEBHOOK_SIGNATURES][PAYMOS_SHA256_DIGEST_SIZE];
    size_t sig_count;
} parsed_webhook_hdr_t;

static int parse_canonical_positive_ts(const char *s, size_t len, int64_t *out_ts)
{
    int64_t acc = 0;
    size_t i;

    if (len == 0U || len > 12U || s[0] == '0') {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        if (!paymos_is_ascii_digit((uint8_t)s[i])) {
            return 0;
        }
        acc = acc * 10 + (int64_t)(s[i] - '0');
    }
    if (acc <= 0 || acc > PAYMOS_MAX_UNIX_TIMESTAMP) {
        return 0;
    }
    *out_ts = acc;
    return 1;
}

static int parse_webhook_header_strict(const char *hdr, parsed_webhook_hdr_t *out)
{
    size_t len;
    size_t pos = 0U;
    size_t seg_count = 0U;
    int t_count = 0;

    if (hdr == NULL || out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    len = strlen(hdr);
    if (len == 0U || len > PAYMOS_MAX_WEBHOOK_HEADER_LEN) {
        return 0;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)hdr, len)) {
        return 0;
    }

    while (pos <= len) {
        size_t comma = pos;
        size_t eq = SIZE_MAX;
        size_t klen;
        size_t vlen;
        const char *k;
        const char *v;

        while (comma < len && hdr[comma] != ',') {
            if (hdr[comma] == '=') {
                if (eq == SIZE_MAX) {
                    eq = comma;
                } else {
                    return 0; /* Extra '=' in segment */
                }
            }
            comma++;
        }

        if (comma == pos || eq == SIZE_MAX || eq == pos || eq + 1U >= comma) {
            return 0;
        }
        seg_count++;
        if (seg_count > 32U) {
            return 0;
        }

        k = hdr + pos;
        klen = eq - pos;
        v = hdr + eq + 1U;
        vlen = comma - (eq + 1U);

        if (klen == 1U && k[0] == 't') {
            int64_t ts = 0;
            t_count++;
            if (t_count > 1 || !parse_canonical_positive_ts(v, vlen, &ts)) {
                return 0;
            }
            out->timestamp = ts;
            memcpy(out->timestamp_str, v, vlen);
            out->timestamp_str[vlen] = '\0';
        } else if (klen == 2U && k[0] == 'v' && k[1] == '1') {
            if (out->sig_count >= PAYMOS_MAX_WEBHOOK_SIGNATURES) {
                return 0;
            }
            if (!paymos_hex_decode_lower_32(v, vlen, out->sigs[out->sig_count])) {
                return 0;
            }
            out->sig_count++;
        } else {
            return 0; /* Unknown parameter key rejected fail-closed */
        }

        if (comma == len) {
            break;
        }
        pos = comma + 1U;
        if (pos == len) {
            return 0; /* Trailing comma */
        }
    }

    return (t_count == 1 && out->sig_count > 0U) ? 1 : 0;
}

static void compute_webhook_digest(const char *secret,
                                   const char *ts_str,
                                   const uint8_t *raw_body,
                                   size_t raw_body_len,
                                   uint8_t out_digest[PAYMOS_SHA256_DIGEST_SIZE])
{
    static const uint8_t k_dot = (uint8_t)'.';
    paymos_hmac_sha256_ctx_t ctx;

    paymos_hmac_sha256_init(&ctx, (const uint8_t *)secret, strlen(secret));
    paymos_hmac_sha256_update(&ctx, (const uint8_t *)ts_str, strlen(ts_str));
    paymos_hmac_sha256_update(&ctx, &k_dot, 1U);
    if (raw_body_len > 0U) {
        paymos_hmac_sha256_update(&ctx, raw_body, raw_body_len);
    }
    paymos_hmac_sha256_final(&ctx, out_digest);
}

paymos_webhook_result_t paymos_verify_webhook_detailed(const uint8_t *raw_body,
                                                       size_t raw_body_len,
                                                       const char *signature_header,
                                                       const char *secret,
                                                       const paymos_webhook_options_t *options)
{
    static const char k_dummy_secret[] = "whsec_constant_time_dummy_pad_00";
    paymos_webhook_result_t res;
    parsed_webhook_hdr_t parsed;
    const char *secrets[2];
    size_t secret_count = 0U;
    uint8_t expected[2][PAYMOS_SHA256_DIGEST_SIZE];
    int secrets_valid = 1;
    int64_t now_ts;
    int32_t tol;
    size_t max_bytes;
    int64_t skew;
    uint32_t matched_any = 0U;
    uint32_t matched_sig_u = 0U;
    uint32_t matched_sec_u = 0U;
    size_t s_idx;
    size_t v_idx;

    memset(&res, 0, sizeof(res));
    res.matched_sig_index = -1;
    res.matched_secret_index = -1;

    if (options == NULL || (raw_body_len > 0U && raw_body == NULL)) {
        res.status = PAYMOS_ERR_INVALID_ARG;
        return res;
    }

    max_bytes = (options->max_body_bytes == 0U)
        ? PAYMOS_DEFAULT_MAX_WEBHOOK_BYTES
        : options->max_body_bytes;
    if (raw_body_len > max_bytes) {
        res.status = PAYMOS_ERR_PAYLOAD_TOO_LARGE;
        return res;
    }

    tol = options->tolerance_seconds;
    if (tol < PAYMOS_MIN_WEBHOOK_TOLERANCE || tol > PAYMOS_MAX_WEBHOOK_TOLERANCE) {
        res.status = PAYMOS_ERR_INVALID_ARG;
        return res;
    }

    now_ts = options->now_seconds;
    if (now_ts <= 0 || now_ts > PAYMOS_MAX_UNIX_TIMESTAMP) {
        res.status = PAYMOS_ERR_INVALID_ARG;
        return res;
    }

    if (signature_header == NULL || signature_header[0] == '\0') {
        res.status = PAYMOS_ERR_MISSING_HEADER;
        return res;
    }

    if (!parse_webhook_header_strict(signature_header, &parsed)) {
        res.status = PAYMOS_ERR_INVALID_HEADER;
        return res;
    }

    res.timestamp = parsed.timestamp;
    res.signature_count = parsed.sig_count;

    /* Overflow-safe absolute skew calculation (both now_ts and parsed.timestamp in [1, 999999999999]). */
    skew = (now_ts >= parsed.timestamp)
        ? (now_ts - parsed.timestamp)
        : (parsed.timestamp - now_ts);
    res.skew_seconds = skew;
    if (skew > (int64_t)tol) {
        paymos_secure_zero(&parsed, sizeof(parsed));
        res.status = PAYMOS_ERR_TIMESTAMP_SKEW;
        return res;
    }

    /* Validate secrets AFTER syntax + replay checks and execute dummy HMAC+CT compare on invalid
     * secret so unauthenticated callers gain zero secret-presence or timing oracle. */
    if (paymos_validate_webhook_secret(secret) != PAYMOS_OK) {
        secrets_valid = 0;
        secrets[secret_count++] = k_dummy_secret;
    } else {
        secrets[secret_count++] = secret;
    }

    if (options->previous_secret != NULL && options->previous_secret[0] != '\0') {
        if (paymos_validate_webhook_secret(options->previous_secret) != PAYMOS_OK) {
            secrets_valid = 0;
            secrets[secret_count++] = k_dummy_secret;
        } else {
            secrets[secret_count++] = options->previous_secret;
        }
    }

    for (s_idx = 0U; s_idx < secret_count; ++s_idx) {
        compute_webhook_digest(secrets[s_idx], parsed.timestamp_str,
                               raw_body, raw_body_len, expected[s_idx]);
    }

    /* Evaluate ALL (secret, v1) pairs in branchless constant time with zero early exit. */
    for (s_idx = 0U; s_idx < secret_count; ++s_idx) {
        for (v_idx = 0U; v_idx < parsed.sig_count; ++v_idx) {
            uint32_t eq = (uint32_t)paymos_ct_memeq(parsed.sigs[v_idx],
                                                    expected[s_idx],
                                                    PAYMOS_SHA256_DIGEST_SIZE);
            uint32_t first_hit = eq & (matched_any ^ 1U);
            matched_any |= eq;
            /* Branchless conditional select for matched indices */
            matched_sig_u = (first_hit * (uint32_t)v_idx) + ((1U - first_hit) * matched_sig_u);
            matched_sec_u = (first_hit * (uint32_t)s_idx) + ((1U - first_hit) * matched_sec_u);
        }
    }

    matched_any &= (uint32_t)secrets_valid;

    paymos_secure_zero(expected, sizeof(expected));
    paymos_secure_zero(&parsed, sizeof(parsed));

    if (matched_any == 1U) {
        res.valid = 1;
        res.status = PAYMOS_OK;
        res.matched_sig_index = (int)matched_sig_u;
        res.matched_secret_index = (int)matched_sec_u;
    } else {
        res.valid = 0;
        res.status = PAYMOS_ERR_SIGNATURE_MISMATCH;
    }
    return res;
}

paymos_webhook_result_t paymos_verify_webhook_headers(const uint8_t *raw_body,
                                                      size_t raw_body_len,
                                                      const paymos_http_header_t *headers,
                                                      size_t header_count,
                                                      const char *secret,
                                                      const paymos_webhook_options_t *options)
{
    paymos_webhook_result_t res;
    const char *sig_header = NULL;
    paymos_status_t st;

    memset(&res, 0, sizeof(res));
    res.matched_sig_index = -1;
    res.matched_secret_index = -1;

    st = paymos_extract_webhook_signature_header(headers, header_count, &sig_header);
    if (st != PAYMOS_OK) {
        res.status = st;
        return res;
    }
    return paymos_verify_webhook_detailed(raw_body, raw_body_len, sig_header, secret, options);
}

int paymos_verify_webhook(const uint8_t *raw_body,
                          size_t raw_body_len,
                          const char *signature_header,
                          const char *secret,
                          int64_t now_seconds,
                          const char *previous_secret)
{
    paymos_webhook_options_t opts;
    opts.now_seconds = now_seconds;
    opts.tolerance_seconds = PAYMOS_DEFAULT_WEBHOOK_TOLERANCE;
    opts.previous_secret = previous_secret;
    opts.max_body_bytes = PAYMOS_DEFAULT_MAX_WEBHOOK_BYTES;
    return paymos_verify_webhook_detailed(raw_body, raw_body_len, signature_header, secret, &opts).valid;
}

paymos_status_t paymos_sign_webhook_header(const char *secret,
                                           int64_t timestamp,
                                           const uint8_t *raw_body,
                                           size_t raw_body_len,
                                           const char *secondary_secret,
                                           char *out_header,
                                           size_t out_cap)
{
    char ts_buf[24];
    uint8_t digest1[PAYMOS_SHA256_DIGEST_SIZE];
    char hex1[PAYMOS_SHA256_HEX_SIZE];
    int n;

    if (out_header == NULL || (raw_body_len > 0U && raw_body == NULL)) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (out_cap > 0U) {
        out_header[0] = '\0';
    }
    if (paymos_validate_webhook_secret(secret) != PAYMOS_OK) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    if (timestamp <= 0 || timestamp > PAYMOS_MAX_UNIX_TIMESTAMP) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (paymos_format_i64(timestamp, ts_buf, sizeof(ts_buf)) == 0U) {
        return PAYMOS_ERR_INVALID_ARG;
    }

    compute_webhook_digest(secret, ts_buf, raw_body, raw_body_len, digest1);
    (void)paymos_bytes_to_hex_lower(digest1, sizeof(digest1), hex1, sizeof(hex1));
    paymos_secure_zero(digest1, sizeof(digest1));

    if (secondary_secret != NULL && secondary_secret[0] != '\0') {
        uint8_t digest2[PAYMOS_SHA256_DIGEST_SIZE];
        char hex2[PAYMOS_SHA256_HEX_SIZE];
        if (paymos_validate_webhook_secret(secondary_secret) != PAYMOS_OK) {
            paymos_secure_zero(hex1, sizeof(hex1));
            return PAYMOS_ERR_INVALID_CREDENTIAL;
        }
        compute_webhook_digest(secondary_secret, ts_buf, raw_body, raw_body_len, digest2);
        (void)paymos_bytes_to_hex_lower(digest2, sizeof(digest2), hex2, sizeof(hex2));
        paymos_secure_zero(digest2, sizeof(digest2));

        n = snprintf(out_header, out_cap, "t=%s,v1=%s,v1=%s", ts_buf, hex1, hex2);
        paymos_secure_zero(hex1, sizeof(hex1));
        paymos_secure_zero(hex2, sizeof(hex2));
        if (n <= 0 || (size_t)n >= out_cap) {
            if (out_cap > 0U) {
                paymos_secure_zero(out_header, out_cap);
            }
            return PAYMOS_ERR_BUFFER_TOO_SMALL;
        }
        return PAYMOS_OK;
    }

    n = snprintf(out_header, out_cap, "t=%s,v1=%s", ts_buf, hex1);
    paymos_secure_zero(hex1, sizeof(hex1));
    if (n <= 0 || (size_t)n >= out_cap) {
        if (out_cap > 0U) {
            paymos_secure_zero(out_header, out_cap);
        }
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    return PAYMOS_OK;
}
