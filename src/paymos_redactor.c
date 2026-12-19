/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Strictly linear O(N) fail-closed secret redactor (zero regex).
 *
 * Security guarantees:
 * - Defeats Pass-0 prefix blinding by building raw + up to 6 bounded shadow decode
 *   views on unmodified input (percent %XX, JSON \uXXXX + surrogate pairs, braced
 *   \u{000...HEX} with unbounded leading zeros, \UXXXXXXXX, \xXX, \/, \", \',
 *   control escapes, double-escaped backslashes), collecting ALL sensitive spans
 *   across every view before emitting "[REDACTED]" in a single pass.
 * - Handles adjacent/mixed repeated auth schemes (HMAC-SHA256, Bearer, Basic, Token),
 *   colon-separated HMAC-SHA256:pk:sig, quoted credentials ("...", '...', \"...\",
 *   \'...\') without quote-blinding on rejected quoted runs, Base64 =/== in JSON,
 *   watermark-cached O(N) scaling on adversarial Basic+ / Basic+foo!+ / Basic+realm=
 *   inputs, O(1) RFC 9110 CHALLENGE_PARAM_NAMES preservation (Basic realm="Paymos"),
 *   prose safety (Basic authentication, Token expired, Bearer AUTHENTICATION failed),
 *   literal %XX inside printable-ASCII secrets, underscore-preceded secrets &
 *   webhook_v1=<64-hex>, truncated/quoted v1=, and fail-closed post-check.
 */

#include "paymos_internal.h"

#include <stdlib.h>
#include <string.h>

#define REDACTOR_MIN_EXPLICIT_SECRET_LEN 6U
#define REDACTOR_MAX_CHALLENGE_PARAM_LEN 17U /* strlen("error_description") */

/* -------------------------------------------------------------------------
 * Span & Mapped View Types
 * ------------------------------------------------------------------------- */

typedef struct {
    size_t start;
    size_t end;
} red_span_t;

typedef struct {
    red_span_t *items;
    size_t count;
    size_t cap;
} red_span_list_t;

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t *starts;
    size_t *ends;
} mapped_view_t;

typedef struct {
    mapped_view_t views[PAYMOS_MAX_DECODE_PASSES + 1U];
    size_t count;
    int exceeded;
} mapped_views_t;

static void span_list_init(red_span_list_t *sl)
{
    sl->items = NULL;
    sl->count = 0U;
    sl->cap = 0U;
}

static void span_list_free(red_span_list_t *sl)
{
    paymos_free_internal(sl->items);
    sl->items = NULL;
    sl->count = 0U;
    sl->cap = 0U;
}

static int span_list_push(red_span_list_t *sl, size_t start, size_t end)
{
    if (end <= start) {
        return 1;
    }
    if (sl->count >= sl->cap) {
        size_t new_cap;
        red_span_t *next;
        if (sl->cap == 0U) {
            new_cap = 16U;
        } else {
            if (sl->cap > (SIZE_MAX / sizeof(red_span_t)) / 2U) {
                return 0;
            }
            new_cap = sl->cap * 2U;
        }
        next = (red_span_t *)paymos_realloc_internal(sl->items, new_cap * sizeof(red_span_t));
        if (next == NULL) {
            return 0;
        }
        sl->items = next;
        sl->cap = new_cap;
    }
    sl->items[sl->count].start = start;
    sl->items[sl->count].end = end;
    sl->count++;
    return 1;
}

static void mapped_view_free(mapped_view_t *v)
{
    if (v->data != NULL && v->cap > 0U) {
        paymos_secure_zero(v->data, v->cap);
    }
    paymos_free_internal(v->data);
    paymos_free_internal(v->starts);
    paymos_free_internal(v->ends);
    v->data = NULL;
    v->starts = NULL;
    v->ends = NULL;
    v->len = 0U;
    v->cap = 0U;
}

static void paymos_sbuf_secure_free(paymos_sbuf_t *sb)
{
    if (sb != NULL && sb->data != NULL && sb->cap > 0U) {
        paymos_secure_zero(sb->data, sb->cap);
    }
    paymos_sbuf_free(sb);
}

static void mapped_views_free(mapped_views_t *mv)
{
    size_t i;
    for (i = 0U; i < mv->count; ++i) {
        mapped_view_free(&mv->views[i]);
    }
    mv->count = 0U;
    mv->exceeded = 0;
}

static int mapped_view_reserve(mapped_view_t *v, size_t extra)
{
    size_t max_elems = SIZE_MAX / sizeof(size_t);
    size_t need;
    size_t new_cap;
    char *nd;
    size_t *ns;
    size_t *ne;

    if (v->len >= max_elems || extra > (max_elems - 1U) - v->len) {
        return 0;
    }
    need = v->len + extra + 1U;
    if (need > max_elems) {
        return 0;
    }
    if (need <= v->cap) {
        return 1;
    }
    new_cap = (v->cap == 0U) ? 64U : v->cap;
    while (new_cap < need) {
        if (new_cap > max_elems / 2U) {
            new_cap = need;
            break;
        }
        new_cap *= 2U;
    }
    nd = (char *)paymos_realloc_internal(v->data, new_cap);
    if (nd == NULL) {
        return 0;
    }
    v->data = nd;
    ns = (size_t *)paymos_realloc_internal(v->starts, new_cap * sizeof(size_t));
    if (ns == NULL) {
        return 0;
    }
    v->starts = ns;
    ne = (size_t *)paymos_realloc_internal(v->ends, new_cap * sizeof(size_t));
    if (ne == NULL) {
        return 0;
    }
    v->ends = ne;
    v->cap = new_cap;
    return 1;
}

static int mapped_view_push_byte(mapped_view_t *v, uint8_t b, size_t orig_s, size_t orig_e)
{
    if (!mapped_view_reserve(v, 1U)) {
        return 0;
    }
    v->data[v->len] = (char)b;
    v->starts[v->len] = orig_s;
    v->ends[v->len] = orig_e;
    v->len++;
    v->data[v->len] = '\0';
    return 1;
}

static int mapped_view_push_cp_utf8(mapped_view_t *v, uint32_t cp, size_t orig_s, size_t orig_e)
{
    if (cp > 0x10FFFFUL || (cp >= 0xD800UL && cp <= 0xDFFFUL)) {
        cp = 0xFFFDUL;
    }
    if (cp < 0x80UL) {
        return mapped_view_push_byte(v, (uint8_t)cp, orig_s, orig_e);
    }
    if (cp < 0x800UL) {
        return mapped_view_push_byte(v, (uint8_t)(0xC0UL | (cp >> 6U)), orig_s, orig_e) &&
               mapped_view_push_byte(v, (uint8_t)(0x80UL | (cp & 0x3FUL)), orig_s, orig_e);
    }
    if (cp < 0x10000UL) {
        return mapped_view_push_byte(v, (uint8_t)(0xE0UL | (cp >> 12U)), orig_s, orig_e) &&
               mapped_view_push_byte(v, (uint8_t)(0x80UL | ((cp >> 6U) & 0x3FUL)), orig_s, orig_e) &&
               mapped_view_push_byte(v, (uint8_t)(0x80UL | (cp & 0x3FUL)), orig_s, orig_e);
    }
    return mapped_view_push_byte(v, (uint8_t)(0xF0UL | (cp >> 18U)), orig_s, orig_e) &&
           mapped_view_push_byte(v, (uint8_t)(0x80UL | ((cp >> 12U) & 0x3FUL)), orig_s, orig_e) &&
           mapped_view_push_byte(v, (uint8_t)(0x80UL | ((cp >> 6U) & 0x3FUL)), orig_s, orig_e) &&
           mapped_view_push_byte(v, (uint8_t)(0x80UL | (cp & 0x3FUL)), orig_s, orig_e);
}

/* -------------------------------------------------------------------------
 * Multi-Pass Shadow Decoder (Exact Original-Offset Span Tracking)
 * ------------------------------------------------------------------------- */

static int is_valid_percent_at(const char *s, size_t len, size_t i)
{
    return (i + 2U < len &&
            s[i] == '%' &&
            paymos_hex_nibble((uint8_t)s[i + 1U]) >= 0 &&
            paymos_hex_nibble((uint8_t)s[i + 2U]) >= 0);
}

static int parse_n_hex(const char *s, size_t len, size_t start, size_t count, uint32_t *out_val)
{
    uint32_t acc = 0U;
    size_t k;
    if (start > len || len - start < count) {
        return 0;
    }
    for (k = 0U; k < count; ++k) {
        int nib = paymos_hex_nibble((uint8_t)s[start + k]);
        if (nib < 0) {
            return 0;
        }
        acc = (acc << 4U) | (uint32_t)nib;
    }
    if (out_val != NULL) {
        *out_val = acc;
    }
    return 1;
}

/* Parse braced {000...HEX} with UNBOUNDED leading zeros and <= 6 significant hex digits <= 0x10FFFF. */
static int parse_braced_unicode(const char *s, size_t len, size_t brace_idx,
                                size_t *out_close_brace, uint32_t *out_cp)
{
    size_t p;
    int saw_zero = 0;
    size_t sig_digits = 0U;
    uint32_t cp = 0U;

    if (brace_idx >= len || s[brace_idx] != '{') {
        return 0;
    }
    p = brace_idx + 1U;
    while (p < len && s[p] == '0') {
        saw_zero = 1;
        p++;
    }
    while (p < len && sig_digits < 6U) {
        int nib = paymos_hex_nibble((uint8_t)s[p]);
        if (nib < 0) {
            break;
        }
        cp = (cp << 4U) | (uint32_t)nib;
        sig_digits++;
        p++;
    }
    if ((!saw_zero && sig_digits == 0U) || p >= len || s[p] != '}') {
        return 0;
    }
    if (cp > 0x10FFFFUL) {
        return 0;
    }
    if (out_close_brace != NULL) {
        *out_close_brace = p;
    }
    if (out_cp != NULL) {
        *out_cp = cp;
    }
    return 1;
}

static int json_ctrl_escape(char c, uint8_t *out_byte)
{
    switch (c) {
        case 'n': *out_byte = (uint8_t)'\n'; return 1;
        case 'r': *out_byte = (uint8_t)'\r'; return 1;
        case 't': *out_byte = (uint8_t)'\t'; return 1;
        case 'b': *out_byte = (uint8_t)'\b'; return 1;
        case 'f': *out_byte = (uint8_t)'\f'; return 1;
        default:  return 0;
    }
}

static int is_double_escape_target(const char *s, size_t len, size_t idx_after_double_bs)
{
    char n2;
    if (idx_after_double_bs >= len) {
        return 0;
    }
    n2 = s[idx_after_double_bs];
    if (n2 == '/' || n2 == '"' || n2 == '\'' ||
        n2 == 'n' || n2 == 'r' || n2 == 't' || n2 == 'b' || n2 == 'f') {
        return 1;
    }
    if ((n2 == 'x' || n2 == 'X') && parse_n_hex(s, len, idx_after_double_bs + 1U, 2U, NULL)) {
        return 1;
    }
    if ((n2 == 'u' || n2 == 'U') &&
        (parse_n_hex(s, len, idx_after_double_bs + 1U, 4U, NULL) ||
         parse_braced_unicode(s, len, idx_after_double_bs + 1U, NULL, NULL))) {
        return 1;
    }
    if (n2 == 'U' && parse_n_hex(s, len, idx_after_double_bs + 1U, 8U, NULL)) {
        return 1;
    }
    return 0;
}

static int has_decodable_escape(const char *s, size_t len)
{
    size_t i;
    for (i = 0U; i < len; ++i) {
        char ch = s[i];
        if (ch == '%' && is_valid_percent_at(s, len, i)) {
            return 1;
        }
        if (ch == '\\' && i + 1U < len) {
            char nxt = s[i + 1U];
            uint8_t ctrl = 0U;
            if (nxt == '/' || nxt == '"' || nxt == '\'' || json_ctrl_escape(nxt, &ctrl)) {
                return 1;
            }
            if ((nxt == 'x' || nxt == 'X') && parse_n_hex(s, len, i + 2U, 2U, NULL)) {
                return 1;
            }
            if ((nxt == 'u' || nxt == 'U') &&
                (parse_n_hex(s, len, i + 2U, 4U, NULL) ||
                 parse_braced_unicode(s, len, i + 2U, NULL, NULL))) {
                return 1;
            }
            if (nxt == 'U' && parse_n_hex(s, len, i + 2U, 8U, NULL)) {
                return 1;
            }
            if (nxt == '\\' && is_double_escape_target(s, len, i + 2U)) {
                return 1;
            }
        }
    }
    return 0;
}

static int decode_one_mapped_pass(const mapped_view_t *cur, mapped_view_t *out, int *out_changed)
{
    const char *s = cur->data;
    size_t len = cur->len;
    size_t i = 0U;
    int changed = 0;

    memset(out, 0, sizeof(*out));
    if (!mapped_view_reserve(out, len)) {
        return 0;
    }
    out->data[0] = '\0';

    while (i < len) {
        char ch = s[i];

        /* 1. Double-escaped JSON / hex / Unicode / slash / quote / control escape */
        if (ch == '\\' && i + 2U < len && s[i + 1U] == '\\' &&
            is_double_escape_target(s, len, i + 2U)) {
            if (!mapped_view_push_byte(out, (uint8_t)'\\', cur->starts[i], cur->ends[i + 1U])) {
                mapped_view_free(out);
                return 0;
            }
            changed = 1;
            i += 2U;
            continue;
        }

        /* 2. Braced Unicode escape \u{000...HEX} or \U{000...HEX} */
        if (ch == '\\' && i + 1U < len && (s[i + 1U] == 'u' || s[i + 1U] == 'U')) {
            size_t close_brace = 0U;
            uint32_t cp = 0U;
            if (parse_braced_unicode(s, len, i + 2U, &close_brace, &cp)) {
                if (!mapped_view_push_cp_utf8(out, cp, cur->starts[i], cur->ends[close_brace])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i = close_brace + 1U;
                continue;
            }
        }

        /* 3. 8-hex \UXXXXXXXX */
        if (ch == '\\' && i + 1U < len && s[i + 1U] == 'U') {
            uint32_t cp32 = 0U;
            if (parse_n_hex(s, len, i + 2U, 8U, &cp32)) {
                if (!mapped_view_push_cp_utf8(out, cp32, cur->starts[i], cur->ends[i + 9U])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i += 10U;
                continue;
            }
        }

        /* 4. 4-hex \uXXXX / \UXXXX (with UTF-16 surrogate pair combining) */
        if (ch == '\\' && i + 1U < len && (s[i + 1U] == 'u' || s[i + 1U] == 'U')) {
            uint32_t cu = 0U;
            if (parse_n_hex(s, len, i + 2U, 4U, &cu)) {
                if (cu >= 0xD800UL && cu <= 0xDBFFUL &&
                    i + 11U < len && s[i + 6U] == '\\' &&
                    (s[i + 7U] == 'u' || s[i + 7U] == 'U')) {
                    uint32_t low = 0U;
                    if (parse_n_hex(s, len, i + 8U, 4U, &low) &&
                        low >= 0xDC00UL && low <= 0xDFFFUL) {
                        uint32_t combined = 0x10000UL + ((cu - 0xD800UL) << 10U) + (low - 0xDC00UL);
                        if (!mapped_view_push_cp_utf8(out, combined, cur->starts[i], cur->ends[i + 11U])) {
                            mapped_view_free(out);
                            return 0;
                        }
                        changed = 1;
                        i += 12U;
                        continue;
                    }
                }
                if (!mapped_view_push_cp_utf8(out, cu, cur->starts[i], cur->ends[i + 5U])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i += 6U;
                continue;
            }
        }

        /* 5. 2-hex \xXX / \Xxx */
        if (ch == '\\' && i + 1U < len && (s[i + 1U] == 'x' || s[i + 1U] == 'X')) {
            uint32_t bv = 0U;
            if (parse_n_hex(s, len, i + 2U, 2U, &bv)) {
                if (!mapped_view_push_cp_utf8(out, bv, cur->starts[i], cur->ends[i + 3U])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i += 4U;
                continue;
            }
        }

        /* 6. Single-character JSON escapes \/, \", \', \n, \r, \t, \b, \f */
        if (ch == '\\' && i + 1U < len) {
            char nxt = s[i + 1U];
            uint8_t ctrl = 0U;
            if (nxt == '/' || nxt == '"' || nxt == '\'') {
                if (!mapped_view_push_byte(out, (uint8_t)nxt, cur->starts[i], cur->ends[i + 1U])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i += 2U;
                continue;
            }
            if (json_ctrl_escape(nxt, &ctrl)) {
                if (!mapped_view_push_byte(out, ctrl, cur->starts[i], cur->ends[i + 1U])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i += 2U;
                continue;
            }
        }

        /* 7. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence) */
        if (ch == '%' && is_valid_percent_at(s, len, i)) {
            uint8_t bv = (uint8_t)((paymos_hex_nibble((uint8_t)s[i + 1U]) << 4) |
                                   paymos_hex_nibble((uint8_t)s[i + 2U]));
            if (bv < 0x80U) {
                if (!mapped_view_push_byte(out, bv, cur->starts[i], cur->ends[i + 2U])) {
                    mapped_view_free(out);
                    return 0;
                }
                changed = 1;
                i += 3U;
            } else {
                size_t run_start = i;
                paymos_sbuf_t raw_run;
                size_t rpos = 0U;
                size_t span_s = cur->starts[run_start];
                size_t span_e;

                paymos_sbuf_init(&raw_run);
                while (i < len && is_valid_percent_at(s, len, i)) {
                    uint8_t b = (uint8_t)((paymos_hex_nibble((uint8_t)s[i + 1U]) << 4) |
                                          paymos_hex_nibble((uint8_t)s[i + 2U]));
                    if (b < 0x80U) {
                        break;
                    }
                    if (!paymos_sbuf_push(&raw_run, (char)b)) {
                        paymos_sbuf_free(&raw_run);
                        mapped_view_free(out);
                        return 0;
                    }
                    i += 3U;
                }
                span_e = cur->ends[i - 1U];
                while (rpos < raw_run.len) {
                    uint32_t cp = 0U;
                    size_t slen = 0U;
                    if (paymos_decode_utf8((const uint8_t *)raw_run.data, raw_run.len, rpos, &cp, &slen)) {
                        if (!mapped_view_push_cp_utf8(out, cp, span_s, span_e)) {
                            paymos_sbuf_free(&raw_run);
                            mapped_view_free(out);
                            return 0;
                        }
                        rpos += slen;
                    } else {
                        if (!mapped_view_push_cp_utf8(out, 0xFFFDUL, span_s, span_e)) {
                            paymos_sbuf_free(&raw_run);
                            mapped_view_free(out);
                            return 0;
                        }
                        rpos++;
                    }
                }
                paymos_sbuf_free(&raw_run);
                changed = 1;
            }
            continue;
        }

        if (!mapped_view_push_byte(out, (uint8_t)ch, cur->starts[i], cur->ends[i])) {
            mapped_view_free(out);
            return 0;
        }
        i++;
    }

    *out_changed = changed;
    return 1;
}

static int build_mapped_views(const char *text, size_t len, mapped_views_t *mv)
{
    size_t i;
    size_t pass;
    int has_esc = 0;

    memset(mv, 0, sizeof(*mv));
    if (!mapped_view_reserve(&mv->views[0], len)) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        mv->views[0].data[i] = text[i];
        mv->views[0].starts[i] = i;
        mv->views[0].ends[i] = i + 1U;
        if (text[i] == '\\' || text[i] == '%') {
            has_esc = 1;
        }
    }
    mv->views[0].len = len;
    mv->views[0].data[len] = '\0';
    mv->count = 1U;

    if (!has_esc) {
        return 1;
    }

    for (pass = 0U; pass < PAYMOS_MAX_DECODE_PASSES; ++pass) {
        const mapped_view_t *cur = &mv->views[mv->count - 1U];
        mapped_view_t next;
        int changed = 0;

        if (!has_decodable_escape(cur->data, cur->len)) {
            return 1;
        }
        if (!decode_one_mapped_pass(cur, &next, &changed)) {
            mapped_views_free(mv);
            return 0;
        }
        if (!changed || (next.len == cur->len && memcmp(next.data, cur->data, cur->len) == 0)) {
            mapped_view_free(&next);
            return 1;
        }
        mv->views[mv->count++] = next;
    }

    /* Probe pass 7: fail closed if deeply nested escape evasion continues past 6 passes */
    {
        const mapped_view_t *cur = &mv->views[mv->count - 1U];
        if (has_decodable_escape(cur->data, cur->len)) {
            mapped_view_t probe;
            int changed = 0;
            if (!decode_one_mapped_pass(cur, &probe, &changed)) {
                mapped_views_free(mv);
                return 0;
            }
            if (changed && (probe.len != cur->len || memcmp(probe.data, cur->data, cur->len) != 0)) {
                mv->exceeded = 1;
            }
            mapped_view_free(&probe);
        }
    }

    return 1;
}

/* -------------------------------------------------------------------------
 * KMP O(N + M) Explicit Secret Expansion & Scanner
 * ------------------------------------------------------------------------- */

static int kmp_collect(const mapped_view_t *v, const char *needle, size_t nlen,
                       red_span_list_t *spans)
{
    size_t *lps;
    size_t i;
    size_t j;
    size_t lps_len;

    if (nlen == 0U || nlen > v->len) {
        return 1;
    }
    if (nlen > SIZE_MAX / sizeof(size_t)) {
        return 0;
    }
    lps = (size_t *)paymos_malloc_internal(nlen * sizeof(size_t));
    if (lps == NULL) {
        return 0;
    }
    lps[0] = 0U;
    lps_len = 0U;
    i = 1U;
    while (i < nlen) {
        if (needle[i] == needle[lps_len]) {
            lps_len++;
            lps[i] = lps_len;
            i++;
        } else if (lps_len != 0U) {
            lps_len = lps[lps_len - 1U];
        } else {
            lps[i] = 0U;
            i++;
        }
    }

    i = 0U;
    j = 0U;
    while (i < v->len) {
        if (v->data[i] == needle[j]) {
            i++;
            j++;
            if (j == nlen) {
                size_t match_start = i - nlen;
                if (!span_list_push(spans, v->starts[match_start], v->ends[i - 1U])) {
                    paymos_free_internal(lps);
                    return 0;
                }
                /* Advance via KMP prefix table to catch self-overlapping secrets (e.g. "abcabc" in "abcabcabc"). */
                j = lps[j - 1U];
            }
        } else if (j != 0U) {
            j = lps[j - 1U];
        } else {
            i++;
        }
    }

    paymos_free_internal(lps);
    return 1;
}

static int is_substr_of_redacted_ci(const char *s, size_t len)
{
    static const char k_red[] = "[redacted]";
    size_t rlen = 10U;
    size_t i;
    size_t k;

    if (len == 0U || len > rlen) {
        return 0;
    }
    for (i = 0U; i + len <= rlen; ++i) {
        int match = 1;
        for (k = 0U; k < len; ++k) {
            if (paymos_ascii_lower(s[k]) != k_red[i + k]) {
                match = 0;
                break;
            }
        }
        if (match) {
            return 1;
        }
    }
    return 0;
}

static int collect_explicit_secret_variants(const mapped_view_t *v,
                                            const char *secret, size_t slen,
                                            red_span_list_t *spans)
{
    size_t enc_len = 0U;
    char *enc = NULL;
    char *enc_low = NULL;
    size_t i;

    if (slen < REDACTOR_MIN_EXPLICIT_SECRET_LEN || is_substr_of_redacted_ci(secret, slen)) {
        return 1;
    }
    if (!kmp_collect(v, secret, slen, spans)) {
        return 0;
    }

    /* RFC 3986 percent-encoded upper & lower variants */
    if (paymos_rfc3986_encode(secret, slen, NULL, 0U, &enc_len) == PAYMOS_ERR_BUFFER_TOO_SMALL &&
        enc_len > 0U && enc_len != slen) {
        enc = (char *)paymos_malloc_internal(enc_len + 1U);
        if (enc == NULL) {
            return 0;
        }
        if (paymos_rfc3986_encode(secret, slen, enc, enc_len + 1U, &enc_len) == PAYMOS_OK) {
            if (!kmp_collect(v, enc, enc_len, spans)) {
                paymos_secure_zero(enc, enc_len);
                paymos_free_internal(enc);
                return 0;
            }
            enc_low = (char *)paymos_malloc_internal(enc_len + 1U);
            if (enc_low == NULL) {
                paymos_secure_zero(enc, enc_len);
                paymos_free_internal(enc);
                return 0;
            }
            memcpy(enc_low, enc, enc_len + 1U);
            /* Only lowercase the 2 hex digits immediately following '%'; preserve literal secret case. */
            for (i = 0U; i + 2U < enc_len; ++i) {
                if (enc_low[i] == '%') {
                    enc_low[i + 1U] = paymos_ascii_lower(enc_low[i + 1U]);
                    enc_low[i + 2U] = paymos_ascii_lower(enc_low[i + 2U]);
                    i += 2U;
                }
            }
            if (!kmp_collect(v, enc_low, enc_len, spans)) {
                paymos_secure_zero(enc_low, enc_len);
                paymos_free_internal(enc_low);
                paymos_secure_zero(enc, enc_len);
                paymos_free_internal(enc);
                return 0;
            }
            paymos_secure_zero(enc_low, enc_len);
            paymos_free_internal(enc_low);
        }
        paymos_secure_zero(enc, enc_len);
        paymos_free_internal(enc);
    }

    /* Slash-escaped variant (\/) */
    if (memchr(secret, '/', slen) != NULL) {
        paymos_sbuf_t sl;
        paymos_sbuf_init(&sl);
        for (i = 0U; i < slen; ++i) {
            if (secret[i] == '/') {
                if (!paymos_sbuf_append(&sl, "\\/", 2U)) {
                    if (sl.data != NULL) { paymos_secure_zero(sl.data, sl.len); }
                    paymos_sbuf_free(&sl);
                    return 0;
                }
            } else {
                if (!paymos_sbuf_push(&sl, secret[i])) {
                    if (sl.data != NULL) { paymos_secure_zero(sl.data, sl.len); }
                    paymos_sbuf_free(&sl);
                    return 0;
                }
            }
        }
        if (!kmp_collect(v, sl.data, sl.len, spans)) {
            if (sl.data != NULL) { paymos_secure_zero(sl.data, sl.len); }
            paymos_sbuf_free(&sl);
            return 0;
        }
        if (sl.data != NULL) {
            paymos_secure_zero(sl.data, sl.len);
        }
        paymos_sbuf_free(&sl);
    }

    return 1;
}

/* -------------------------------------------------------------------------
 * Scanner 1: Auth Schemes (HMAC-SHA256, Bearer, Basic, Token) in Strict O(N)
 * ------------------------------------------------------------------------- */

static int is_auth_token_delimiter(uint8_t c)
{
    switch (c) {
        case '"': case '\'': case '`': case '<': case '>':
        case ',': case ';':  case '(': case ')': case '[':
        case ']': case '{':  case '}': case '\\': case '&':
            return 1;
        default:
            return 0;
    }
}

static int is_auth_token_char(uint8_t c)
{
    if (c <= 0x20U || c >= 0x7FU) {
        return 0;
    }
    return !is_auth_token_delimiter(c);
}

static int is_auth_separator(uint8_t c)
{
    return paymos_is_ascii_space(c) || c == '+';
}

static int is_basic_token_char(uint8_t c)
{
    if (paymos_is_ascii_alnum(c)) {
        return 1;
    }
    switch (c) {
        case '+': case '/': case '=': case ':': case '-': case '_':
            return 1;
        default:
            return 0;
    }
}

static int is_redacted_placeholder_slice(const char *s, size_t len)
{
    if (len == 10U && memcmp(s, PAYMOS_REDACTED, 10U) == 0) {
        return 1;
    }
    if (len == 11U && memcmp(s, PAYMOS_REDACTED, 10U) == 0 && s[10] == '.') {
        return 1;
    }
    return 0;
}

static int is_auth_prose_word(const char *s, size_t len)
{
    static const char *const k_stopwords[] = {
        "authentication", "authorization", "basic", "bearer",
        "credentials", "credential", "token", "tokens",
        "header", "headers", "scheme", "signature",
        "signing", "secret", "verification", "digest",
        "validation", "setup", "mode", "access",
        "auth", "request", "payload", "mismatch",
        "missing", "invalid", "required", "failed",
        "error", "paymos", "expired", "revoked",
        "refreshed", "format", "type", "prefix",
        "length", "status"
    };
    int all_lower = 1;
    int all_upper = 1;
    int is_title = 1;
    size_t i;

    if (len == 0U || len > 16U) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        uint8_t c = (uint8_t)s[i];
        int is_up = (c >= 'A' && c <= 'Z');
        int is_lo = (c >= 'a' && c <= 'z');
        if (!is_up && !is_lo) {
            return 0;
        }
        if (!is_lo) {
            all_lower = 0;
        }
        if (!is_up) {
            all_upper = 0;
        }
        if (i == 0U) {
            if (!is_up) {
                is_title = 0;
            }
        } else {
            if (!is_lo) {
                is_title = 0;
            }
        }
    }
    if (!all_lower && !all_upper && !is_title) {
        return 0;
    }
    for (i = 0U; i < sizeof(k_stopwords) / sizeof(k_stopwords[0]); ++i) {
        if (paymos_equals_ci(s, len, k_stopwords[i])) {
            return 1;
        }
    }
    return 0;
}

static int looks_like_bearer_token(const char *s, size_t len)
{
    size_t i;
    if (len < 4U || is_redacted_placeholder_slice(s, len) || is_auth_prose_word(s, len)) {
        return 0;
    }
    if (len >= 6U) {
        return 1;
    }
    for (i = 0U; i < len; ++i) {
        if (!(s[i] >= 'a' && s[i] <= 'z')) {
            return 1;
        }
    }
    return 0;
}

/* Precondition: every byte in s[0..len-1] is already known to satisfy is_basic_token_char(). */
static int looks_like_basic_token_validated(const char *s, size_t len)
{
    int has_upper = 0;
    int has_lower = 0;
    int has_special = 0;
    size_t i;

    if (len < 4U || is_redacted_placeholder_slice(s, len) || is_auth_prose_word(s, len)) {
        return 0;
    }
    /* Guaranteed O(1) for len >= 8 since caller already proved all chars are basic-token chars! */
    if (len >= 8U) {
        return 1;
    }
    for (i = 0U; i < len; ++i) {
        uint8_t c = (uint8_t)s[i];
        if (c >= 'A' && c <= 'Z') {
            has_upper = 1;
        } else if (c >= 'a' && c <= 'z') {
            has_lower = 1;
        } else {
            has_special = 1;
        }
    }
    return (has_upper && has_lower) || has_special;
}

typedef enum {
    SCHEME_NONE = 0,
    SCHEME_BEARER = 1,
    SCHEME_BASIC = 2,
    SCHEME_TOKEN = 3,
    SCHEME_HMAC = 4
} auth_scheme_t;

static auth_scheme_t match_auth_scheme_at(const char *s, size_t len, size_t offset, size_t *out_slen)
{
    char c0 = s[offset];
    if (c0 == 'b' || c0 == 'B') {
        if (paymos_starts_with_ci(s, len, offset, "bearer")) {
            *out_slen = 6U;
            return SCHEME_BEARER;
        }
        if (paymos_starts_with_ci(s, len, offset, "basic")) {
            *out_slen = 5U;
            return SCHEME_BASIC;
        }
        return SCHEME_NONE;
    }
    if (c0 == 't' || c0 == 'T') {
        if (paymos_starts_with_ci(s, len, offset, "token")) {
            *out_slen = 5U;
            return SCHEME_TOKEN;
        }
        return SCHEME_NONE;
    }
    if (c0 == 'h' || c0 == 'H') {
        if (paymos_starts_with_ci(s, len, offset, "hmac-sha256")) {
            *out_slen = 11U;
            return SCHEME_HMAC;
        }
        return SCHEME_NONE;
    }
    return SCHEME_NONE;
}

static int is_adjacent_auth_scheme(const char *s, size_t len, size_t pos)
{
    size_t slen = 0U;
    auth_scheme_t sc = match_auth_scheme_at(s, len, pos, &slen);
    size_t after;
    uint8_t ch;

    if (sc == SCHEME_NONE) {
        return 0;
    }
    after = pos + slen;
    if (after >= len) {
        return 1;
    }
    ch = (uint8_t)s[after];
    return is_auth_separator(ch) || ch == ':' || !is_auth_token_char(ch);
}

/* Advance monotonic O(N) quote-parity state up to target_pos (only raw span-1 quotes toggle parity). */
static void advance_quote_state(const mapped_view_t *v, size_t target_pos,
                                size_t *pos, int *in_dquote, int *in_squote)
{
    const char *s = v->data;
    size_t len = v->len;
    size_t p = *pos;

    while (p < target_pos && p < len) {
        char c = s[p];
        if (c == '\n' || c == '\r') {
            *in_dquote = 0;
            *in_squote = 0;
            p++;
            continue;
        }
        if (c == '\\' && p + 1U < target_pos && p + 1U < len) {
            p += 2U;
            continue;
        }
        if ((v->ends[p] - v->starts[p]) == 1U) {
            if (c == '"' && !(*in_squote)) {
                *in_dquote = !(*in_dquote);
            } else if (c == '\'' && !(*in_dquote)) {
                int intra_word = (p > 0U &&
                                  paymos_is_ascii_alnum((uint8_t)s[p - 1U]) &&
                                  (p + 1U) < len &&
                                  paymos_is_ascii_alnum((uint8_t)s[p + 1U]));
                if (!intra_word) {
                    *in_squote = !(*in_squote);
                }
            }
        }
        p++;
    }
    *pos = p;
}

/* Zero-slice O(1) RFC 9110 auth challenge parameter allowlist without Base64 or JSON-boundary false skips. */
static int is_rfc9110_challenge_param_at(const mapped_view_t *v,
                                         size_t tok_start, size_t core_end,
                                         int in_dquote, int in_squote)
{
    static const char *const k_params[6] = {
        "realm", "charset", "error", "error_description", "error_uri", "scope"
    };
    const char *s = v->data;
    size_t len = v->len;
    size_t limit = tok_start + REDACTOR_MAX_CHALLENGE_PARAM_LEN + 1U;
    size_t eq_idx = SIZE_MAX;
    size_t k;
    int param_match = 0;

    if (limit > core_end) {
        limit = core_end;
    }
    for (k = tok_start; k < limit; ++k) {
        if (s[k] == '=') {
            eq_idx = k;
            break;
        }
    }
    if (eq_idx == SIZE_MAX || eq_idx <= tok_start) {
        return 0;
    }
    /* Base64 double padding '==' MUST be redacted, never skipped as challenge param */
    if (eq_idx + 1U < len && s[eq_idx + 1U] == '=') {
        return 0;
    }
    for (k = 0U; k < 6U; ++k) {
        if (paymos_equals_ci(s + tok_start, eq_idx - tok_start, k_params[k])) {
            param_match = 1;
            break;
        }
    }
    if (!param_match) {
        return 0;
    }

    /* Unquoted non-empty value after '=' (e.g. Basic realm=Paymos or Basic+realm=Basic+...) */
    if (eq_idx + 1U < core_end) {
        return 1;
    }

    /* Trailing '=' at core_end: ONLY skip if followed by a genuine quoted challenge value,
     * NEVER when s[core_end] closes an enclosing JSON/log string or reaches EOF! */
    if (core_end >= len) {
        return 0;
    }

    /* Escaped quote in raw JSON log: e.g. {"h":"Basic realm=\"Paymos\""} */
    if (s[core_end] == '\\' && core_end + 1U < len &&
        (s[core_end + 1U] == '"' || s[core_end + 1U] == '\'')) {
        char qc = s[core_end + 1U];
        size_t val_start = core_end + 2U;
        size_t scan_end = (len - val_start > 128U) ? (val_start + 128U) : len;
        size_t p;
        for (p = val_start; p < scan_end; ++p) {
            if (s[p] == '\r' || s[p] == '\n' || s[p] == qc || s[p] == '}') {
                return 0;
            }
            if (s[p] == '\\' && p + 1U < len && s[p + 1U] == qc) {
                return 1;
            }
        }
        return 0;
    }

    if (s[core_end] == '"' || s[core_end] == '\'') {
        char qc = s[core_end];
        size_t q_span = v->ends[core_end] - v->starts[core_end];
        size_t val_start = core_end + 1U;
        size_t scan_end;
        size_t p;

        /* If this raw quote closes an enclosing string (e.g. {"Authorization":"Basic realm="},
         * header="Basic scope=" next), it is NOT a challenge param value -> REDACT! */
        if (q_span == 1U && ((qc == '"' && in_dquote) || (qc == '\'' && in_squote))) {
            return 0;
        }
        if (val_start >= len) {
            return 0;
        }
        if (s[val_start] == ',' || s[val_start] == '}' || s[val_start] == ']') {
            return 0;
        }
        scan_end = (len - val_start > 128U) ? (val_start + 128U) : len;
        for (p = val_start; p < scan_end; ++p) {
            if (s[p] == '\r' || s[p] == '\n' || s[p] == '{' || s[p] == '}') {
                return 0;
            }
            if (q_span == 1U && s[p] == '\\' && p + 1U < scan_end) {
                p++;
                continue;
            }
            if (s[p] == qc) {
                size_t close_span = v->ends[p] - v->starts[p];
                if ((q_span == 1U && close_span == 1U) || (q_span >= 2U && close_span >= 2U)) {
                    return 1;
                }
            }
        }
        return 0;
    }

    return 0;
}

static int collect_auth_scheme_spans(const mapped_view_t *v, red_span_list_t *spans)
{
    const char *s = v->data;
    size_t len = v->len;
    size_t i = 0U;

    /* Monotonic O(N) quote-parity tracker for enclosing JSON/log string detection */
    size_t q_scan_pos = 0U;
    int in_dquote = 0;
    int in_squote = 0;

    /* Watermark cache over maximal contiguous token runs guarantees strict O(N) even on
     * adversarial ("Basic+foo!+" * 5000) + '="' and ("Basic+realm=" * 8000). */
    size_t cached_run_start = SIZE_MAX;
    size_t cached_run_end = 0U;
    size_t cached_core_end = 0U;
    int cached_basic_state = 0; /* 0 = unknown, 1 = none bad, 2 = found bad */
    size_t cached_basic_last_bad = 0U;
    size_t cached_basic_checked_from = 0U;

    while (i < len) {
        char c0 = s[i];
        size_t slen = 0U;
        auth_scheme_t scheme;
        size_t ws_start;
        size_t ws_end;
        int had_colon = 0;
        int quoted = 0;
        int escaped_quote = 0;
        char quote_char = '\0';
        size_t tok_start;
        size_t tok_end;
        size_t core_end;
        int should_redact = 0;

        if (!(c0 == 'h' || c0 == 'H' || c0 == 'b' || c0 == 'B' || c0 == 't' || c0 == 'T')) {
            i++;
            continue;
        }
        if (i > 0U && (paymos_is_ascii_alnum((uint8_t)s[i - 1U]) || s[i - 1U] == '_')) {
            i++;
            continue;
        }

        scheme = match_auth_scheme_at(s, len, i, &slen);
        if (scheme == SCHEME_NONE) {
            i++;
            continue;
        }

        ws_start = i + slen;
        ws_end = ws_start;
        while (ws_end < len &&
               (is_auth_separator((uint8_t)s[ws_end]) || s[ws_end] == ':')) {
            if (s[ws_end] == ':') {
                had_colon = 1;
            }
            ws_end++;
        }

        if (ws_end == ws_start || ws_end >= len) {
            i = (ws_end > i + 1U) ? ws_end : (i + 1U);
            continue;
        }

        if (s[ws_end] == '"' || s[ws_end] == '\'') {
            quoted = 1;
            quote_char = s[ws_end];
            tok_start = ws_end + 1U;
        } else if (s[ws_end] == '\\' && ws_end + 1U < len &&
                   (s[ws_end + 1U] == '"' || s[ws_end + 1U] == '\'')) {
            quoted = 1;
            escaped_quote = 1;
            quote_char = s[ws_end + 1U];
            tok_start = ws_end + 2U;
        } else {
            tok_start = ws_end;
        }

        if (tok_start >= len) {
            i = (ws_end > i + 1U) ? ws_end : (i + 1U);
            continue;
        }

        if (is_adjacent_auth_scheme(s, len, tok_start)) {
            i = tok_start;
            continue;
        }

        if (cached_run_start != SIZE_MAX && tok_start >= cached_run_start && tok_start < cached_run_end) {
            tok_end = cached_run_end;
            core_end = cached_core_end;
        } else {
            tok_end = tok_start;
            while (tok_end < len) {
                if (len - tok_end >= 10U && memcmp(s + tok_end, PAYMOS_REDACTED, 10U) == 0) {
                    tok_end += 10U;
                } else if (is_auth_token_char((uint8_t)s[tok_end])) {
                    tok_end++;
                } else if (s[tok_end] == '\\' && tok_end + 1U < len && s[tok_end + 1U] == '/') {
                    tok_end += 2U;
                } else {
                    break;
                }
            }

            /* Strip trailing sentence periods / ellipsis (".", "..", "...") against original tok_end */
            core_end = tok_end;
            if (tok_end == len || paymos_is_ascii_space((uint8_t)s[tok_end])) {
                while (core_end > tok_start && s[core_end - 1U] == '.') {
                    core_end--;
                }
            }

            cached_run_start = tok_start;
            cached_run_end = tok_end;
            cached_core_end = core_end;
            cached_basic_state = 0;
            cached_basic_last_bad = 0U;
            cached_basic_checked_from = core_end;
        }

        if (core_end > tok_start) {
            size_t tlen = core_end - tok_start;

            advance_quote_state(v, i, &q_scan_pos, &in_dquote, &in_squote);
            if (!quoted && !had_colon &&
                is_rfc9110_challenge_param_at(v, tok_start, core_end, in_dquote, in_squote)) {
                i = (ws_end > i + 1U) ? ws_end : (i + 1U);
                continue;
            }

            if (scheme == SCHEME_BASIC) {
                if (cached_basic_state == 0) {
                    size_t idx = core_end;
                    int found = 0;
                    while (idx > tok_start) {
                        idx--;
                        if (!is_basic_token_char((uint8_t)s[idx])) {
                            cached_basic_state = 2;
                            cached_basic_last_bad = idx;
                            cached_basic_checked_from = idx;
                            found = 1;
                            break;
                        }
                    }
                    if (!found) {
                        cached_basic_state = 1;
                        cached_basic_checked_from = tok_start;
                    }
                } else if (cached_basic_state == 1 && tok_start < cached_basic_checked_from) {
                    size_t idx = cached_basic_checked_from;
                    while (idx > tok_start) {
                        idx--;
                        if (!is_basic_token_char((uint8_t)s[idx])) {
                            cached_basic_state = 2;
                            cached_basic_last_bad = idx;
                            break;
                        }
                    }
                    cached_basic_checked_from = tok_start;
                }

                if (cached_basic_state == 2 && cached_basic_last_bad >= tok_start) {
                    /* Defeat quote-blinding: on rejected quoted Basic run, resume at tok_start! */
                    i = quoted ? tok_start : ((ws_end > i + 1U) ? ws_end : (i + 1U));
                    continue;
                }

                should_redact = looks_like_basic_token_validated(s + tok_start, tlen);
            } else if (scheme == SCHEME_HMAC) {
                int has_colon = (memchr(s + tok_start, ':', tlen) != NULL);
                should_redact = (!is_redacted_placeholder_slice(s + tok_start, tlen) &&
                                 !is_auth_prose_word(s + tok_start, tlen) &&
                                 (has_colon || tlen >= 6U));
            } else {
                should_redact = looks_like_bearer_token(s + tok_start, tlen);
            }

            if (should_redact) {
                if (!span_list_push(spans, v->starts[tok_start], v->ends[core_end - 1U])) {
                    return 0;
                }
                if (quoted && escaped_quote && tok_end + 1U < len &&
                    s[tok_end] == '\\' && s[tok_end + 1U] == quote_char) {
                    i = tok_end + 2U;
                } else if (quoted && !escaped_quote && tok_end < len && s[tok_end] == quote_char) {
                    i = tok_end + 1U;
                } else {
                    i = tok_end;
                }
                continue;
            }
        }

        i = quoted ? tok_start : ((ws_end > i + 1U) ? ws_end : (i + 1U));
    }

    return 1;
}

/* -------------------------------------------------------------------------
 * Scanner 2: Webhook v1=<16+ hex> (including underscore_v1=, quoted, truncated)
 * ------------------------------------------------------------------------- */

static int collect_v1_hex_spans(const mapped_view_t *v, red_span_list_t *spans)
{
    const char *s = v->data;
    size_t len = v->len;
    size_t i = 0U;

    if (len < 19U) {
        return 1;
    }

    while (i + 3U <= len) {
        size_t p;
        int quoted = 0;
        int escaped_quote = 0;
        char qchar = '\0';
        size_t hex_start;
        size_t hex_len;
        int right_ok;

        if (!((s[i] == 'v' || s[i] == 'V') && s[i + 1U] == '1')) {
            i++;
            continue;
        }
        /* Allow non-alnum before v1 (including '_' as in webhook_v1=<64-hex>) */
        if (i > 0U && paymos_is_ascii_alnum((uint8_t)s[i - 1U])) {
            i++;
            continue;
        }

        p = i + 2U;
        while (p < len && paymos_is_ascii_space((uint8_t)s[p])) {
            p++;
        }
        if (p >= len || s[p] != '=') {
            i += 2U;
            continue;
        }
        p++;
        while (p < len && paymos_is_ascii_space((uint8_t)s[p])) {
            p++;
        }

        if (p < len && (s[p] == '"' || s[p] == '\'')) {
            quoted = 1;
            qchar = s[p];
            p++;
        } else if (p + 1U < len && s[p] == '\\' && (s[p + 1U] == '"' || s[p + 1U] == '\'')) {
            quoted = 1;
            escaped_quote = 1;
            qchar = s[p + 1U];
            p += 2U;
        }

        hex_start = p;
        while (p < len && paymos_hex_nibble((uint8_t)s[p]) >= 0) {
            p++;
        }
        hex_len = p - hex_start;
        right_ok = (p == len) || !paymos_is_ascii_alnum((uint8_t)s[p]);

        /* Always redact full 64+ hex digests even when concatenated with trailing alnum (e.g. v1=<64-hex>z);
         * accept truncated/mismatched closing quotes too. */
        if (hex_len >= 64U || (hex_len >= 16U && right_ok)) {
            if (!span_list_push(spans, v->starts[hex_start], v->ends[p - 1U])) {
                return 0;
            }
            if (quoted && escaped_quote && p + 1U < len && s[p] == '\\' && s[p + 1U] == qchar) {
                i = p + 2U;
            } else if (quoted && !escaped_quote && p < len && s[p] == qchar) {
                i = p + 1U;
            } else {
                i = p;
            }
        } else {
            i = quoted ? hex_start : ((p > i + 2U) ? p : (i + 2U));
        }
    }

    return 1;
}

/* -------------------------------------------------------------------------
 * Scanner 3: Paymos Prefixed Credentials (incl. underscore-preceded & %XX)
 * ------------------------------------------------------------------------- */

static int is_cred_delimiter(uint8_t c)
{
    return is_auth_token_delimiter(c);
}

static int is_cred_body_char(uint8_t c)
{
    if (c <= 0x20U || c >= 0x7FU) {
        return 0;
    }
    return !is_cred_delimiter(c);
}

static size_t match_cred_prefix_len(const char *s, size_t len, size_t offset)
{
    char c0 = s[offset];
    if (c0 == 'p' || c0 == 'P') {
        if (paymos_starts_with_ci(s, len, offset, "pk_live_") ||
            paymos_starts_with_ci(s, len, offset, "pk_test_")) {
            return 8U;
        }
    } else if (c0 == 'r' || c0 == 'R') {
        if (paymos_starts_with_ci(s, len, offset, "rk_live_") ||
            paymos_starts_with_ci(s, len, offset, "rk_test_") ||
            paymos_starts_with_ci(s, len, offset, "rs_live_") ||
            paymos_starts_with_ci(s, len, offset, "rs_test_")) {
            return 8U;
        }
    } else if (c0 == 's' || c0 == 'S') {
        if (paymos_starts_with_ci(s, len, offset, "sk_live_") ||
            paymos_starts_with_ci(s, len, offset, "sk_test_")) {
            return 8U;
        }
    } else if (c0 == 'w' || c0 == 'W') {
        if (paymos_starts_with_ci(s, len, offset, "whsec_")) {
            return 6U;
        }
        if (paymos_starts_with_ci(s, len, offset, "wgt_")) {
            return 4U;
        }
    }
    return 0U;
}

static int collect_credential_prefix_spans(const mapped_view_t *v, red_span_list_t *spans)
{
    const char *s = v->data;
    size_t len = v->len;
    size_t i = 0U;

    if (len < 5U) {
        return 1;
    }

    while (i < len) {
        size_t plen;
        size_t body_start;
        size_t body_end;
        size_t core_end;
        size_t stars_start;

        if (i > 0U && paymos_is_ascii_alnum((uint8_t)s[i - 1U])) {
            i++;
            continue;
        }
        plen = match_cred_prefix_len(s, len, i);
        if (plen == 0U) {
            i++;
            continue;
        }

        body_start = i + plen;
        body_end = body_start;
        while (body_end < len) {
            uint8_t ch = (uint8_t)s[body_end];
            if (ch == '%') {
                if (is_valid_percent_at(s, len, body_end)) {
                    uint8_t dec = (uint8_t)((paymos_hex_nibble((uint8_t)s[body_end + 1U]) << 4) |
                                            paymos_hex_nibble((uint8_t)s[body_end + 2U]));
                    if (dec <= 0x20U || dec == 0x7FU || (dec < 0x80U && is_cred_delimiter(dec))) {
                        break;
                    }
                    body_end += 3U;
                    continue;
                }
                body_end++;
            } else if (is_cred_body_char(ch)) {
                body_end++;
            } else if (ch == '\\' && body_end + 1U < len && s[body_end + 1U] == '/') {
                body_end += 2U;
            } else {
                break;
            }
        }

        core_end = body_end;
        if (core_end > body_start && s[core_end - 1U] == '.' &&
            (core_end == len || paymos_is_ascii_space((uint8_t)s[core_end]))) {
            core_end--;
        }

        /* Preserve already-masked placeholders like pk_test_**** */
        stars_start = core_end;
        while (stars_start > body_start && s[stars_start - 1U] == '*') {
            stars_start--;
        }
        if (stars_start == body_start) {
            i = (body_end > body_start) ? body_end : body_start;
            continue;
        }

        if (!span_list_push(spans, v->starts[i], v->ends[core_end - 1U])) {
            return 0;
        }
        i = body_end;
    }

    return 1;
}

static int collect_all_spans_across_views(const mapped_views_t *mv,
                                          const char *const *extra_secrets,
                                          size_t extra_secret_count,
                                          red_span_list_t *spans)
{
    size_t vi;
    size_t si;

    for (vi = 0U; vi < mv->count; ++vi) {
        const mapped_view_t *v = &mv->views[vi];
        for (si = 0U; si < extra_secret_count; ++si) {
            if (extra_secrets[si] != NULL) {
                size_t slen = strlen(extra_secrets[si]);
                if (!collect_explicit_secret_variants(v, extra_secrets[si], slen, spans)) {
                    return 0;
                }
            }
        }
        if (!collect_auth_scheme_spans(v, spans) ||
            !collect_v1_hex_spans(v, spans) ||
            !collect_credential_prefix_spans(v, spans)) {
            return 0;
        }
    }
    return 1;
}

/* -------------------------------------------------------------------------
 * Span Merging, Single-Pass Replacement & Fail-Closed Post-Check
 * ------------------------------------------------------------------------- */

static int cmp_spans(const void *pa, const void *pb)
{
    const red_span_t *a = (const red_span_t *)pa;
    const red_span_t *b = (const red_span_t *)pb;
    if (a->start != b->start) {
        return (a->start < b->start) ? -1 : 1;
    }
    if (a->end != b->end) {
        return (a->end < b->end) ? -1 : 1;
    }
    return 0;
}

static int apply_spans(const char *input, size_t input_len,
                       red_span_list_t *spans, paymos_sbuf_t *out)
{
    size_t i;
    size_t merged_count = 0U;
    size_t cursor = 0U;

    paymos_sbuf_init(out);
    if (spans->count == 0U) {
        return paymos_sbuf_append(out, input, input_len);
    }

    /* Clamp and align to UTF-8 codepoint boundaries (bounded to <= 3 continuation bytes to guarantee O(N)) */
    for (i = 0U; i < spans->count; ++i) {
        size_t s = spans->items[i].start;
        size_t e = spans->items[i].end;
        size_t steps = 0U;
        if (s > input_len) { s = input_len; }
        if (e > input_len) { e = input_len; }
        while (s > 0U && s < input_len && (((uint8_t)input[s]) & 0xC0U) == 0x80U && steps < 3U) {
            s--;
            steps++;
        }
        steps = 0U;
        while (e < input_len && (((uint8_t)input[e]) & 0xC0U) == 0x80U && steps < 3U) {
            e++;
            steps++;
        }
        spans->items[i].start = s;
        spans->items[i].end = e;
    }

    qsort(spans->items, spans->count, sizeof(red_span_t), cmp_spans);

    for (i = 0U; i < spans->count; ++i) {
        size_t s = spans->items[i].start;
        size_t e = spans->items[i].end;
        if (e <= s) {
            continue;
        }
        if (merged_count == 0U) {
            spans->items[0].start = s;
            spans->items[0].end = e;
            merged_count = 1U;
        } else if (s <= spans->items[merged_count - 1U].end) {
            if (e > spans->items[merged_count - 1U].end) {
                spans->items[merged_count - 1U].end = e;
            }
        } else {
            spans->items[merged_count].start = s;
            spans->items[merged_count].end = e;
            merged_count++;
        }
    }

    for (i = 0U; i < merged_count; ++i) {
        size_t s = spans->items[i].start;
        size_t e = spans->items[i].end;
        if (s > cursor) {
            if (!paymos_sbuf_append(out, input + cursor, s - cursor)) {
                paymos_sbuf_secure_free(out);
                return 0;
            }
        }
        if (!paymos_sbuf_append(out, PAYMOS_REDACTED, 10U)) {
            paymos_sbuf_secure_free(out);
            return 0;
        }
        cursor = e;
    }
    if (cursor < input_len) {
        if (!paymos_sbuf_append(out, input + cursor, input_len - cursor)) {
            paymos_sbuf_secure_free(out);
            return 0;
        }
    }
    return 1;
}

static int secret_altered_by_scrub(const char *s)
{
    size_t len;
    size_t i = 0U;

    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    len = strlen(s);
    if (s[0] == ' ' || s[len - 1U] == ' ') {
        return 1;
    }
    while (i < len) {
        uint8_t b = (uint8_t)s[i];
        if (b <= 0x1FU || b == 0x7FU) {
            return 1;
        }
        if (b <= 0x7FU) {
            i++;
            continue;
        }
        {
            uint32_t cp = 0U;
            size_t seq_len = 0U;
            if (!paymos_decode_utf8((const uint8_t *)s, len, i, &cp, &seq_len)) {
                return 1;
            }
            if ((cp >= 0x80UL && cp <= 0x9FUL) || cp == 0x2028UL || cp == 0x2029UL) {
                return 1;
            }
            i += seq_len;
        }
    }
    return 0;
}

/* Pre-scrub pass collecting ONLY explicit-secret spans for caller secrets that scrub would alter.
 * Intentionally skips auth-scheme, v1-hex, and credential-prefix scanners so mid-token ANSI/C0
 * splices reassemble intact during scrub and are fully redacted in the post-scrub full pass. */
static paymos_status_t redact_ctrl_explicit_only(const char *input, size_t input_len,
                                                 const char *const *extra_secrets,
                                                 size_t extra_secret_count,
                                                 paymos_sbuf_t *result_buf)
{
    mapped_views_t mv;
    red_span_list_t spans;
    size_t vi;
    size_t si;

    paymos_sbuf_init(result_buf);
    if (input == NULL || input_len == 0U) {
        if (!paymos_sbuf_append(result_buf, "", 0U)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }

    if (!build_mapped_views(input, input_len, &mv)) {
        return PAYMOS_ERR_ALLOC;
    }
    if (mv.exceeded) {
        mapped_views_free(&mv);
        if (!paymos_sbuf_append(result_buf, PAYMOS_REDACTED, 10U)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }

    span_list_init(&spans);
    for (vi = 0U; vi < mv.count; ++vi) {
        const mapped_view_t *v = &mv.views[vi];
        for (si = 0U; si < extra_secret_count; ++si) {
            if (extra_secrets[si] != NULL && secret_altered_by_scrub(extra_secrets[si])) {
                size_t slen = strlen(extra_secrets[si]);
                if (!collect_explicit_secret_variants(v, extra_secrets[si], slen, &spans)) {
                    span_list_free(&spans);
                    mapped_views_free(&mv);
                    return PAYMOS_ERR_ALLOC;
                }
            }
        }
    }
    mapped_views_free(&mv);

    if (spans.count == 0U) {
        span_list_free(&spans);
        if (!paymos_sbuf_append(result_buf, input, input_len)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }

    if (!apply_spans(input, input_len, &spans, result_buf)) {
        span_list_free(&spans);
        return PAYMOS_ERR_ALLOC;
    }
    span_list_free(&spans);
    return PAYMOS_OK;
}

static paymos_status_t redact_into_sbuf(const char *input, size_t input_len,
                                        const char *const *extra_secrets,
                                        size_t extra_secret_count,
                                        paymos_sbuf_t *result_buf)
{
    mapped_views_t mv;
    red_span_list_t spans;
    mapped_views_t check_mv;
    red_span_list_t check_spans;

    paymos_sbuf_init(result_buf);
    if (input == NULL || input_len == 0U) {
        if (!paymos_sbuf_append(result_buf, "", 0U)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }

    if (!build_mapped_views(input, input_len, &mv)) {
        return PAYMOS_ERR_ALLOC;
    }
    if (mv.exceeded) {
        mapped_views_free(&mv);
        if (!paymos_sbuf_append(result_buf, PAYMOS_REDACTED, 10U)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }

    span_list_init(&spans);
    if (!collect_all_spans_across_views(&mv, extra_secrets, extra_secret_count, &spans)) {
        span_list_free(&spans);
        mapped_views_free(&mv);
        return PAYMOS_ERR_ALLOC;
    }
    mapped_views_free(&mv);

    if (spans.count == 0U) {
        span_list_free(&spans);
        if (!paymos_sbuf_append(result_buf, input, input_len)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }

    if (!apply_spans(input, input_len, &spans, result_buf)) {
        span_list_free(&spans);
        return PAYMOS_ERR_ALLOC;
    }
    span_list_free(&spans);

    /* Fail-closed post-check across up to 6 shadow decode passes on emitted output */
    if (!build_mapped_views(result_buf->data, result_buf->len, &check_mv)) {
        paymos_sbuf_secure_free(result_buf);
        return PAYMOS_ERR_ALLOC;
    }
    if (check_mv.exceeded) {
        mapped_views_free(&check_mv);
        paymos_sbuf_secure_free(result_buf);
        paymos_sbuf_init(result_buf);
        if (!paymos_sbuf_append(result_buf, PAYMOS_REDACTED, 10U)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }
    span_list_init(&check_spans);
    if (!collect_all_spans_across_views(&check_mv, extra_secrets, extra_secret_count, &check_spans)) {
        span_list_free(&check_spans);
        mapped_views_free(&check_mv);
        paymos_sbuf_secure_free(result_buf);
        return PAYMOS_ERR_ALLOC;
    }
    mapped_views_free(&check_mv);

    if (check_spans.count > 0U) {
        span_list_free(&check_spans);
        paymos_sbuf_secure_free(result_buf);
        paymos_sbuf_init(result_buf);
        if (!paymos_sbuf_append(result_buf, PAYMOS_REDACTED, 10U)) {
            return PAYMOS_ERR_ALLOC;
        }
        return PAYMOS_OK;
    }
    span_list_free(&check_spans);
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * Public Redactor & Control-Scrubber APIs
 * ------------------------------------------------------------------------- */

int paymos_contains_secret_in_variants(const char *component, size_t comp_len,
                                       const char *secret, size_t secret_len)
{
    mapped_views_t mv;
    size_t vi;
    int found = 0;

    if (component == NULL || comp_len == 0U || secret == NULL || secret_len == 0U) {
        return 0;
    }
    if (!build_mapped_views(component, comp_len, &mv)) {
        return 1; /* Fail closed on OOM */
    }
    if (mv.exceeded) {
        mapped_views_free(&mv);
        return 1;
    }
    for (vi = 0U; vi < mv.count; ++vi) {
        red_span_list_t tmp;
        span_list_init(&tmp);
        if (!kmp_collect(&mv.views[vi], secret, secret_len, &tmp) || tmp.count > 0U) {
            found = 1;
            span_list_free(&tmp);
            break;
        }
        span_list_free(&tmp);
    }
    mapped_views_free(&mv);
    return found;
}

paymos_status_t paymos_redact_secrets(const char *input,
                                      size_t input_len,
                                      const char *const *extra_secrets,
                                      size_t extra_secret_count,
                                      char *out,
                                      size_t out_cap,
                                      size_t *out_len)
{
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (input_len > 0U && input == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (extra_secret_count > 0U && extra_secrets == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }

    st = redact_into_sbuf(input, input_len, extra_secrets, extra_secret_count, &sb);
    if (st != PAYMOS_OK) {
        return st;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_secure_free(&sb);
    return st;
}

char *paymos_redact_secrets_alloc(const char *input,
                                  size_t input_len,
                                  const char *const *extra_secrets,
                                  size_t extra_secret_count,
                                  size_t *out_len)
{
    paymos_sbuf_t sb;
    if (input_len > 0U && input == NULL) {
        return NULL;
    }
    if (extra_secret_count > 0U && extra_secrets == NULL) {
        return NULL;
    }
    if (redact_into_sbuf(input, input_len, extra_secrets, extra_secret_count, &sb) != PAYMOS_OK) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = sb.len;
    }
    return sb.data;
}

paymos_status_t paymos_scrub_control_chars(const char *input,
                                           size_t input_len,
                                           char *out,
                                           size_t out_cap,
                                           size_t *out_len)
{
    paymos_sbuf_t sb;
    size_t i = 0U;
    size_t start = 0U;
    size_t end;
    paymos_status_t st;

    if (input_len > 0U && input == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_reserve(&sb, input_len)) {
        return PAYMOS_ERR_ALLOC;
    }
    sb.data[0] = '\0';

    while (i < input_len) {
        uint8_t b = (uint8_t)input[i];
        if (b == 0x1BU) {
            if (i + 1U < input_len && input[i + 1U] == '[') {
                size_t j = i + 2U;
                while (j < input_len && (uint8_t)input[j] >= 0x30U && (uint8_t)input[j] <= 0x3FU) {
                    j++;
                }
                while (j < input_len && (uint8_t)input[j] >= 0x20U && (uint8_t)input[j] <= 0x2FU) {
                    j++;
                }
                if (j < input_len && (uint8_t)input[j] >= 0x40U && (uint8_t)input[j] <= 0x7EU) {
                    j++;
                }
                i = j;
                continue;
            }
            if (i + 1U < input_len && input[i + 1U] == ']') {
                size_t j = i + 2U;
                while (j < input_len) {
                    if ((uint8_t)input[j] == 0x07U) {
                        j++;
                        break;
                    }
                    if ((uint8_t)input[j] == 0x1BU && j + 1U < input_len && input[j + 1U] == '\\') {
                        j += 2U;
                        break;
                    }
                    j++;
                }
                i = j;
                continue;
            }
            if (i + 1U < input_len && (uint8_t)input[i + 1U] >= 0x40U && (uint8_t)input[i + 1U] <= 0x5FU) {
                i += 2U;
                continue;
            }
            i++;
            continue;
        }
        if (b == '\r' || b == '\n' || b == '\t') {
            if (!paymos_sbuf_push(&sb, ' ')) {
                paymos_sbuf_secure_free(&sb);
                return PAYMOS_ERR_ALLOC;
            }
            i++;
            continue;
        }
        if (b <= 0x1FU || b == 0x7FU) {
            i++;
            continue;
        }
        if (b <= 0x7FU) {
            if (!paymos_sbuf_push(&sb, (char)b)) {
                paymos_sbuf_secure_free(&sb);
                return PAYMOS_ERR_ALLOC;
            }
            i++;
            continue;
        }
        {
            uint32_t cp = 0U;
            size_t seq_len = 0U;
            if (!paymos_decode_utf8((const uint8_t *)input, input_len, i, &cp, &seq_len)) {
                i++;
                continue;
            }
            if ((cp >= 0x80UL && cp <= 0x9FUL) || cp == 0x2028UL || cp == 0x2029UL) {
                if (cp == 0x2028UL || cp == 0x2029UL) {
                    if (!paymos_sbuf_push(&sb, ' ')) {
                        paymos_sbuf_secure_free(&sb);
                        return PAYMOS_ERR_ALLOC;
                    }
                }
                i += seq_len;
                continue;
            }
            if (!paymos_sbuf_append(&sb, input + i, seq_len)) {
                paymos_sbuf_secure_free(&sb);
                return PAYMOS_ERR_ALLOC;
            }
            i += seq_len;
        }
    }

    end = sb.len;
    while (start < end && sb.data[start] == ' ') {
        start++;
    }
    while (end > start && sb.data[end - 1U] == ' ') {
        end--;
    }

    if (out_len != NULL) {
        *out_len = end - start;
    }
    if (out == NULL || out_cap <= (end - start)) {
        paymos_sbuf_secure_free(&sb);
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    if (end > start) {
        memcpy(out, sb.data + start, end - start);
    }
    out[end - start] = '\0';
    st = PAYMOS_OK;
    paymos_sbuf_secure_free(&sb);
    return st;
}

static int any_extra_secret_altered_by_scrub(const char *const *extra_secrets,
                                             size_t extra_secret_count)
{
    size_t i;
    for (i = 0U; i < extra_secret_count; ++i) {
        if (extra_secrets[i] != NULL && secret_altered_by_scrub(extra_secrets[i])) {
            return 1;
        }
    }
    return 0;
}

paymos_status_t paymos_redact_and_truncate(const char *input,
                                           size_t input_len,
                                           size_t max_len,
                                           const char *const *extra_secrets,
                                           size_t extra_secret_count,
                                           char *out,
                                           size_t out_cap,
                                           size_t *out_len)
{
    paymos_sbuf_t red;
    paymos_sbuf_t red2;
    char *scrubbed = NULL;
    size_t scrubbed_cap = 0U;
    size_t scrubbed_len = 0U;
    size_t cut;
    const char *ellipsis = "...";
    size_t ell_len = 3U;
    size_t search_pos = 0U;
    paymos_status_t st;

    if (input_len > 0U && input == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (extra_secret_count > 0U && extra_secrets == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (max_len == 0U || input == NULL || input_len == 0U) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        if (out == NULL || out_cap == 0U) {
            return PAYMOS_ERR_BUFFER_TOO_SMALL;
        }
        out[0] = '\0';
        return PAYMOS_OK;
    }

    paymos_sbuf_init(&red);
    paymos_sbuf_init(&red2);

    if (extra_secret_count > 0U && any_extra_secret_altered_by_scrub(extra_secrets, extra_secret_count)) {
        /* Pre-redact ONLY explicit secrets that paymos_scrub_control_chars would alter/drop
         * (leaving credential prefixes, auth schemes, and v1-hex untouched so mid-token ANSI/C0
         * splices reassemble cleanly during scrub and are fully redacted in the post-scrub pass). */
        st = redact_ctrl_explicit_only(input, input_len, extra_secrets, extra_secret_count, &red);
        if (st != PAYMOS_OK) {
            return st;
        }
        if (red.len >= SIZE_MAX) {
            paymos_sbuf_secure_free(&red);
            return PAYMOS_ERR_ALLOC;
        }
        scrubbed_cap = red.len + 1U;
        scrubbed = (char *)paymos_malloc_internal(scrubbed_cap);
        if (scrubbed == NULL) {
            paymos_sbuf_secure_free(&red);
            return PAYMOS_ERR_ALLOC;
        }
        st = paymos_scrub_control_chars(red.data, red.len, scrubbed, scrubbed_cap, &scrubbed_len);
        paymos_sbuf_secure_free(&red);
        if (st != PAYMOS_OK) {
            paymos_secure_zero(scrubbed, scrubbed_cap);
            paymos_free_internal(scrubbed);
            return st;
        }
    } else {
        /* Scrub ANSI CSI/OSC and C0/C1 control sequences first so even mid-token control splices
         * (e.g. sk_test_PART1\x1b[0mPART2, s\x1b[0mk_test_..., Bear\x01er ..., v\x1b[0m1=...)
         * reassemble cleanly before full redaction and never leak a trailing half. */
        if (input_len >= SIZE_MAX) {
            return PAYMOS_ERR_ALLOC;
        }
        scrubbed_cap = input_len + 1U;
        scrubbed = (char *)paymos_malloc_internal(scrubbed_cap);
        if (scrubbed == NULL) {
            return PAYMOS_ERR_ALLOC;
        }
        st = paymos_scrub_control_chars(input, input_len, scrubbed, scrubbed_cap, &scrubbed_len);
        if (st != PAYMOS_OK) {
            paymos_secure_zero(scrubbed, scrubbed_cap);
            paymos_free_internal(scrubbed);
            return st;
        }
    }

    /* Post-scrub full redaction pass on scrubbed[0..scrubbed_len] */
    st = redact_into_sbuf(scrubbed, scrubbed_len, extra_secrets, extra_secret_count, &red2);
    paymos_secure_zero(scrubbed, scrubbed_cap);
    paymos_free_internal(scrubbed);
    scrubbed = NULL;
    if (st != PAYMOS_OK) {
        return st;
    }

    if (red2.len <= max_len) {
        if (out_len != NULL) {
            *out_len = red2.len;
        }
        if (out == NULL || out_cap <= red2.len) {
            paymos_sbuf_secure_free(&red2);
            return PAYMOS_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out, red2.data, red2.len + 1U);
        paymos_sbuf_secure_free(&red2);
        return PAYMOS_OK;
    }

    if (ell_len > max_len) {
        ell_len = 0U;
    }
    cut = max_len - ell_len;

    /* Avoid splitting a UTF-8 codepoint */
    while (cut > 0U && (((uint8_t)red2.data[cut]) & 0xC0U) == 0x80U) {
        cut--;
    }

    /* Never split a "[REDACTED]" marker */
    while (search_pos + 10U <= red2.len) {
        const char *hit = strstr(red2.data + search_pos, PAYMOS_REDACTED);
        size_t found;
        if (hit == NULL) {
            break;
        }
        found = (size_t)(hit - red2.data);
        if (found >= cut) {
            break;
        }
        if (found < cut && cut < found + 10U) {
            cut = found;
            break;
        }
        search_pos = found + 10U;
    }

    if (ell_len > 0U) {
        while (cut > 0U && red2.data[cut - 1U] == ' ') {
            cut--;
        }
    }

    if (out_len != NULL) {
        *out_len = cut + ell_len;
    }
    if (out == NULL || out_cap <= cut + ell_len) {
        paymos_sbuf_secure_free(&red2);
        return PAYMOS_ERR_BUFFER_TOO_SMALL;
    }
    if (cut > 0U) {
        memcpy(out, red2.data, cut);
    }
    if (ell_len > 0U) {
        memcpy(out + cut, ellipsis, ell_len);
    }
    out[cut + ell_len] = '\0';
    paymos_sbuf_secure_free(&red2);
    return PAYMOS_OK;
}
