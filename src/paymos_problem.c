/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Canonical RFC 9457 ProblemDetails model, mandatory security headers,
 * serializer, and zero-dependency strict JSON parser.
 *
 * Embedded & security hardening:
 * - Low stack footprint (heap-allocates working ProblemDetails / scratch buffers)
 * - Rejects \u0000 embedded NULs, lone surrogates, duplicate JSON keys, and depth > 16
 * - Uses exact length-aware key/value handling throughout
 * - Preserves top-level detail/code/field separately from items
 * - Scrubs all text fields through paymos_redact_secrets + control scrubber
 */

#include "paymos_internal.h"

#include <stdio.h>
#include <string.h>

#define PROBLEM_MAX_JSON_DEPTH 16U

void paymos_problem_response_headers(paymos_http_header_t out_headers[3])
{
    if (out_headers == NULL) {
        return;
    }
    out_headers[0].name = "Content-Type";
    out_headers[0].value = PAYMOS_PROBLEM_CONTENT_TYPE;
    out_headers[1].name = "X-Content-Type-Options";
    out_headers[1].value = "nosniff";
    out_headers[2].name = "Cache-Control";
    out_headers[2].value = "no-store";
}

int paymos_problem_is_safe_code_len(const char *code, size_t len)
{
    size_t i;

    if (code == NULL || len < 1U || len > 64U) {
        return 0;
    }
    if (!((code[0] >= 'a' && code[0] <= 'z') || (code[0] >= '0' && code[0] <= '9'))) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        char c = code[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '_' || c == '-' || c == '.';
        if (!ok) {
            return 0;
        }
    }
    if (paymos_contains_anchored_secret_prefix(code, len)) {
        return 0;
    }
    return 1;
}

int paymos_problem_is_safe_code(const char *code)
{
    if (code == NULL) {
        return 0;
    }
    return paymos_problem_is_safe_code_len(code, strlen(code));
}

int paymos_problem_is_valid_type_uri_len(const char *uri, size_t len)
{
    static const char k_origin[] = "https://paymos.io";
    size_t origin_len = 17U;
    size_t i;
    const char *rest;
    size_t rest_len;
    const char *hash;
    char *path_buf = NULL;
    size_t path_len;
    char *red_check = NULL;
    size_t red_len = 0U;

    if (uri == NULL || len == 0U || len > 512U) {
        return 0;
    }
    if (len == 11U && memcmp(uri, "about:blank", 11U) == 0) {
        return 1;
    }
    if (!paymos_is_printable_ascii_only((const uint8_t *)uri, len)) {
        return 0;
    }
    for (i = 0U; i < len; ++i) {
        char c = uri[i];
        if (c == '\\' || c == '@' || c == '?' || c == ';') {
            return 0;
        }
    }
    if (len < origin_len || memcmp(uri, k_origin, origin_len) != 0) {
        return 0;
    }
    rest = uri + origin_len;
    rest_len = len - origin_len;
    if (rest_len == 0U) {
        return 1;
    }
    if (rest[0] != '/' && rest[0] != '#') {
        return 0;
    }

    hash = (const char *)memchr(rest, '#', rest_len);
    if (rest[0] == '#') {
        path_len = 1U;
    } else if (hash != NULL) {
        path_len = (size_t)(hash - rest);
    } else {
        path_len = rest_len;
    }
    if (path_len == 0U || path_len > 512U) {
        return 0;
    }

    path_buf = (char *)paymos_malloc_internal(path_len + 1U);
    if (path_buf == NULL) {
        return 0;
    }
    if (rest[0] == '#') {
        path_buf[0] = '/';
        path_buf[1] = '\0';
    } else {
        memcpy(path_buf, rest, path_len);
        path_buf[path_len] = '\0';
    }
    if (paymos_validate_api_path(path_buf) != PAYMOS_OK) {
        paymos_free_internal(path_buf);
        return 0;
    }
    paymos_free_internal(path_buf);

    if (hash != NULL) {
        const char *frag = hash + 1U;
        size_t flen = (size_t)((uri + len) - frag);
        if (flen == 0U || flen > 128U) {
            return 0;
        }
        for (i = 0U; i < flen; ++i) {
            uint8_t c = (uint8_t)frag[i];
            if (!paymos_is_ascii_alnum(c) && c != '_' && c != '-' && c != '.') {
                return 0;
            }
        }
    }
    if (paymos_contains_anchored_secret_prefix(uri, len)) {
        return 0;
    }

    red_check = paymos_redact_secrets_alloc(uri, len, NULL, 0U, &red_len);
    if (red_check == NULL) {
        return 0;
    }
    if (red_len != len || memcmp(red_check, uri, len) != 0) {
        paymos_free_internal(red_check);
        return 0;
    }
    paymos_free_internal(red_check);
    return 1;
}

int paymos_problem_is_valid_type_uri(const char *uri)
{
    if (uri == NULL) {
        return 0;
    }
    return paymos_problem_is_valid_type_uri_len(uri, strlen(uri));
}

static const char *default_code_for_status(int32_t status)
{
    const char *cat = paymos_http_error_category((int)status);
    if (cat != NULL) {
        return cat;
    }
    switch (status) {
        case 405: return "method_not_allowed";
        case 413: return "payload_too_large";
        case 415: return "unsupported_media_type";
        case 422: return "validation";
        case 502: return "bad_gateway";
        case 504: return "request_timeout";
        default:  return "api_error";
    }
}

static void copy_sanitized_field_len(const char *src,
                                     size_t src_len,
                                     const char *const *extra_secrets,
                                     size_t extra_secret_count,
                                     char *dst, size_t dst_cap)
{
    size_t out_len = 0U;
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    dst[0] = '\0';
    if (src == NULL || src_len == 0U) {
        return;
    }
    if (paymos_redact_and_truncate(src, src_len, dst_cap - 1U,
                                   extra_secrets, extra_secret_count,
                                   dst, dst_cap, &out_len) != PAYMOS_OK) {
        dst[0] = '\0';
    }
}

paymos_status_t paymos_problem_build(int32_t status,
                                     const char *code,
                                     const char *detail,
                                     const char *title,
                                     const char *field,
                                     const char *const *extra_secrets,
                                     size_t extra_secret_count,
                                     paymos_problem_details_t *out_problem)
{
    const char *safe_code;
    const char *raw_title;
    const char *raw_detail;

    if (out_problem == NULL || status < 400 || status > 599) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (extra_secret_count > 0U && extra_secrets == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    memset(out_problem, 0, sizeof(*out_problem));
    out_problem->status = status;

    safe_code = (code != NULL && paymos_problem_is_safe_code(code))
        ? code
        : default_code_for_status(status);
    snprintf(out_problem->code, sizeof(out_problem->code), "%s", safe_code);
    out_problem->has_code = 1;

    snprintf(out_problem->type, sizeof(out_problem->type),
             "%s%s", PAYMOS_PROBLEM_TYPE_PREFIX, out_problem->code);

    raw_title = (title != NULL && title[0] != '\0')
        ? title
        : paymos_http_status_title((int)status);
    copy_sanitized_field_len(raw_title, strlen(raw_title),
                             extra_secrets, extra_secret_count,
                             out_problem->title, sizeof(out_problem->title));
    if (out_problem->title[0] == '\0') {
        snprintf(out_problem->title, sizeof(out_problem->title),
                 "%s", paymos_http_status_title((int)status));
    }

    raw_detail = (detail != NULL && detail[0] != '\0') ? detail : out_problem->title;
    copy_sanitized_field_len(raw_detail, strlen(raw_detail),
                             extra_secrets, extra_secret_count,
                             out_problem->detail, sizeof(out_problem->detail));
    if (out_problem->detail[0] == '\0') {
        snprintf(out_problem->detail, sizeof(out_problem->detail), "%s", out_problem->title);
    }

    if (field != NULL && field[0] != '\0') {
        copy_sanitized_field_len(field, strlen(field),
                                 extra_secrets, extra_secret_count,
                                 out_problem->field, sizeof(out_problem->field));
        if (out_problem->field[0] != '\0') {
            out_problem->has_field = 1;
        }
    }

    return PAYMOS_OK;
}

static paymos_status_t append_escaped_cstr(paymos_sbuf_t *sb, const char *s)
{
    size_t slen = strlen(s);
    size_t need = 0U;
    char *tmp;
    paymos_status_t st;

    if (!paymos_is_valid_utf8((const uint8_t *)s, slen)) {
        return PAYMOS_ERR_INVALID_UTF8;
    }
    st = paymos_json_escape_string(s, slen, NULL, 0U, &need);
    if (st != PAYMOS_ERR_BUFFER_TOO_SMALL && st != PAYMOS_OK) {
        return PAYMOS_ERR_INVALID_UTF8;
    }
    tmp = (char *)paymos_malloc_internal(need + 1U);
    if (tmp == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_json_escape_string(s, slen, tmp, need + 1U, &need);
    if (st != PAYMOS_OK) {
        paymos_free_internal(tmp);
        return st;
    }
    if (!paymos_sbuf_append(sb, tmp, need)) {
        paymos_free_internal(tmp);
        return PAYMOS_ERR_ALLOC;
    }
    paymos_free_internal(tmp);
    return PAYMOS_OK;
}

paymos_status_t paymos_problem_to_json(const paymos_problem_details_t *problem,
                                       char *out, size_t out_cap, size_t *out_len)
{
    paymos_sbuf_t sb;
    char num_buf[32];
    int n;
    const char *type_uri;
    const char *title_str;
    const char *detail_str;
    size_t i;
    paymos_status_t st;

    if (problem == NULL || problem->status < 400 || problem->status > 599) {
        return PAYMOS_ERR_INVALID_ARG;
    }

    type_uri = paymos_problem_is_valid_type_uri(problem->type)
        ? problem->type
        : "about:blank";
    title_str = problem->title[0] ? problem->title : paymos_http_status_title((int)problem->status);
    detail_str = problem->detail[0] ? problem->detail : paymos_http_status_title((int)problem->status);

    paymos_sbuf_init(&sb);
    n = snprintf(num_buf, sizeof(num_buf), ",\"status\":%d", (int)problem->status);
    if (n <= 0 || (size_t)n >= sizeof(num_buf)) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_INVALID_ARG;
    }

    if (!paymos_sbuf_append_cstr(&sb, "{\"type\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
    st = append_escaped_cstr(&sb, type_uri);
    if (st != PAYMOS_OK) { goto fail; }
    if (!paymos_sbuf_append_cstr(&sb, ",\"title\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
    st = append_escaped_cstr(&sb, title_str);
    if (st != PAYMOS_OK) { goto fail; }
    if (!paymos_sbuf_append(&sb, num_buf, (size_t)n) ||
        !paymos_sbuf_append_cstr(&sb, ",\"detail\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
    st = append_escaped_cstr(&sb, detail_str);
    if (st != PAYMOS_OK) { goto fail; }

    if (problem->has_code && paymos_problem_is_safe_code(problem->code)) {
        if (!paymos_sbuf_append_cstr(&sb, ",\"code\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
        st = append_escaped_cstr(&sb, problem->code);
        if (st != PAYMOS_OK) { goto fail; }
    }
    if (problem->has_field && problem->field[0] != '\0') {
        if (!paymos_sbuf_append_cstr(&sb, ",\"field\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
        st = append_escaped_cstr(&sb, problem->field);
        if (st != PAYMOS_OK) { goto fail; }
    }
    if (problem->has_instance && problem->instance[0] != '\0') {
        if (!paymos_sbuf_append_cstr(&sb, ",\"instance\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
        st = append_escaped_cstr(&sb, problem->instance);
        if (st != PAYMOS_OK) { goto fail; }
    }
    if (problem->has_trace_id && problem->trace_id[0] != '\0') {
        if (!paymos_sbuf_append_cstr(&sb, ",\"trace_id\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
        st = append_escaped_cstr(&sb, problem->trace_id);
        if (st != PAYMOS_OK) { goto fail; }
    }

    if (problem->item_count > 0U) {
        size_t cnt = problem->item_count;
        if (cnt > PAYMOS_MAX_PROBLEM_FIELD_ERRORS) {
            cnt = PAYMOS_MAX_PROBLEM_FIELD_ERRORS;
        }
        if (!paymos_sbuf_append_cstr(&sb, ",\"errors\":[")) { st = PAYMOS_ERR_ALLOC; goto fail; }
        for (i = 0U; i < cnt; ++i) {
            const paymos_problem_field_error_t *fe = &problem->items[i];
            if (i > 0U && !paymos_sbuf_push(&sb, ',')) { st = PAYMOS_ERR_ALLOC; goto fail; }
            if (!paymos_sbuf_append_cstr(&sb, "{\"code\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
            st = append_escaped_cstr(&sb, fe->code);
            if (st != PAYMOS_OK) { goto fail; }
            if (fe->has_field && fe->field[0] != '\0') {
                if (!paymos_sbuf_append_cstr(&sb, ",\"field\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
                st = append_escaped_cstr(&sb, fe->field);
                if (st != PAYMOS_OK) { goto fail; }
            }
            if (!paymos_sbuf_append_cstr(&sb, ",\"message\":")) { st = PAYMOS_ERR_ALLOC; goto fail; }
            st = append_escaped_cstr(&sb, fe->message);
            if (st != PAYMOS_OK) { goto fail; }
            if (!paymos_sbuf_push(&sb, '}')) { st = PAYMOS_ERR_ALLOC; goto fail; }
        }
        if (!paymos_sbuf_push(&sb, ']')) { st = PAYMOS_ERR_ALLOC; goto fail; }
    }

    if (!paymos_sbuf_push(&sb, '}')) { st = PAYMOS_ERR_ALLOC; goto fail; }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;

fail:
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * Zero-Dependency Strict RFC 8259 JSON Parser for ProblemDetails
 * ------------------------------------------------------------------------- */

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    size_t depth;
    int depth_exceeded;
} jparse_t;

static int jp_key_eq(const paymos_sbuf_t *k, const char *literal, size_t lit_len)
{
    return (k->len == lit_len && memcmp(k->data, literal, lit_len) == 0);
}

static void jp_skip_ws(jparse_t *jp)
{
    while (jp->pos < jp->len) {
        char c = jp->src[jp->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            jp->pos++;
        } else {
            break;
        }
    }
}

static int jp_push_utf8(paymos_sbuf_t *sb, uint32_t cp)
{
    /* Reject embedded NUL (\u0000), lone surrogates, and out-of-range code points */
    if (cp == 0UL || cp > 0x10FFFFUL || (cp >= 0xD800UL && cp <= 0xDFFFUL)) {
        return 0;
    }
    if (cp < 0x80UL) {
        return paymos_sbuf_push(sb, (char)cp);
    }
    if (cp < 0x800UL) {
        return paymos_sbuf_push(sb, (char)(0xC0UL | (cp >> 6U))) &&
               paymos_sbuf_push(sb, (char)(0x80UL | (cp & 0x3FUL)));
    }
    if (cp < 0x10000UL) {
        return paymos_sbuf_push(sb, (char)(0xE0UL | (cp >> 12U))) &&
               paymos_sbuf_push(sb, (char)(0x80UL | ((cp >> 6U) & 0x3FUL))) &&
               paymos_sbuf_push(sb, (char)(0x80UL | (cp & 0x3FUL)));
    }
    return paymos_sbuf_push(sb, (char)(0xF0UL | (cp >> 18U))) &&
           paymos_sbuf_push(sb, (char)(0x80UL | ((cp >> 12U) & 0x3FUL))) &&
           paymos_sbuf_push(sb, (char)(0x80UL | ((cp >> 6U) & 0x3FUL))) &&
           paymos_sbuf_push(sb, (char)(0x80UL | (cp & 0x3FUL)));
}

static int jp_parse_hex4(jparse_t *jp, uint32_t *out)
{
    uint32_t acc = 0U;
    size_t k;
    if (jp->len - jp->pos < 4U) {
        return 0;
    }
    for (k = 0U; k < 4U; ++k) {
        int nib = paymos_hex_nibble((uint8_t)jp->src[jp->pos + k]);
        if (nib < 0) {
            return 0;
        }
        acc = (acc << 4U) | (uint32_t)nib;
    }
    jp->pos += 4U;
    *out = acc;
    return 1;
}

static int jp_parse_string(jparse_t *jp, paymos_sbuf_t *out)
{
    jp_skip_ws(jp);
    if (jp->pos >= jp->len || jp->src[jp->pos] != '"') {
        return 0;
    }
    jp->pos++;
    paymos_sbuf_init(out);
    if (!paymos_sbuf_reserve(out, 16U)) {
        return 0;
    }
    out->data[0] = '\0';

    while (jp->pos < jp->len) {
        uint8_t c = (uint8_t)jp->src[jp->pos++];
        if (c == '"') {
            return 1;
        }
        if (c < 0x20U) {
            paymos_sbuf_free(out);
            return 0;
        }
        if (c == '\\') {
            char esc;
            if (jp->pos >= jp->len) {
                paymos_sbuf_free(out);
                return 0;
            }
            esc = jp->src[jp->pos++];
            switch (esc) {
                case '"':  if (!paymos_sbuf_push(out, '"'))  { goto fail; } break;
                case '\\': if (!paymos_sbuf_push(out, '\\')) { goto fail; } break;
                case '/':  if (!paymos_sbuf_push(out, '/'))  { goto fail; } break;
                case 'b':  if (!paymos_sbuf_push(out, '\b')) { goto fail; } break;
                case 'f':  if (!paymos_sbuf_push(out, '\f')) { goto fail; } break;
                case 'n':  if (!paymos_sbuf_push(out, '\n')) { goto fail; } break;
                case 'r':  if (!paymos_sbuf_push(out, '\r')) { goto fail; } break;
                case 't':  if (!paymos_sbuf_push(out, '\t')) { goto fail; } break;
                case 'u': {
                    uint32_t u1 = 0U;
                    if (!jp_parse_hex4(jp, &u1)) { goto fail; }
                    if (u1 == 0UL) { goto fail; } /* Reject \u0000 embedded NUL */
                    if (u1 >= 0xD800UL && u1 <= 0xDBFFUL) {
                        uint32_t u2 = 0U;
                        if (jp->len - jp->pos < 6U || jp->src[jp->pos] != '\\' || jp->src[jp->pos + 1U] != 'u') {
                            goto fail;
                        }
                        jp->pos += 2U;
                        if (!jp_parse_hex4(jp, &u2) || u2 < 0xDC00UL || u2 > 0xDFFFUL) {
                            goto fail;
                        }
                        u1 = 0x10000UL + ((u1 - 0xD800UL) << 10U) + (u2 - 0xDC00UL);
                    }
                    if (!jp_push_utf8(out, u1)) { goto fail; }
                    break;
                }
                default:
                    goto fail;
            }
        } else {
            if (!paymos_sbuf_push(out, (char)c)) {
                goto fail;
            }
        }
    }

fail:
    paymos_sbuf_free(out);
    return 0;
}

static int jp_parse_int32(jparse_t *jp, int32_t *out_val)
{
    int neg = 0;
    int64_t acc = 0;
    size_t start;

    jp_skip_ws(jp);
    if (jp->pos >= jp->len) {
        return 0;
    }
    if (jp->src[jp->pos] == '-') {
        neg = 1;
        jp->pos++;
    }
    start = jp->pos;
    if (jp->pos >= jp->len || !paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
        return 0;
    }
    if (jp->src[jp->pos] == '0' && jp->pos + 1U < jp->len &&
        paymos_is_ascii_digit((uint8_t)jp->src[jp->pos + 1U])) {
        return 0;
    }
    while (jp->pos < jp->len && paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
        acc = acc * 10 + (int64_t)(jp->src[jp->pos] - '0');
        if (acc > 2147483648LL) {
            return 0;
        }
        jp->pos++;
    }
    if (jp->pos == start) {
        return 0;
    }
    if (jp->pos < jp->len && (jp->src[jp->pos] == '.' || jp->src[jp->pos] == 'e' || jp->src[jp->pos] == 'E')) {
        return 0;
    }
    if (neg) {
        acc = -acc;
    }
    if (acc < -2147483647LL - 1LL || acc > 2147483647LL) {
        return 0;
    }
    *out_val = (int32_t)acc;
    return 1;
}

static int jp_skip_value(jparse_t *jp);

static int jp_skip_number(jparse_t *jp)
{
    if (jp->pos < jp->len && jp->src[jp->pos] == '-') {
        jp->pos++;
    }
    if (jp->pos >= jp->len || !paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
        return 0;
    }
    if (jp->src[jp->pos] == '0') {
        jp->pos++;
    } else {
        while (jp->pos < jp->len && paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
            jp->pos++;
        }
    }
    if (jp->pos < jp->len && jp->src[jp->pos] == '.') {
        jp->pos++;
        if (jp->pos >= jp->len || !paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
            return 0;
        }
        while (jp->pos < jp->len && paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
            jp->pos++;
        }
    }
    if (jp->pos < jp->len && (jp->src[jp->pos] == 'e' || jp->src[jp->pos] == 'E')) {
        jp->pos++;
        if (jp->pos < jp->len && (jp->src[jp->pos] == '+' || jp->src[jp->pos] == '-')) {
            jp->pos++;
        }
        if (jp->pos >= jp->len || !paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
            return 0;
        }
        while (jp->pos < jp->len && paymos_is_ascii_digit((uint8_t)jp->src[jp->pos])) {
            jp->pos++;
        }
    }
    return 1;
}

static int jp_skip_value(jparse_t *jp)
{
    char c;
    jp_skip_ws(jp);
    if (jp->pos >= jp->len) {
        return 0;
    }
    c = jp->src[jp->pos];
    if (c == '"') {
        paymos_sbuf_t tmp;
        if (!jp_parse_string(jp, &tmp)) {
            return 0;
        }
        paymos_sbuf_free(&tmp);
        return 1;
    }
    if (c == '{') {
        if (jp->depth >= PROBLEM_MAX_JSON_DEPTH) {
            jp->depth_exceeded = 1;
            return 0;
        }
        jp->depth++;
        jp->pos++;
        jp_skip_ws(jp);
        if (jp->pos < jp->len && jp->src[jp->pos] == '}') {
            jp->pos++;
            jp->depth--;
            return 1;
        }
        for (;;) {
            paymos_sbuf_t k;
            if (!jp_parse_string(jp, &k)) {
                return 0;
            }
            paymos_sbuf_free(&k);
            jp_skip_ws(jp);
            if (jp->pos >= jp->len || jp->src[jp->pos] != ':') {
                return 0;
            }
            jp->pos++;
            if (!jp_skip_value(jp)) {
                return 0;
            }
            jp_skip_ws(jp);
            if (jp->pos >= jp->len) {
                return 0;
            }
            if (jp->src[jp->pos] == ',') {
                jp->pos++;
                continue;
            }
            if (jp->src[jp->pos] == '}') {
                jp->pos++;
                jp->depth--;
                return 1;
            }
            return 0;
        }
    }
    if (c == '[') {
        if (jp->depth >= PROBLEM_MAX_JSON_DEPTH) {
            jp->depth_exceeded = 1;
            return 0;
        }
        jp->depth++;
        jp->pos++;
        jp_skip_ws(jp);
        if (jp->pos < jp->len && jp->src[jp->pos] == ']') {
            jp->pos++;
            jp->depth--;
            return 1;
        }
        for (;;) {
            if (!jp_skip_value(jp)) {
                return 0;
            }
            jp_skip_ws(jp);
            if (jp->pos >= jp->len) {
                return 0;
            }
            if (jp->src[jp->pos] == ',') {
                jp->pos++;
                continue;
            }
            if (jp->src[jp->pos] == ']') {
                jp->pos++;
                jp->depth--;
                return 1;
            }
            return 0;
        }
    }
    if (c == 't' && jp->len - jp->pos >= 4U && memcmp(jp->src + jp->pos, "true", 4U) == 0) {
        jp->pos += 4U;
        return 1;
    }
    if (c == 'f' && jp->len - jp->pos >= 5U && memcmp(jp->src + jp->pos, "false", 5U) == 0) {
        jp->pos += 5U;
        return 1;
    }
    if (c == 'n' && jp->len - jp->pos >= 4U && memcmp(jp->src + jp->pos, "null", 4U) == 0) {
        jp->pos += 4U;
        return 1;
    }
    if (c == '-' || paymos_is_ascii_digit((uint8_t)c)) {
        return jp_skip_number(jp);
    }
    return 0;
}

static int jp_parse_field_error_obj(jparse_t *jp,
                                    const char *const *extra_secrets,
                                    size_t extra_secret_count,
                                    paymos_problem_field_error_t *fe)
{
    int seen_code = 0;
    int seen_field = 0;
    int seen_msg = 0;

    memset(fe, 0, sizeof(*fe));
    jp_skip_ws(jp);
    if (jp->pos >= jp->len || jp->src[jp->pos] != '{') {
        return 0;
    }
    if (jp->depth >= PROBLEM_MAX_JSON_DEPTH) {
        jp->depth_exceeded = 1;
        return 0;
    }
    jp->depth++;
    jp->pos++;
    jp_skip_ws(jp);
    if (jp->pos < jp->len && jp->src[jp->pos] == '}') {
        jp->pos++;
        jp->depth--;
        return 0;
    }

    for (;;) {
        paymos_sbuf_t key;
        if (!jp_parse_string(jp, &key)) {
            return 0;
        }
        jp_skip_ws(jp);
        if (jp->pos >= jp->len || jp->src[jp->pos] != ':') {
            paymos_sbuf_free(&key);
            return 0;
        }
        jp->pos++;
        jp_skip_ws(jp);

        if (jp_key_eq(&key, "code", 4U)) {
            paymos_sbuf_t val;
            paymos_sbuf_free(&key);
            if (seen_code) { return 0; }
            seen_code = 1;
            if (!jp_parse_string(jp, &val)) { return 0; }
            if (!paymos_problem_is_safe_code_len(val.data, val.len) || val.len >= sizeof(fe->code)) {
                paymos_sbuf_free(&val);
                return 0;
            }
            memcpy(fe->code, val.data, val.len);
            fe->code[val.len] = '\0';
            paymos_sbuf_free(&val);
        } else if (jp_key_eq(&key, "message", 7U)) {
            paymos_sbuf_t val;
            paymos_sbuf_free(&key);
            if (seen_msg) { return 0; }
            seen_msg = 1;
            if (!jp_parse_string(jp, &val)) { return 0; }
            copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                     fe->message, sizeof(fe->message));
            paymos_sbuf_free(&val);
            if (fe->message[0] == '\0') { return 0; }
        } else if (jp_key_eq(&key, "field", 5U)) {
            paymos_sbuf_free(&key);
            if (seen_field) { return 0; }
            seen_field = 1;
            if (jp->len - jp->pos >= 4U && memcmp(jp->src + jp->pos, "null", 4U) == 0) {
                jp->pos += 4U;
                fe->has_field = 0;
                fe->field[0] = '\0';
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(jp, &val)) { return 0; }
                copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                         fe->field, sizeof(fe->field));
                paymos_sbuf_free(&val);
                fe->has_field = (fe->field[0] != '\0') ? 1 : 0;
            }
        } else {
            paymos_sbuf_free(&key);
            if (!jp_skip_value(jp)) { return 0; }
        }

        jp_skip_ws(jp);
        if (jp->pos >= jp->len) {
            return 0;
        }
        if (jp->src[jp->pos] == ',') {
            jp->pos++;
            continue;
        }
        if (jp->src[jp->pos] == '}') {
            jp->pos++;
            jp->depth--;
            break;
        }
        return 0;
    }

    return (seen_code && seen_msg) ? 1 : 0;
}

paymos_status_t paymos_problem_parse(const char *json,
                                     size_t json_len,
                                     int32_t expected_status,
                                     const char *const *extra_secrets,
                                     size_t extra_secret_count,
                                     paymos_problem_details_t *out_problem)
{
    jparse_t jp;
    paymos_problem_details_t *p = NULL;
    paymos_problem_field_error_t *fe = NULL;
    int seen_type = 0;
    int seen_title = 0;
    int seen_status_key = 0;
    int has_body_status = 0;
    int seen_detail = 0;
    int seen_code = 0;
    int seen_field = 0;
    int seen_instance = 0;
    int seen_trace = 0;
    int seen_errors = 0;
    int32_t body_status = 0;
    int has_marker;
    paymos_status_t st = PAYMOS_ERR_INVALID_JSON;

    if (out_problem == NULL || (expected_status != 0 && (expected_status < 400 || expected_status > 599))) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (extra_secret_count > 0U && extra_secrets == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (json == NULL || json_len == 0U || json_len > PAYMOS_MAX_PROBLEM_JSON_BYTES) {
        return PAYMOS_ERR_INVALID_JSON;
    }
    if (!paymos_is_valid_utf8((const uint8_t *)json, json_len)) {
        return PAYMOS_ERR_INVALID_JSON;
    }

    /* Heap-allocate working structs to keep RT-Thread thread stack frames tiny (< 1 KB). */
    p = (paymos_problem_details_t *)paymos_malloc_internal(sizeof(*p));
    if (p == NULL) {
        return PAYMOS_ERR_ALLOC;
    }
    memset(p, 0, sizeof(*p));

    jp.src = json;
    jp.len = json_len;
    jp.pos = 0U;
    jp.depth = 0U;
    jp.depth_exceeded = 0;

    /* Skip optional UTF-8 BOM */
    if (json_len >= 3U && (uint8_t)json[0] == 0xEFU &&
        (uint8_t)json[1] == 0xBBU && (uint8_t)json[2] == 0xBFU) {
        jp.pos = 3U;
    }

    jp_skip_ws(&jp);
    if (jp.pos >= jp.len || jp.src[jp.pos] != '{') {
        goto cleanup;
    }
    jp.depth = 1U;
    jp.pos++;
    jp_skip_ws(&jp);
    if (jp.pos < jp.len && jp.src[jp.pos] == '}') {
        goto cleanup;
    }

    for (;;) {
        paymos_sbuf_t key;
        if (!jp_parse_string(&jp, &key)) {
            goto cleanup;
        }
        jp_skip_ws(&jp);
        if (jp.pos >= jp.len || jp.src[jp.pos] != ':') {
            paymos_sbuf_free(&key);
            goto cleanup;
        }
        jp.pos++;
        jp_skip_ws(&jp);

        if (jp_key_eq(&key, "type", 4U)) {
            paymos_sbuf_free(&key);
            if (seen_type) { goto cleanup; }
            seen_type = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                if (val.len >= sizeof(p->type) || !paymos_problem_is_valid_type_uri_len(val.data, val.len)) {
                    paymos_sbuf_free(&val);
                    goto cleanup;
                }
                memcpy(p->type, val.data, val.len);
                p->type[val.len] = '\0';
                paymos_sbuf_free(&val);
            }
        } else if (jp_key_eq(&key, "title", 5U)) {
            paymos_sbuf_free(&key);
            if (seen_title) { goto cleanup; }
            seen_title = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                         p->title, sizeof(p->title));
                paymos_sbuf_free(&val);
            }
        } else if (jp_key_eq(&key, "status", 6U)) {
            paymos_sbuf_free(&key);
            if (seen_status_key) { goto cleanup; }
            seen_status_key = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
                has_body_status = 0;
            } else {
                if (!jp_parse_int32(&jp, &body_status) || body_status < 400 || body_status > 599) {
                    goto cleanup;
                }
                if (expected_status != 0 && body_status != expected_status) {
                    goto cleanup;
                }
                has_body_status = 1;
            }
        } else if (jp_key_eq(&key, "detail", 6U)) {
            paymos_sbuf_free(&key);
            if (seen_detail) { goto cleanup; }
            seen_detail = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                         p->detail, sizeof(p->detail));
                paymos_sbuf_free(&val);
            }
        } else if (jp_key_eq(&key, "code", 4U)) {
            paymos_sbuf_free(&key);
            if (seen_code) { goto cleanup; }
            seen_code = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                if (!paymos_problem_is_safe_code_len(val.data, val.len) || val.len >= sizeof(p->code)) {
                    paymos_sbuf_free(&val);
                    goto cleanup;
                }
                memcpy(p->code, val.data, val.len);
                p->code[val.len] = '\0';
                p->has_code = 1;
                paymos_sbuf_free(&val);
            }
        } else if (jp_key_eq(&key, "field", 5U)) {
            paymos_sbuf_free(&key);
            if (seen_field) { goto cleanup; }
            seen_field = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                         p->field, sizeof(p->field));
                paymos_sbuf_free(&val);
                if (p->field[0] != '\0') {
                    p->has_field = 1;
                }
            }
        } else if (jp_key_eq(&key, "instance", 8U)) {
            paymos_sbuf_free(&key);
            if (seen_instance) { goto cleanup; }
            seen_instance = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                         p->instance, sizeof(p->instance));
                paymos_sbuf_free(&val);
                if (p->instance[0] != '\0') {
                    p->has_instance = 1;
                }
            }
        } else if (jp_key_eq(&key, "trace_id", 8U)) {
            paymos_sbuf_free(&key);
            if (seen_trace) { goto cleanup; }
            seen_trace = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                paymos_sbuf_t val;
                if (!jp_parse_string(&jp, &val)) { goto cleanup; }
                copy_sanitized_field_len(val.data, val.len, extra_secrets, extra_secret_count,
                                         p->trace_id, sizeof(p->trace_id));
                paymos_sbuf_free(&val);
                if (p->trace_id[0] != '\0') {
                    p->has_trace_id = 1;
                }
            }
        } else if (jp_key_eq(&key, "errors", 6U)) {
            paymos_sbuf_free(&key);
            if (seen_errors) { goto cleanup; }
            seen_errors = 1;
            if (jp.len - jp.pos >= 4U && memcmp(jp.src + jp.pos, "null", 4U) == 0) {
                jp.pos += 4U;
            } else {
                if (jp.pos >= jp.len || jp.src[jp.pos] != '[') {
                    goto cleanup;
                }
                if (jp.depth >= PROBLEM_MAX_JSON_DEPTH) {
                    jp.depth_exceeded = 1;
                    goto cleanup;
                }
                jp.depth++;
                jp.pos++;
                jp_skip_ws(&jp);
                if (jp.pos < jp.len && jp.src[jp.pos] == ']') {
                    jp.pos++;
                    jp.depth--;
                } else {
                    fe = (paymos_problem_field_error_t *)paymos_malloc_internal(sizeof(*fe));
                    if (fe == NULL) {
                        st = PAYMOS_ERR_ALLOC;
                        goto cleanup;
                    }
                    for (;;) {
                        if (!jp_parse_field_error_obj(&jp, extra_secrets, extra_secret_count, fe)) {
                            goto cleanup;
                        }
                        if (p->item_count < PAYMOS_MAX_PROBLEM_FIELD_ERRORS) {
                            p->items[p->item_count++] = *fe;
                        }
                        jp_skip_ws(&jp);
                        if (jp.pos >= jp.len) {
                            goto cleanup;
                        }
                        if (jp.src[jp.pos] == ',') {
                            jp.pos++;
                            continue;
                        }
                        if (jp.src[jp.pos] == ']') {
                            jp.pos++;
                            jp.depth--;
                            break;
                        }
                        goto cleanup;
                    }
                    paymos_secure_zero(fe, sizeof(*fe));
                    paymos_free_internal(fe);
                    fe = NULL;
                }
            }
        } else {
            paymos_sbuf_free(&key);
            if (!jp_skip_value(&jp)) {
                goto cleanup;
            }
        }

        jp_skip_ws(&jp);
        if (jp.pos >= jp.len) {
            goto cleanup;
        }
        if (jp.src[jp.pos] == ',') {
            jp.pos++;
            continue;
        }
        if (jp.src[jp.pos] == '}') {
            jp.pos++;
            jp.depth--;
            break;
        }
        goto cleanup;
    }

    jp_skip_ws(&jp);
    if (jp.pos != jp.len) {
        goto cleanup;
    }

    p->status = has_body_status ? body_status : expected_status;
    if (p->status < 400 || p->status > 599) {
        goto cleanup;
    }

    has_marker = (p->title[0] != '\0') || (p->detail[0] != '\0') ||
                 p->has_code || (p->item_count > 0U);
    if (!has_marker) {
        goto cleanup;
    }

    if (p->type[0] == '\0') {
        snprintf(p->type, sizeof(p->type), "about:blank");
    }
    if (p->title[0] == '\0') {
        snprintf(p->title, sizeof(p->title), "%s", paymos_http_status_title((int)p->status));
    }
    if (p->detail[0] == '\0') {
        snprintf(p->detail, sizeof(p->detail), "%s", p->title);
    }

    *out_problem = *p;
    st = PAYMOS_OK;

cleanup:
    if (st == PAYMOS_ERR_INVALID_JSON && jp.depth_exceeded) {
        st = PAYMOS_ERR_TOO_DEEP;
    }
    if (fe != NULL) {
        paymos_secure_zero(fe, sizeof(*fe));
        paymos_free_internal(fe);
    }
    if (p != NULL) {
        paymos_secure_zero(p, sizeof(*p));
        paymos_free_internal(p);
    }
    return st;
}

paymos_status_t paymos_problem_format_summary(const paymos_problem_details_t *problem,
                                              char *out, size_t out_cap, size_t *out_len)
{
    paymos_sbuf_t sb;
    char hdr[64];
    int n;
    paymos_status_t st;

    if (problem == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    paymos_sbuf_init(&sb);
    n = snprintf(hdr, sizeof(hdr), "HTTP %d", (int)problem->status);
    if (n <= 0 || (size_t)n >= sizeof(hdr) || !paymos_sbuf_append(&sb, hdr, (size_t)n)) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    if (problem->has_code && problem->code[0] != '\0') {
        if (!paymos_sbuf_append_cstr(&sb, " [") ||
            !paymos_sbuf_append_cstr(&sb, problem->code) ||
            !paymos_sbuf_push(&sb, ']')) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    }
    if (!paymos_sbuf_push(&sb, ' ') ||
        !paymos_sbuf_append_cstr(&sb, problem->detail[0] ? problem->detail : problem->title)) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    if (problem->has_field && problem->field[0] != '\0') {
        if (!paymos_sbuf_append_cstr(&sb, " (field: ") ||
            !paymos_sbuf_append_cstr(&sb, problem->field) ||
            !paymos_sbuf_push(&sb, ')')) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    } else if (problem->item_count > 0U) {
        char cnt_buf[48];
        int cn = snprintf(cnt_buf, sizeof(cnt_buf), " (%lu %s)",
                          (unsigned long)problem->item_count,
                          (problem->item_count == 1U) ? "field error" : "field errors");
        if (cn <= 0 || (size_t)cn >= sizeof(cnt_buf) ||
            !paymos_sbuf_append(&sb, cnt_buf, (size_t)cn)) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}
