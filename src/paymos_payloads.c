/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Validated RFC 8259 JSON wire payload builders for Paymos Merchant API v1:
 * - POST /v1/invoices (strict 8-field allowlist, external_order_id 1..128)
 * - POST /v1/invoices/{id}/cancel ({"reason":"..."} 1..500 codepoints)
 * - POST /v1/payment-channels (ONLY project_id + external_id; no network)
 * - POST /v1/refunds (server-calculated full | overpayment)
 * - POST /v1/withdrawals (allows >2dp up to 18dp; rejects deposit-only NEAR/SUI)
 * - POST /v1/invoices/{id}/confirm-payment
 */

#include "paymos_internal.h"

#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Safe RFC 8259 JSON String Escaping
 * ------------------------------------------------------------------------- */

static int append_json_escaped(paymos_sbuf_t *sb, const char *s, size_t len)
{
    static const char k_hex[] = "0123456789abcdef";
    size_t i = 0U;

    if (len > 0U && s == NULL) {
        return 0;
    }
    if (!paymos_is_valid_utf8((const uint8_t *)s, len)) {
        return 0;
    }
    if (!paymos_sbuf_push(sb, '"')) {
        return 0;
    }
    while (i < len) {
        uint8_t b = (uint8_t)s[i];
        if (b == '"') {
            if (!paymos_sbuf_append(sb, "\\\"", 2U)) { return 0; }
            i++;
        } else if (b == '\\') {
            if (!paymos_sbuf_append(sb, "\\\\", 2U)) { return 0; }
            i++;
        } else if (b == '\b') {
            if (!paymos_sbuf_append(sb, "\\b", 2U)) { return 0; }
            i++;
        } else if (b == '\f') {
            if (!paymos_sbuf_append(sb, "\\f", 2U)) { return 0; }
            i++;
        } else if (b == '\n') {
            if (!paymos_sbuf_append(sb, "\\n", 2U)) { return 0; }
            i++;
        } else if (b == '\r') {
            if (!paymos_sbuf_append(sb, "\\r", 2U)) { return 0; }
            i++;
        } else if (b == '\t') {
            if (!paymos_sbuf_append(sb, "\\t", 2U)) { return 0; }
            i++;
        } else if (b < 0x20U) {
            char esc[6];
            esc[0] = '\\';
            esc[1] = 'u';
            esc[2] = '0';
            esc[3] = '0';
            esc[4] = k_hex[(b >> 4U) & 0x0FU];
            esc[5] = k_hex[b & 0x0FU];
            if (!paymos_sbuf_append(sb, esc, 6U)) { return 0; }
            i++;
        } else if (b == 0xE2U && i + 2U < len &&
                   (uint8_t)s[i + 1U] == 0x80U &&
                   ((uint8_t)s[i + 2U] == 0xA8U || (uint8_t)s[i + 2U] == 0xA9U)) {
            /* Escape U+2028 and U+2029 line/paragraph separators */
            const char *sep_esc = ((uint8_t)s[i + 2U] == 0xA8U) ? "\\u2028" : "\\u2029";
            if (!paymos_sbuf_append(sb, sep_esc, 6U)) { return 0; }
            i += 3U;
        } else {
            if (!paymos_sbuf_push(sb, (char)b)) { return 0; }
            i++;
        }
    }
    return paymos_sbuf_push(sb, '"');
}

paymos_status_t paymos_json_escape_string(const char *input, size_t input_len,
                                          char *out, size_t out_cap, size_t *out_len)
{
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (input_len > 0U && input == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    if (!paymos_is_valid_utf8((const uint8_t *)input, input_len)) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    paymos_sbuf_init(&sb);
    if (!append_json_escaped(&sb, input, input_len)) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * Shared Field Validators
 * ------------------------------------------------------------------------- */

static void trim_ascii_slice(const char *s, size_t len, const char **out_start, size_t *out_len)
{
    size_t a = 0U;
    size_t b = len;
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) {
        a++;
    }
    while (b > a && (s[b - 1U] == ' ' || s[b - 1U] == '\t' || s[b - 1U] == '\r' || s[b - 1U] == '\n')) {
        b--;
    }
    *out_start = s + a;
    *out_len = b - a;
}

static paymos_status_t validate_non_blank_text(const char *val, size_t max_codepoints,
                                               const char **out_trimmed, size_t *out_len)
{
    size_t raw_len;
    const char *trimmed;
    size_t tlen;
    size_t cp_count = 0U;

    if (val == NULL) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    raw_len = strlen(val);
    if (!paymos_is_valid_utf8((const uint8_t *)val, raw_len) ||
        paymos_has_control_or_c1((const uint8_t *)val, raw_len)) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    trim_ascii_slice(val, raw_len, &trimmed, &tlen);
    if (tlen == 0U) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    if (!paymos_utf8_codepoint_count((const uint8_t *)trimmed, tlen, &cp_count) ||
        cp_count == 0U || cp_count > max_codepoints) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    *out_trimmed = trimmed;
    *out_len = tlen;
    return PAYMOS_OK;
}

static paymos_status_t validate_project_id(const char *val, const char **out_s, size_t *out_len)
{
    const char *s = NULL;
    size_t len = 0U;
    size_t i;
    paymos_status_t st = validate_non_blank_text(val, 128U, &s, &len);
    if (st != PAYMOS_OK) {
        return st;
    }
    if (len <= 4U || memcmp(s, "prj_", 4U) != 0) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    if (paymos_contains_embedded_key_prefix(s, len)) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    for (i = 4U; i < len; ++i) {
        uint8_t c = (uint8_t)s[i];
        if (!paymos_is_ascii_alnum(c) && c != '_' && c != '-') {
            return PAYMOS_ERR_INVALID_PAYLOAD;
        }
    }
    *out_s = s;
    *out_len = len;
    return PAYMOS_OK;
}

static paymos_status_t validate_external_id_field(const char *val, size_t max_chars,
                                                  const char **out_s, size_t *out_len)
{
    const char *s = NULL;
    size_t len = 0U;
    paymos_status_t st = validate_non_blank_text(val, max_chars, &s, &len);
    if (st != PAYMOS_OK) {
        return st;
    }
    if (paymos_contains_embedded_key_prefix(s, len)) {
        return PAYMOS_ERR_INVALID_CREDENTIAL;
    }
    *out_s = s;
    *out_len = len;
    return PAYMOS_OK;
}

static paymos_status_t normalize_upper_code(const char *val, char *buf, size_t buf_cap)
{
    const char *s = NULL;
    size_t len = 0U;
    size_t i;
    paymos_status_t st = validate_non_blank_text(val, 16U, &s, &len);
    if (st != PAYMOS_OK || len >= buf_cap) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }
    for (i = 0U; i < len; ++i) {
        if (!paymos_is_ascii_alnum((uint8_t)s[i])) {
            return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
        }
        buf[i] = paymos_ascii_upper(s[i]);
    }
    buf[len] = '\0';
    return PAYMOS_OK;
}

paymos_status_t paymos_validate_amount(const char *amount, const char *currency)
{
    char cur[20];
    int decimals;
    int is_pos = 0;

    if (amount == NULL || currency == NULL) {
        return PAYMOS_ERR_INVALID_AMOUNT;
    }
    if (normalize_upper_code(currency, cur, sizeof(cur)) != PAYMOS_OK) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }
    decimals = paymos_currency_decimals(cur);
    if (decimals < 0) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }
    if (!paymos_parse_decimal_str(amount, strlen(amount), decimals, &is_pos) || !is_pos) {
        return PAYMOS_ERR_INVALID_AMOUNT;
    }
    return PAYMOS_OK;
}

/* -------------------------------------------------------------------------
 * POST /v1/invoices (Strict 8-field allowlist)
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_build_create_invoice_json(const paymos_create_invoice_req_t *req,
                                                 char *out, size_t out_cap, size_t *out_len)
{
    const char *prj = NULL;
    size_t prj_len = 0U;
    char cur[20];
    int max_dp;
    int is_pos = 0;
    const char *ext_id = NULL;
    size_t ext_len = 0U;
    const char *net = NULL;
    size_t net_len = 0U;
    char net_buf[32];
    const char *client_id = NULL;
    size_t client_len = 0U;
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (req == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }

    st = validate_project_id(req->project_id, &prj, &prj_len);
    if (st != PAYMOS_OK) {
        return st;
    }

    st = normalize_upper_code(req->currency, cur, sizeof(cur));
    if (st != PAYMOS_OK) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }
    max_dp = paymos_currency_decimals(cur);
    if (max_dp < 0) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }

    if (req->amount == NULL ||
        !paymos_parse_decimal_str(req->amount, strlen(req->amount), max_dp, &is_pos) ||
        !is_pos) {
        return PAYMOS_ERR_INVALID_AMOUNT;
    }

    /* external_order_id: 1..128 codepoints */
    st = validate_external_id_field(req->external_order_id, 128U, &ext_id, &ext_len);
    if (st != PAYMOS_OK) {
        return st;
    }

    /* Optional network (crypto currency only, 13 deposit networks) */
    if (req->network != NULL && req->network[0] != '\0') {
        st = validate_non_blank_text(req->network, 31U, &net, &net_len);
        if (st != PAYMOS_OK || net_len >= sizeof(net_buf)) {
            return PAYMOS_ERR_UNSUPPORTED_NETWORK;
        }
        memcpy(net_buf, net, net_len);
        net_buf[net_len] = '\0';
        if (paymos_is_fiat_currency(cur)) {
            return PAYMOS_ERR_UNSUPPORTED_NETWORK;
        }
        if (!paymos_is_deposit_network(net_buf)) {
            return PAYMOS_ERR_UNSUPPORTED_NETWORK;
        }
    }

    /* Optional customer_fee_percent (0..100) */
    if (req->has_customer_fee_percent) {
        if (req->customer_fee_percent < 0 || req->customer_fee_percent > 100) {
            return PAYMOS_ERR_INVALID_PAYLOAD;
        }
    }

    /* Optional client_id (1..200 codepoints, no embedded keys) */
    if (req->client_id != NULL && req->client_id[0] != '\0') {
        st = validate_external_id_field(req->client_id, 200U, &client_id, &client_len);
        if (st != PAYMOS_OK) {
            return st;
        }
    }

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_append_cstr(&sb, "{\"project_id\":") ||
        !append_json_escaped(&sb, prj, prj_len) ||
        !paymos_sbuf_append_cstr(&sb, ",\"amount\":") ||
        !append_json_escaped(&sb, req->amount, strlen(req->amount)) ||
        !paymos_sbuf_append_cstr(&sb, ",\"currency\":") ||
        !append_json_escaped(&sb, cur, strlen(cur)) ||
        !paymos_sbuf_append_cstr(&sb, ",\"external_order_id\":") ||
        !append_json_escaped(&sb, ext_id, ext_len)) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }

    if (net != NULL) {
        if (!paymos_sbuf_append_cstr(&sb, ",\"network\":") ||
            !append_json_escaped(&sb, net_buf, net_len)) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    }

    if (req->has_customer_fee_percent) {
        char fee_buf[32];
        int fn = snprintf(fee_buf, sizeof(fee_buf), ",\"customer_fee_percent\":%d",
                          (int)req->customer_fee_percent);
        if (fn <= 0 || (size_t)fn >= sizeof(fee_buf) ||
            !paymos_sbuf_append(&sb, fee_buf, (size_t)fn)) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    }

    if (client_id != NULL) {
        if (!paymos_sbuf_append_cstr(&sb, ",\"client_id\":") ||
            !append_json_escaped(&sb, client_id, client_len)) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    }

    if (req->products_mode == PAYMOS_PRODUCTS_NULL) {
        if (!paymos_sbuf_append_cstr(&sb, ",\"products\":null")) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    } else if (req->products_mode == PAYMOS_PRODUCTS_ITEMS) {
        size_t i;
        if (req->products == NULL || req->product_count < 1U ||
            req->product_count > PAYMOS_MAX_PRODUCTS_PER_INVOICE) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_INVALID_PAYLOAD;
        }
        if (!paymos_sbuf_append_cstr(&sb, ",\"products\":[")) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
        for (i = 0U; i < req->product_count; ++i) {
            const paymos_invoice_product_t *item = &req->products[i];
            const char *title = NULL;
            size_t title_len = 0U;
            int unit_pos = 0;
            char qty_buf[32];
            int qn;

            st = validate_non_blank_text(item->title, 200U, &title, &title_len);
            if (st != PAYMOS_OK) {
                paymos_sbuf_free(&sb);
                return st;
            }
            if (item->quantity < 1) {
                paymos_sbuf_free(&sb);
                return PAYMOS_ERR_INVALID_PAYLOAD;
            }
            if (item->unit_amount == NULL ||
                !paymos_parse_decimal_str(item->unit_amount, strlen(item->unit_amount), 18, &unit_pos)) {
                paymos_sbuf_free(&sb);
                return PAYMOS_ERR_INVALID_AMOUNT;
            }

            if (i > 0U && !paymos_sbuf_push(&sb, ',')) {
                paymos_sbuf_free(&sb);
                return PAYMOS_ERR_ALLOC;
            }
            if (!paymos_sbuf_append_cstr(&sb, "{\"title\":") ||
                !append_json_escaped(&sb, title, title_len)) {
                paymos_sbuf_free(&sb);
                return PAYMOS_ERR_ALLOC;
            }

            if (item->description != NULL && item->description[0] != '\0') {
                size_t raw_dlen = strlen(item->description);
                const char *trim_d = NULL;
                size_t trim_dlen = 0U;
                size_t d_cp = 0U;
                if (!paymos_is_valid_utf8((const uint8_t *)item->description, raw_dlen) ||
                    paymos_has_control_or_c1((const uint8_t *)item->description, raw_dlen)) {
                    paymos_sbuf_free(&sb);
                    return PAYMOS_ERR_INVALID_PAYLOAD;
                }
                trim_ascii_slice(item->description, raw_dlen, &trim_d, &trim_dlen);
                if (trim_dlen > 0U) {
                    if (!paymos_utf8_codepoint_count((const uint8_t *)trim_d, trim_dlen, &d_cp) ||
                        d_cp > 2000U) {
                        paymos_sbuf_free(&sb);
                        return PAYMOS_ERR_INVALID_PAYLOAD;
                    }
                    if (!paymos_sbuf_append_cstr(&sb, ",\"description\":") ||
                        !append_json_escaped(&sb, trim_d, trim_dlen)) {
                        paymos_sbuf_free(&sb);
                        return PAYMOS_ERR_ALLOC;
                    }
                }
            }

            qn = snprintf(qty_buf, sizeof(qty_buf), ",\"quantity\":%d", (int)item->quantity);
            if (qn <= 0 || (size_t)qn >= sizeof(qty_buf) ||
                !paymos_sbuf_append(&sb, qty_buf, (size_t)qn) ||
                !paymos_sbuf_append_cstr(&sb, ",\"unit_amount\":") ||
                !append_json_escaped(&sb, item->unit_amount, strlen(item->unit_amount)) ||
                !paymos_sbuf_push(&sb, '}')) {
                paymos_sbuf_free(&sb);
                return PAYMOS_ERR_ALLOC;
            }
        }
        if (!paymos_sbuf_push(&sb, ']')) {
            paymos_sbuf_free(&sb);
            return PAYMOS_ERR_ALLOC;
        }
    } else if (req->products_mode != PAYMOS_PRODUCTS_OMIT) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_INVALID_ARG;
    }

    if (!paymos_sbuf_push(&sb, '}')) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * POST /v1/invoices/{id}/cancel ({"reason":"..."} 1..500 codepoints)
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_build_cancel_invoice_json(const char *reason,
                                                 char *out, size_t out_cap, size_t *out_len)
{
    size_t raw_len;
    const char *trimmed = NULL;
    size_t trim_len = 0U;
    size_t cp_count = 0U;
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (reason == NULL) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    raw_len = strlen(reason);
    if (!paymos_is_valid_utf8((const uint8_t *)reason, raw_len) ||
        paymos_has_control_or_c1((const uint8_t *)reason, raw_len)) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    trim_ascii_slice(reason, raw_len, &trimmed, &trim_len);
    if (trim_len == 0U) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    if (!paymos_utf8_codepoint_count((const uint8_t *)reason, raw_len, &cp_count) ||
        cp_count < 1U || cp_count > 500U) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_append_cstr(&sb, "{\"reason\":") ||
        !append_json_escaped(&sb, reason, raw_len) ||
        !paymos_sbuf_push(&sb, '}')) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * POST /v1/payment-channels (ONLY project_id + external_id)
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_build_create_payment_channel_json(const paymos_create_payment_channel_req_t *req,
                                                         char *out, size_t out_cap, size_t *out_len)
{
    const char *prj = NULL;
    size_t prj_len = 0U;
    const char *ext = NULL;
    size_t ext_len = 0U;
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (req == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    st = validate_project_id(req->project_id, &prj, &prj_len);
    if (st != PAYMOS_OK) {
        return st;
    }
    st = validate_external_id_field(req->external_id, 128U, &ext, &ext_len);
    if (st != PAYMOS_OK) {
        return st;
    }

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_append_cstr(&sb, "{\"project_id\":") ||
        !append_json_escaped(&sb, prj, prj_len) ||
        !paymos_sbuf_append_cstr(&sb, ",\"external_id\":") ||
        !append_json_escaped(&sb, ext, ext_len) ||
        !paymos_sbuf_push(&sb, '}')) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * POST /v1/refunds (Server-calculated full | overpayment)
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_build_create_refund_json(const paymos_create_refund_req_t *req,
                                                char *out, size_t out_cap, size_t *out_len)
{
    const char *inv = NULL;
    size_t inv_len = 0U;
    char inv_buf[129];
    const char *ext = NULL;
    size_t ext_len = 0U;
    const char *mode_str;
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (req == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    st = validate_non_blank_text(req->invoice_id, 128U, &inv, &inv_len);
    if (st != PAYMOS_OK || inv_len <= 4U || inv_len >= sizeof(inv_buf) ||
        memcmp(inv, "inv_", 4U) != 0) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }
    memcpy(inv_buf, inv, inv_len);
    inv_buf[inv_len] = '\0';
    if (paymos_validate_invoice_id(inv_buf) != PAYMOS_OK) {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }

    if (req->mode == PAYMOS_REFUND_FULL) {
        mode_str = "full";
    } else if (req->mode == PAYMOS_REFUND_OVERPAYMENT) {
        mode_str = "overpayment";
    } else {
        return PAYMOS_ERR_INVALID_PAYLOAD;
    }

    st = validate_external_id_field(req->external_order_id, 128U, &ext, &ext_len);
    if (st != PAYMOS_OK) {
        return st;
    }

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_append_cstr(&sb, "{\"invoice_id\":") ||
        !append_json_escaped(&sb, inv_buf, inv_len) ||
        !paymos_sbuf_append_cstr(&sb, ",\"mode\":") ||
        !append_json_escaped(&sb, mode_str, strlen(mode_str)) ||
        !paymos_sbuf_append_cstr(&sb, ",\"external_order_id\":") ||
        !append_json_escaped(&sb, ext, ext_len) ||
        !paymos_sbuf_push(&sb, '}')) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * POST /v1/withdrawals (strictly 5 fields; >2dp up to 18dp; rejects NEAR/SUI)
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_build_create_withdrawal_json(const paymos_create_withdrawal_req_t *req,
                                                    char *out, size_t out_cap, size_t *out_len)
{
    const char *addr = NULL;
    size_t addr_len = 0U;
    char cur[20];
    const char *net = NULL;
    size_t net_len = 0U;
    char net_buf[32];
    const char *ext = NULL;
    size_t ext_len = 0U;
    int is_pos = 0;
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (req == NULL) {
        return PAYMOS_ERR_INVALID_ARG;
    }
    st = validate_non_blank_text(req->destination_address, 256U, &addr, &addr_len);
    if (st != PAYMOS_OK) {
        return st;
    }
    if (normalize_upper_code(req->currency, cur, sizeof(cur)) != PAYMOS_OK ||
        !paymos_is_crypto_asset(cur)) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }
    st = validate_non_blank_text(req->network, 31U, &net, &net_len);
    if (st != PAYMOS_OK || net_len >= sizeof(net_buf)) {
        return PAYMOS_ERR_UNSUPPORTED_NETWORK;
    }
    memcpy(net_buf, net, net_len);
    net_buf[net_len] = '\0';
    if (!paymos_is_withdrawal_network(net_buf)) {
        return PAYMOS_ERR_UNSUPPORTED_NETWORK;
    }
    /* Withdrawals allow full token precision (>2dp, up to 18 decimal places) */
    if (req->amount == NULL ||
        !paymos_parse_decimal_str(req->amount, strlen(req->amount), 18, &is_pos) ||
        !is_pos) {
        return PAYMOS_ERR_INVALID_AMOUNT;
    }
    st = validate_external_id_field(req->external_order_id, 200U, &ext, &ext_len);
    if (st != PAYMOS_OK) {
        return st;
    }

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_append_cstr(&sb, "{\"destination_address\":") ||
        !append_json_escaped(&sb, addr, addr_len) ||
        !paymos_sbuf_append_cstr(&sb, ",\"network\":") ||
        !append_json_escaped(&sb, net_buf, net_len) ||
        !paymos_sbuf_append_cstr(&sb, ",\"currency\":") ||
        !append_json_escaped(&sb, cur, strlen(cur)) ||
        !paymos_sbuf_append_cstr(&sb, ",\"amount\":") ||
        !append_json_escaped(&sb, req->amount, strlen(req->amount)) ||
        !paymos_sbuf_append_cstr(&sb, ",\"external_order_id\":") ||
        !append_json_escaped(&sb, ext, ext_len) ||
        !paymos_sbuf_push(&sb, '}')) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}

/* -------------------------------------------------------------------------
 * POST /v1/invoices/{id}/confirm-payment
 * ------------------------------------------------------------------------- */

paymos_status_t paymos_build_confirm_payment_json(const char *currency,
                                                  const char *network,
                                                  char *out, size_t out_cap, size_t *out_len)
{
    char cur[20];
    const char *net = NULL;
    size_t net_len = 0U;
    char net_buf[32];
    paymos_sbuf_t sb;
    paymos_status_t st;

    if (normalize_upper_code(currency, cur, sizeof(cur)) != PAYMOS_OK ||
        !paymos_is_crypto_asset(cur)) {
        return PAYMOS_ERR_UNSUPPORTED_CURRENCY;
    }
    st = validate_non_blank_text(network, 31U, &net, &net_len);
    if (st != PAYMOS_OK || net_len >= sizeof(net_buf)) {
        return PAYMOS_ERR_UNSUPPORTED_NETWORK;
    }
    memcpy(net_buf, net, net_len);
    net_buf[net_len] = '\0';
    if (!paymos_is_deposit_network(net_buf)) {
        return PAYMOS_ERR_UNSUPPORTED_NETWORK;
    }

    paymos_sbuf_init(&sb);
    if (!paymos_sbuf_append_cstr(&sb, "{\"currency\":") ||
        !append_json_escaped(&sb, cur, strlen(cur)) ||
        !paymos_sbuf_append_cstr(&sb, ",\"network\":") ||
        !append_json_escaped(&sb, net_buf, net_len) ||
        !paymos_sbuf_push(&sb, '}')) {
        paymos_sbuf_free(&sb);
        return PAYMOS_ERR_ALLOC;
    }
    st = paymos_sbuf_copy_out(&sb, out, out_cap, out_len);
    paymos_sbuf_free(&sb);
    return st;
}
