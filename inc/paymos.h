/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Paymos Crypto Payment & POS SDK for RT-Thread (ISO C99, zero external dependencies).
 *
 * Canonical Paymos Merchant API v1 wire contract:
 * - Single shared API host: https://api.paymos.io (Production & Sandbox selected by key prefix)
 * - Request auth: Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
 *                 X-Request-Timestamp: {unix_seconds}
 * - Webhook verification: X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]
 * - Hosted Checkout URLs: https://checkout.paymos.io/invoice/{id}
 *                         https://pay.paymos.io/i/{id}
 * - RFC 9457 ProblemDetails: application/problem+json; charset=utf-8
 */

#ifndef PAYMOS_H
#define PAYMOS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Canonical Constants & Wire Limits
 * ------------------------------------------------------------------------- */

#define PAYMOS_VERSION                   "1.0.0"
#define PAYMOS_USER_AGENT                "paymos-rtthread/1.0.0"

/* Single shared Paymos Merchant API host for both Production and Sandbox. */
#define PAYMOS_API_BASE_URL              "https://api.paymos.io"
#define PAYMOS_API_HOST                  "api.paymos.io"
#define PAYMOS_CHECKOUT_HOST             "checkout.paymos.io"
#define PAYMOS_SHORT_CHECKOUT_HOST       "pay.paymos.io"
#define PAYMOS_CHECKOUT_INVOICE_PREFIX   "https://checkout.paymos.io/invoice/"
#define PAYMOS_PAY_INVOICE_PREFIX        "https://pay.paymos.io/i/"
#define PAYMOS_DASHBOARD_URL             "https://app.paymos.io"
#define PAYMOS_ERROR_CODES_URL           "https://paymos.io/docs/errors/codes"
#define PAYMOS_PROBLEM_TYPE_PREFIX       "https://paymos.io/docs/errors/codes#"

/* Canonical HTTP header names and scheme. */
#define PAYMOS_HEADER_AUTHORIZATION      "Authorization"
#define PAYMOS_AUTH_SCHEME               "HMAC-SHA256"
#define PAYMOS_AUTH_SCHEME_PREFIX        "HMAC-SHA256 "
#define PAYMOS_HEADER_TIMESTAMP          "X-Request-Timestamp"
#define PAYMOS_HEADER_WEBHOOK_SIGNATURE  "X-Webhook-Signature"
#define PAYMOS_PROBLEM_CONTENT_TYPE      "application/problem+json; charset=utf-8"

/* Canonical /v1/... Merchant API routes. */
#define PAYMOS_PATH_TIME                     "/v1/time"
#define PAYMOS_PATH_INVOICES                 "/v1/invoices"
#define PAYMOS_PATH_PAYMENT_CHANNELS         "/v1/payment-channels"
#define PAYMOS_PATH_PAYMENT_CHANNEL_DEPOSITS "/v1/payment-channel-deposits"
#define PAYMOS_PATH_REFUNDS                  "/v1/refunds"
#define PAYMOS_PATH_WITHDRAWALS              "/v1/withdrawals"
#define PAYMOS_PATH_BALANCES                 "/v1/balances"

/* Cryptographic and protocol bounds. */
#define PAYMOS_SHA256_DIGEST_SIZE        32U
#define PAYMOS_SHA256_BLOCK_SIZE         64U
#define PAYMOS_SHA256_HEX_SIZE           65U
#define PAYMOS_HMAC_B64_SIZE             45U

#define PAYMOS_MAX_CREDENTIAL_LEN        256U
#define PAYMOS_MAX_URL_LEN               2048U
#define PAYMOS_MAX_PATH_LEN              2048U
#define PAYMOS_MAX_INVOICE_ID_LEN        128U
#define PAYMOS_MAX_DECODE_PASSES         6U
#define PAYMOS_MAX_WEBHOOK_HEADER_LEN    8192U
#define PAYMOS_MAX_WEBHOOK_SIGNATURES    16U
#define PAYMOS_MAX_WEBHOOK_SECRETS       8U
#define PAYMOS_DEFAULT_WEBHOOK_TOLERANCE 300
#define PAYMOS_MIN_WEBHOOK_TOLERANCE     0
#define PAYMOS_MAX_WEBHOOK_TOLERANCE     86400
#define PAYMOS_DEFAULT_MAX_WEBHOOK_BYTES (1024U * 1024U)
#define PAYMOS_MAX_UNIX_TIMESTAMP        INT64_C(999999999999)
#define PAYMOS_MAX_PRODUCTS_PER_INVOICE  50U
#define PAYMOS_MAX_PROBLEM_FIELD_ERRORS  50U
#define PAYMOS_MAX_PROBLEM_JSON_BYTES    65536U

#define PAYMOS_REDACTED                  "[REDACTED]"

/* -------------------------------------------------------------------------
 * Status Codes
 * ------------------------------------------------------------------------- */

typedef enum {
    PAYMOS_OK = 0,
    PAYMOS_ERR_INVALID_ARG = -1,
    PAYMOS_ERR_BUFFER_TOO_SMALL = -2,
    PAYMOS_ERR_ALLOC = -3,
    PAYMOS_ERR_INVALID_CREDENTIAL = -4,
    PAYMOS_ERR_ENV_MISMATCH = -5,
    PAYMOS_ERR_ROLE_MISMATCH = -6,
    PAYMOS_ERR_UNSIGNED_ROUTE = -7,
    PAYMOS_ERR_INVALID_PATH = -8,
    PAYMOS_ERR_INVALID_QUERY = -9,
    PAYMOS_ERR_INVALID_HOST = -10,
    PAYMOS_ERR_INVALID_URL = -11,
    PAYMOS_ERR_INVALID_HEADER = -12,
    PAYMOS_ERR_FORBIDDEN_HEADER_ALIAS = -13,
    PAYMOS_ERR_DUPLICATE_HEADER = -14,
    PAYMOS_ERR_MISSING_HEADER = -15,
    PAYMOS_ERR_TIMESTAMP_SKEW = -16,
    PAYMOS_ERR_SIGNATURE_MISMATCH = -17,
    PAYMOS_ERR_PAYLOAD_TOO_LARGE = -18,
    PAYMOS_ERR_INVALID_PAYLOAD = -19,
    PAYMOS_ERR_UNSUPPORTED_CURRENCY = -20,
    PAYMOS_ERR_UNSUPPORTED_NETWORK = -21,
    PAYMOS_ERR_INVALID_AMOUNT = -22,
    PAYMOS_ERR_INVALID_JSON = -23,
    PAYMOS_ERR_TOO_DEEP = -24,
    PAYMOS_ERR_INVALID_UTF8 = -25
} paymos_status_t;

/* -------------------------------------------------------------------------
 * Memory Helper (delegates to rt_free on RT-Thread, free on standard hosts)
 * ------------------------------------------------------------------------- */

void paymos_free(void *ptr);

/* -------------------------------------------------------------------------
 * Cryptographic Primitives (FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, Base64)
 * ------------------------------------------------------------------------- */

typedef struct {
    uint32_t state[8];
    uint8_t block[PAYMOS_SHA256_BLOCK_SIZE];
    size_t block_len;
    uint64_t total_bytes;
    int finalized;
} paymos_sha256_ctx_t;

typedef struct {
    paymos_sha256_ctx_t inner;
    uint8_t opad[PAYMOS_SHA256_BLOCK_SIZE];
    int finalized;
} paymos_hmac_sha256_ctx_t;

void paymos_secure_zero(void *ptr, size_t len);

void paymos_sha256_init(paymos_sha256_ctx_t *ctx);
void paymos_sha256_update(paymos_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void paymos_sha256_final(paymos_sha256_ctx_t *ctx, uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE]);

void paymos_sha256(const uint8_t *data, size_t len, uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE]);
void paymos_sha256_hex_lower(const uint8_t *data, size_t len, char out_hex[PAYMOS_SHA256_HEX_SIZE]);

void paymos_hmac_sha256_init(paymos_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len);
void paymos_hmac_sha256_update(paymos_hmac_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void paymos_hmac_sha256_final(paymos_hmac_sha256_ctx_t *ctx, uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE]);

void paymos_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t digest[PAYMOS_SHA256_DIGEST_SIZE]);
void paymos_hmac_sha256_hex_lower(const uint8_t *key, size_t key_len,
                                  const uint8_t *msg, size_t msg_len,
                                  char out_hex[PAYMOS_SHA256_HEX_SIZE]);

paymos_status_t paymos_bytes_to_hex_lower(const uint8_t *data, size_t len,
                                          char *out, size_t out_cap);
int paymos_hex_decode_lower_32(const char *hex, size_t hex_len,
                               uint8_t out[PAYMOS_SHA256_DIGEST_SIZE]);
paymos_status_t paymos_base64_encode(const uint8_t *data, size_t len,
                                     char *out, size_t out_cap, size_t *out_len);

/* Branchless constant-time equality: returns 1 if equal, 0 otherwise. */
int paymos_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);
int paymos_ct_streq(const char *a, size_t a_len, const char *b, size_t b_len);

/* -------------------------------------------------------------------------
 * Canonical Domain Catalog (Assets, Networks, 45 Fiats, 9 Statuses, 18 Events)
 * ------------------------------------------------------------------------- */

typedef enum {
    PAYMOS_ASSET_UNKNOWN = 0,
    PAYMOS_ASSET_STABLECOIN = 1,   /* USDT, USDC, USD1, DAI (2 invoice decimals) */
    PAYMOS_ASSET_GOLD_BACKED = 2,  /* XAUT (6 invoice decimals; never a stablecoin) */
    PAYMOS_ASSET_FIAT = 3          /* 45 ISO 4217 fiat invoicing currencies */
} paymos_asset_kind_t;

typedef enum {
    PAYMOS_INVOICE_AWAITING_CLIENT = 0,
    PAYMOS_INVOICE_AWAITING_PAYMENT = 1,
    PAYMOS_INVOICE_CONFIRMING = 2,
    PAYMOS_INVOICE_UNDERPAID_WAITING = 3,
    PAYMOS_INVOICE_PAID = 4,
    PAYMOS_INVOICE_PAID_OVER = 5,
    PAYMOS_INVOICE_UNDERPAID = 6,
    PAYMOS_INVOICE_EXPIRED = 7,
    PAYMOS_INVOICE_CANCELLED = 8
} paymos_invoice_status_t;

/* 4 stablecoins vs gold-backed XAUT (strict separation). */
int paymos_is_stablecoin(const char *currency);
int paymos_is_gold_backed_asset(const char *currency);
int paymos_is_crypto_asset(const char *currency);
paymos_asset_kind_t paymos_asset_kind(const char *currency);
int paymos_asset_decimals(const char *currency); /* 2, 6, or -1 */

/* 13 deposit networks vs 11 withdrawal / payment channel networks (NEAR, SUI deposit-only). */
int paymos_is_deposit_network(const char *network);
int paymos_is_withdrawal_network(const char *network);
int paymos_is_payment_channel_network(const char *network);
int paymos_is_deposit_only_network(const char *network);

/* 45 ISO 4217 fiat currencies (0: JPY/KRW/VND/CLP, 3: BHD/KWD, 2: remaining 39). */
int paymos_fiat_minor_units(const char *currency); /* 0, 2, 3, or -1 */
int paymos_is_fiat_currency(const char *currency);
int paymos_currency_decimals(const char *currency); /* fiat or crypto decimals, or -1 */
int paymos_is_supported_currency(const char *currency);

/* 9 canonical InvoiceStatus values. */
int paymos_parse_invoice_status(const char *wire, paymos_invoice_status_t *out_status);
const char *paymos_invoice_status_to_str(paymos_invoice_status_t status);
int paymos_is_invoice_status(const char *wire);
int paymos_is_final_invoice_status(paymos_invoice_status_t status);
int paymos_is_paid_invoice_status(paymos_invoice_status_t status);

/* 18 canonical Paymos webhook event types. */
int paymos_is_webhook_event(const char *event_type);
size_t paymos_webhook_event_count(void);
const char *paymos_webhook_event_at(size_t index);

/* Canonical HTTP status -> contract error category ("validation", "conflict", etc.). */
const char *paymos_http_error_category(int http_status);
const char *paymos_http_status_title(int http_status);

/* Catalog enumeration helpers (returns NULL if index out of bounds). */
size_t paymos_stablecoin_count(void);
const char *paymos_stablecoin_at(size_t index);
size_t paymos_gold_backed_count(void);
const char *paymos_gold_backed_at(size_t index);
size_t paymos_deposit_network_count(void);
const char *paymos_deposit_network_at(size_t index);
size_t paymos_withdrawal_network_count(void);
const char *paymos_withdrawal_network_at(size_t index);
size_t paymos_fiat_currency_count(void);
const char *paymos_fiat_currency_at(size_t index);

/* -------------------------------------------------------------------------
 * Host Lock, Credentials, Route Validation, Query Canonicalization & Signing
 * ------------------------------------------------------------------------- */

typedef enum {
    PAYMOS_KEY_ROLE_PAYMENT = 1, /* pk_live_* / pk_test_* */
    PAYMOS_KEY_ROLE_PAYOUT = 2   /* rk_live_* / rk_test_* */
} paymos_key_role_t;

typedef enum {
    PAYMOS_KEY_ENV_LIVE = 1,    /* *_live_* */
    PAYMOS_KEY_ENV_SANDBOX = 2  /* *_test_* */
} paymos_key_env_t;

typedef struct {
    paymos_key_role_t role;
    paymos_key_env_t env;
} paymos_key_meta_t;

typedef struct {
    const char *key;
    const char *value;
} paymos_query_param_t;

typedef struct {
    char authorization[384];             /* "HMAC-SHA256 {api_key}:{base64}" */
    char request_timestamp[24];          /* "{unix_seconds}" */
    char signature[PAYMOS_HMAC_B64_SIZE];/* 44-char Base64 HMAC-SHA256 + NUL */
    char body_sha256[PAYMOS_SHA256_HEX_SIZE]; /* 64-lower-hex or "" if empty body */
} paymos_signed_headers_t;

/* Validate locked API base URL: https://api.paymos.io ONLY, unless allow_loopback_http != 0
 * which additionally permits http://127.0.0.1:<port>, http://localhost:<port>, http://[::1]:<port>. */
paymos_status_t paymos_validate_api_base_url(const char *base_url,
                                             int allow_loopback_http,
                                             char *out_normalized,
                                             size_t out_cap);

/* Validate and classify API keys / secrets / pairs. */
paymos_status_t paymos_classify_api_key(const char *api_key, paymos_key_meta_t *out_meta);
paymos_status_t paymos_validate_api_secret(const char *api_secret, paymos_key_env_t *out_env);
paymos_status_t paymos_validate_credentials(const char *api_key,
                                            const char *api_secret,
                                            paymos_key_meta_t *out_meta);
paymos_status_t paymos_validate_webhook_secret(const char *secret);

/* Path & route-vs-role/env validation (raw + up to 6 percent-decoding passes). */
paymos_status_t paymos_validate_api_path(const char *path);
int paymos_is_unsigned_route(const char *path);
paymos_status_t paymos_validate_key_for_route(const paymos_key_meta_t *meta, const char *path);

/* RFC 3986 encoding and encode-before-sort query canonicalization. */
paymos_status_t paymos_rfc3986_encode(const char *input, size_t input_len,
                                      char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_canonicalize_query(const paymos_query_param_t *params,
                                          size_t param_count,
                                          char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_canonicalize_query_string(const char *raw_query,
                                                 char *out, size_t out_cap, size_t *out_len);

/* Canonical HMAC-SHA256 request signing (empty body => "" body_hash, never sha256("")). */
paymos_status_t paymos_sign_request(const char *method,
                                    const char *path,
                                    const char *canonical_query,
                                    const uint8_t *body,
                                    size_t body_len,
                                    int64_t timestamp,
                                    const char *api_key,
                                    const char *api_secret,
                                    paymos_signed_headers_t *out_headers);

/* Hosted Checkout URL strict allowlist:
 * ONLY https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id}. */
paymos_status_t paymos_validate_invoice_id(const char *invoice_id);
paymos_status_t paymos_validate_checkout_url(const char *url,
                                             char *out_invoice_id,
                                             size_t out_id_cap);
int paymos_is_valid_checkout_url(const char *url);
paymos_status_t paymos_build_checkout_url(const char *invoice_id,
                                          int short_form,
                                          char *out_url,
                                          size_t out_cap);

/* -------------------------------------------------------------------------
 * Webhook Verification (`X-Webhook-Signature`) & RFC 9110 Header Checks
 * ------------------------------------------------------------------------- */

typedef struct {
    const char *name;
    const char *value;
} paymos_http_header_t;

typedef struct {
    int64_t now_seconds;
    int32_t tolerance_seconds;      /* 0..86400 (0 = exact timestamp match allowed) */
    const char *previous_secret;    /* Optional rotated whsec_* secret (NULL or "" if unused) */
    size_t max_body_bytes;          /* 0 => PAYMOS_DEFAULT_MAX_WEBHOOK_BYTES (1 MiB) */
} paymos_webhook_options_t;

typedef struct {
    int valid;
    paymos_status_t status;
    int64_t timestamp;
    size_t signature_count;
    int matched_sig_index;
    int matched_secret_index;
    int64_t skew_seconds;
} paymos_webhook_result_t;

/* RFC 9110 header name syntax check. */
int paymos_is_valid_rfc9110_header_name(const char *name, size_t len);

/* Extract single canonical X-Webhook-Signature header (rejects aliases, duplicates, invalid names/values). */
paymos_status_t paymos_extract_webhook_signature_header(const paymos_http_header_t *headers,
                                                        size_t header_count,
                                                        const char **out_value);

/* Constant-time webhook verification across ALL (secret, v1) pairs with zero early exit. */
paymos_webhook_result_t paymos_verify_webhook_detailed(const uint8_t *raw_body,
                                                       size_t raw_body_len,
                                                       const char *signature_header,
                                                       const char *secret,
                                                       const paymos_webhook_options_t *options);

paymos_webhook_result_t paymos_verify_webhook_headers(const uint8_t *raw_body,
                                                      size_t raw_body_len,
                                                      const paymos_http_header_t *headers,
                                                      size_t header_count,
                                                      const char *secret,
                                                      const paymos_webhook_options_t *options);

int paymos_verify_webhook(const uint8_t *raw_body,
                          size_t raw_body_len,
                          const char *signature_header,
                          const char *secret,
                          int64_t now_seconds,
                          const char *previous_secret);

/* Build canonical X-Webhook-Signature header for tests / local tooling. */
paymos_status_t paymos_sign_webhook_header(const char *secret,
                                           int64_t timestamp,
                                           const uint8_t *raw_body,
                                           size_t raw_body_len,
                                           const char *secondary_secret,
                                           char *out_header,
                                           size_t out_cap);

/* -------------------------------------------------------------------------
 * Validated Wire Payload Builders (RFC 8259 JSON)
 * ------------------------------------------------------------------------- */

typedef enum {
    PAYMOS_PRODUCTS_OMIT = 0,
    PAYMOS_PRODUCTS_NULL = 1,
    PAYMOS_PRODUCTS_ITEMS = 2
} paymos_products_mode_t;

typedef struct {
    const char *title;        /* Required: 1..200 Unicode codepoints */
    const char *description;  /* Optional: NULL or "" omitted; else 1..2000 codepoints */
    int32_t quantity;         /* Required: >= 1 */
    const char *unit_amount;  /* Required: non-negative canonical decimal string */
} paymos_invoice_product_t;

/* Strict 8-field allowlist for POST /v1/invoices. */
typedef struct {
    const char *project_id;           /* Required: prj_<id> */
    const char *amount;               /* Required: positive canonical decimal matching currency precision */
    const char *currency;             /* Required: 45 fiats, 4 stablecoins, or XAUT */
    const char *external_order_id;    /* Required: 1..128 Unicode codepoints */
    const char *network;              /* Optional: NULL/"" omitted; one of 13 deposit networks (crypto only) */
    int has_customer_fee_percent;     /* Non-zero to include customer_fee_percent (0..100) */
    int32_t customer_fee_percent;     /* 0..100 */
    const char *client_id;            /* Optional: NULL/"" omitted; 1..200 codepoints */
    paymos_products_mode_t products_mode;
    const paymos_invoice_product_t *products;
    size_t product_count;             /* 1..50 when products_mode == PAYMOS_PRODUCTS_ITEMS */
} paymos_create_invoice_req_t;

/* Strict 2-field allowlist for POST /v1/payment-channels (NO network field). */
typedef struct {
    const char *project_id;           /* Required: prj_<id> */
    const char *external_id;          /* Required: 1..128 Unicode codepoints */
} paymos_create_payment_channel_req_t;

typedef enum {
    PAYMOS_REFUND_FULL = 0,
    PAYMOS_REFUND_OVERPAYMENT = 1
} paymos_refund_mode_t;

/* Server-calculated refund for POST /v1/refunds. */
typedef struct {
    const char *invoice_id;           /* Required: inv_<id> */
    paymos_refund_mode_t mode;        /* full | overpayment */
    const char *external_order_id;    /* Required: 1..128 Unicode codepoints */
} paymos_create_refund_req_t;

/* Payout withdrawal for POST /v1/withdrawals (strictly 5 fields; >2dp allowed up to 18dp; rejects NEAR/SUI). */
typedef struct {
    const char *destination_address;  /* Required: 1..256 codepoints */
    const char *currency;             /* Required: USDT, USDC, USD1, DAI, or XAUT */
    const char *network;              /* Required: one of 11 withdrawal networks (rejects NEAR, SUI) */
    const char *amount;               /* Required: positive decimal up to 18 fractional digits */
    const char *external_order_id;    /* Required: 1..200 codepoints */
} paymos_create_withdrawal_req_t;

paymos_status_t paymos_validate_amount(const char *amount, const char *currency);
paymos_status_t paymos_json_escape_string(const char *input, size_t input_len,
                                          char *out, size_t out_cap, size_t *out_len);

paymos_status_t paymos_build_create_invoice_json(const paymos_create_invoice_req_t *req,
                                                 char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_build_cancel_invoice_json(const char *reason,
                                                 char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_build_create_payment_channel_json(const paymos_create_payment_channel_req_t *req,
                                                         char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_build_create_refund_json(const paymos_create_refund_req_t *req,
                                                char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_build_create_withdrawal_json(const paymos_create_withdrawal_req_t *req,
                                                    char *out, size_t out_cap, size_t *out_len);
paymos_status_t paymos_build_confirm_payment_json(const char *currency,
                                                  const char *network,
                                                  char *out, size_t out_cap, size_t *out_len);

/* -------------------------------------------------------------------------
 * Strictly Linear O(N) Fail-Closed Secret Redactor
 * ------------------------------------------------------------------------- */

/* Redact credentials, auth schemes, webhook v1 digests, and optional explicit secrets in O(N).
 * Always writes required byte length (excluding NUL) to *out_len if non-NULL. */
paymos_status_t paymos_redact_secrets(const char *input,
                                      size_t input_len,
                                      const char *const *extra_secrets,
                                      size_t extra_secret_count,
                                      char *out,
                                      size_t out_cap,
                                      size_t *out_len);

/* Heap-allocating convenience wrapper (free result with paymos_free()). */
char *paymos_redact_secrets_alloc(const char *input,
                                  size_t input_len,
                                  const char *const *extra_secrets,
                                  size_t extra_secret_count,
                                  size_t *out_len);

/* Strip ANSI CSI/OSC and C0/DEL/C1/U+2028/U+2029 controls (replaces CR/LF/TAB with space). */
paymos_status_t paymos_scrub_control_chars(const char *input,
                                           size_t input_len,
                                           char *out,
                                           size_t out_cap,
                                           size_t *out_len);

/* Redact, scrub controls, and truncate without ever splitting "[REDACTED]". */
paymos_status_t paymos_redact_and_truncate(const char *input,
                                           size_t input_len,
                                           size_t max_len,
                                           const char *const *extra_secrets,
                                           size_t extra_secret_count,
                                           char *out,
                                           size_t out_cap,
                                           size_t *out_len);

/* -------------------------------------------------------------------------
 * RFC 9457 ProblemDetails Model, Headers, Serializer & Parser
 * ------------------------------------------------------------------------- */

typedef struct {
    char code[65];
    char field[129];
    int has_field;
    char message[241];
} paymos_problem_field_error_t;

typedef struct {
    char type[513];
    char title[161];
    int32_t status;
    char detail[513];
    char code[65];
    int has_code;
    char field[129];
    int has_field;
    char instance[257];
    int has_instance;
    char trace_id[129];
    int has_trace_id;
    paymos_problem_field_error_t items[PAYMOS_MAX_PROBLEM_FIELD_ERRORS];
    size_t item_count;
} paymos_problem_details_t;

/* Populate mandatory RFC 9457 headers:
 *   Content-Type: application/problem+json; charset=utf-8
 *   X-Content-Type-Options: nosniff
 *   Cache-Control: no-store */
void paymos_problem_response_headers(paymos_http_header_t out_headers[3]);

int paymos_problem_is_safe_code(const char *code);
int paymos_problem_is_valid_type_uri(const char *uri);

/* Build a sanitized RFC 9457 ProblemDetails struct (scrubs secrets and controls). */
paymos_status_t paymos_problem_build(int32_t status,
                                     const char *code,
                                     const char *detail,
                                     const char *title,
                                     const char *field,
                                     const char *const *extra_secrets,
                                     size_t extra_secret_count,
                                     paymos_problem_details_t *out_problem);

/* Serialize RFC 9457 ProblemDetails to canonical JSON. */
paymos_status_t paymos_problem_to_json(const paymos_problem_details_t *problem,
                                       char *out, size_t out_cap, size_t *out_len);

/* Strictly parse an RFC 9457 ProblemDetails JSON body without external JSON libraries.
 * Preserves top-level detail/code/field separately from field_errors. */
paymos_status_t paymos_problem_parse(const char *json,
                                     size_t json_len,
                                     int32_t expected_status,
                                     const char *const *extra_secrets,
                                     size_t extra_secret_count,
                                     paymos_problem_details_t *out_problem);

/* Format a concise single-line redacted log summary. */
paymos_status_t paymos_problem_format_summary(const paymos_problem_details_t *problem,
                                              char *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* PAYMOS_H */
