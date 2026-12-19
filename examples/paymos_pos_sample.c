/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * RT-Thread POS terminal sample demonstrating zero-dependency Paymos v1
 * invoice payload construction, HMAC-SHA256 request signing, Hosted Checkout
 * QR URL validation, constant-time webhook verification, and secret redaction.
 *
 * Designed for small RT-Thread FinSH/MSH thread stacks (< 1 KB stack frame).
 */

#include "paymos.h"

#include <stdlib.h>
#include <string.h>

#if defined(__RTTHREAD__)
#include <rtthread.h>
#define PAYMOS_LOG(...) rt_kprintf(__VA_ARGS__)
#if defined(RT_USING_HEAP)
#define SAMPLE_ALLOC(sz) rt_malloc(sz)
#define SAMPLE_FREE(p)   rt_free(p)
#else
#define SAMPLE_ALLOC(sz) malloc(sz)
#define SAMPLE_FREE(p)   free(p)
#endif
#else
#include <stdio.h>
#define PAYMOS_LOG(...)  printf(__VA_ARGS__)
#define SAMPLE_ALLOC(sz) malloc(sz)
#define SAMPLE_FREE(p)   free(p)
#endif

typedef struct {
    char normalized_host[64];
    char json_body[512];
    paymos_signed_headers_t headers;
    char checkout_url[256];
    char extracted_id[PAYMOS_MAX_INVOICE_ID_LEN + 1U];
    char redacted_log[512];
} pos_demo_scratch_t;

int paymos_pos_demo(void)
{
    pos_demo_scratch_t *buf;
    paymos_create_invoice_req_t inv_req;
    paymos_invoice_product_t items[1];
    size_t json_len = 0U;
    size_t red_len = 0U;
    paymos_status_t st;
    int rc = -1;

    buf = (pos_demo_scratch_t *)SAMPLE_ALLOC(sizeof(*buf));
    if (buf == NULL) {
        PAYMOS_LOG("[paymos] out of memory\n");
        return -1;
    }
    memset(buf, 0, sizeof(*buf));

    /* 1. Lock API endpoint to the single canonical Paymos host */
    st = paymos_validate_api_base_url(PAYMOS_API_BASE_URL, 0,
                                      buf->normalized_host, sizeof(buf->normalized_host));
    if (st != PAYMOS_OK) {
        PAYMOS_LOG("[paymos] host validation failed (%d)\n", (int)st);
        goto cleanup;
    }

    /* 2. Build a validated POST /v1/invoices body (8-field allowlist) */
    memset(&inv_req, 0, sizeof(inv_req));
    items[0].title = "Espresso";
    items[0].description = "Double shot";
    items[0].quantity = 2;
    items[0].unit_amount = "3.50";

    inv_req.project_id = "prj_pos_terminal_01";
    inv_req.amount = "7.00";
    inv_req.currency = "USD";
    inv_req.external_order_id = "pos-receipt-00042";
    inv_req.products_mode = PAYMOS_PRODUCTS_ITEMS;
    inv_req.products = items;
    inv_req.product_count = 1U;

    st = paymos_build_create_invoice_json(&inv_req, buf->json_body, sizeof(buf->json_body), &json_len);
    if (st != PAYMOS_OK) {
        PAYMOS_LOG("[paymos] invoice payload validation failed (%d)\n", (int)st);
        goto cleanup;
    }

    /* 3. Sign POST /v1/invoices with Sandbox test credentials (replace with device key store) */
    st = paymos_sign_request("POST",
                             PAYMOS_PATH_INVOICES,
                             "",
                             (const uint8_t *)buf->json_body,
                             json_len,
                             1700000000,
                             "pk_test_key",
                             "sk_test_secret",
                             &buf->headers);
    if (st != PAYMOS_OK) {
        PAYMOS_LOG("[paymos] request signing failed (%d)\n", (int)st);
        goto cleanup;
    }

    /* 4. Validate Hosted Checkout URL before rendering on POS QR display */
    st = paymos_build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX", 0,
                                   buf->checkout_url, sizeof(buf->checkout_url));
    if (st == PAYMOS_OK) {
        st = paymos_validate_checkout_url(buf->checkout_url,
                                          buf->extracted_id, sizeof(buf->extracted_id));
    }
    if (st != PAYMOS_OK) {
        PAYMOS_LOG("[paymos] checkout URL validation failed (%d)\n", (int)st);
        goto cleanup;
    }

    /* 5. Verify an inbound X-Webhook-Signature header in constant time */
    {
        const char *webhook_body =
            "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,"
            "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";
        const char *webhook_hdr =
            "t=1700000000,"
            "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
            "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        int verified = paymos_verify_webhook((const uint8_t *)webhook_body,
                                             strlen(webhook_body),
                                             webhook_hdr,
                                             "whsec_test_secret",
                                             1700000000,
                                             NULL);
        PAYMOS_LOG("[paymos] host=%s checkout=%s webhook_verified=%d\n",
                   buf->normalized_host, buf->checkout_url, verified);
    }

    /* 6. Always scrub headers/diagnostics before writing to UART/flash logs */
    if (paymos_redact_secrets(buf->headers.authorization, strlen(buf->headers.authorization),
                              NULL, 0U, buf->redacted_log, sizeof(buf->redacted_log), &red_len) == PAYMOS_OK) {
        PAYMOS_LOG("[paymos] Authorization (redacted): %s\n", buf->redacted_log);
        PAYMOS_LOG("[paymos] X-Request-Timestamp: %s\n", buf->headers.request_timestamp);
    }

    rc = 0;

cleanup:
    paymos_secure_zero(buf, sizeof(*buf));
    SAMPLE_FREE(buf);
    return rc;
}

#if defined(__RTTHREAD__) && defined(RT_USING_FINSH) && defined(FINSH_USING_MSH)
MSH_CMD_EXPORT(paymos_pos_demo, Run Paymos POS signing and webhook verification sample);
#endif
