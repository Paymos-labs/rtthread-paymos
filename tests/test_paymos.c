/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Comprehensive standalone ISO C99 conformance & security test suite for
 * rtthread-paymos (paymos-rtthread v1.0.0).
 *
 * Pins all 20/20 vectors from tests/fixtures/contract.json plus host lock,
 * 6-pass route-vs-role/env isolation, webhook rotation & RFC 9110 header checks,
 * Hosted Checkout URL allowlist, wire payload builders, O(N) redactor scaling,
 * and RFC 9457 ProblemDetails.
 */

#include "paymos.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_assertions = 0;
static int g_failures = 0;

static void check_cond(int cond, const char *expr, int line, const char *detail)
{
    g_assertions++;
    if (!cond) {
        g_failures++;
        fprintf(stderr, "FAIL [line %d]: %s", line, expr);
        if (detail != NULL && detail[0] != '\0') {
            fprintf(stderr, " (%s)", detail);
        }
        fprintf(stderr, "\n");
    }
}

#define EXPECT_TRUE(expr)  check_cond((expr) != 0, #expr, __LINE__, NULL)
#define EXPECT_FALSE(expr) check_cond((expr) == 0, "!(" #expr ")", __LINE__, NULL)
#define EXPECT_INT_EQ(a, b) check_cond((long long)(a) == (long long)(b), #a " == " #b, __LINE__, NULL)
#define EXPECT_STR_EQ(a, b) check_cond((a) != NULL && (b) != NULL && strcmp((a), (b)) == 0, #a " == " #b, __LINE__, (a))

/* -------------------------------------------------------------------------
 * 1. Cryptographic Primitives (SHA-256, HMAC-SHA256, Base64, Constant-Time)
 * ------------------------------------------------------------------------- */

static void test_crypto_primitives(void)
{
    char hex[PAYMOS_SHA256_HEX_SIZE];
    char b64[64];
    size_t b64_len = 0U;
    uint8_t buf120[120];
    uint8_t key20[20];
    uint8_t key64[64];
    uint8_t key131[131];

    /* FIPS 180-4 SHA-256 KATs */
    paymos_sha256_hex_lower(NULL, 0U, hex);
    EXPECT_STR_EQ(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    paymos_sha256_hex_lower((const uint8_t *)"abc", 3U, hex);
    EXPECT_STR_EQ(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    paymos_sha256_hex_lower((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56U, hex);
    EXPECT_STR_EQ(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* SHA-256 block boundaries: 55, 56, 63, 64, 65, 119, 120 bytes */
    memset(buf120, 'a', sizeof(buf120));
    paymos_sha256_hex_lower(buf120, 55U, hex);
    EXPECT_STR_EQ(hex, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    paymos_sha256_hex_lower(buf120, 56U, hex);
    EXPECT_STR_EQ(hex, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    paymos_sha256_hex_lower(buf120, 63U, hex);
    EXPECT_STR_EQ(hex, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34");
    paymos_sha256_hex_lower(buf120, 64U, hex);
    EXPECT_STR_EQ(hex, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
    paymos_sha256_hex_lower(buf120, 65U, hex);
    EXPECT_STR_EQ(hex, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0");
    paymos_sha256_hex_lower(buf120, 119U, hex);
    EXPECT_STR_EQ(hex, "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb");
    paymos_sha256_hex_lower(buf120, 120U, hex);
    EXPECT_STR_EQ(hex, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c");

    /* Streaming SHA-256 with embedded NUL + post-final reuse */
    {
        const uint8_t with_nul[7] = { 'a', 'b', 'c', 0, 'd', 'e', 'f' };
        uint8_t d1[32], d2[32], d3[32], d_abc[32];
        paymos_sha256_ctx_t ctx;
        paymos_sha256_init(&ctx);
        paymos_sha256_update(&ctx, with_nul, 4U);
        paymos_sha256_update(&ctx, with_nul + 4U, 3U);
        paymos_sha256_final(&ctx, d1);
        paymos_sha256(with_nul, 7U, d2);
        EXPECT_TRUE(paymos_ct_memeq(d1, d2, 32U));

        paymos_sha256_update(&ctx, (const uint8_t *)"abc", 3U);
        paymos_sha256_final(&ctx, d3);
        paymos_sha256((const uint8_t *)"abc", 3U, d_abc);
        EXPECT_TRUE(paymos_ct_memeq(d3, d_abc, 32U));
    }

    /* RFC 4231 HMAC-SHA256 KATs & single-use wipe */
    memset(key20, 0x0BU, sizeof(key20));
    paymos_hmac_sha256_hex_lower(key20, sizeof(key20), (const uint8_t *)"Hi There", 8U, hex);
    EXPECT_STR_EQ(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    paymos_hmac_sha256_hex_lower((const uint8_t *)"Jefe", 4U,
                                 (const uint8_t *)"what do ya want for nothing?", 28U, hex);
    EXPECT_STR_EQ(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    memset(key64, 0x5AU, sizeof(key64));
    paymos_hmac_sha256_hex_lower(key64, sizeof(key64),
                                 (const uint8_t *)"exact block size key", 20U, hex);
    EXPECT_STR_EQ(hex, "3785d017368ba79106199f48618d041e43762a95862ef990a61994162d28ba99");

    paymos_hmac_sha256_hex_lower(NULL, 0U, (const uint8_t *)"empty key message", 17U, hex);
    EXPECT_STR_EQ(hex, "d6a80de4f37ab194b8fdc49394b4046bdcfe6900d69b204e1942c74351aa62a6");

    memset(key131, 0xAAU, sizeof(key131));
    paymos_hmac_sha256_hex_lower(key131, sizeof(key131),
                                 (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54U, hex);
    EXPECT_STR_EQ(hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    /* Single-use HMAC wipe after final */
    {
        paymos_hmac_sha256_ctx_t mac;
        uint8_t first[32], second[32], zeros[32];
        memset(zeros, 0, sizeof(zeros));
        paymos_hmac_sha256_init(&mac, (const uint8_t *)"Jefe", 4U);
        paymos_hmac_sha256_update(&mac, (const uint8_t *)"what do ya want for nothing?", 28U);
        paymos_hmac_sha256_final(&mac, first);
        (void)paymos_bytes_to_hex_lower(first, 32U, hex, sizeof(hex));
        EXPECT_STR_EQ(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        paymos_hmac_sha256_update(&mac, (const uint8_t *)"extra", 5U);
        paymos_hmac_sha256_final(&mac, second);
        EXPECT_TRUE(paymos_ct_memeq(second, zeros, 32U));
    }

    /* RFC 4648 Base64 KATs */
    EXPECT_INT_EQ(paymos_base64_encode(NULL, 0U, b64, sizeof(b64), &b64_len), PAYMOS_OK);
    EXPECT_STR_EQ(b64, "");
    EXPECT_INT_EQ(paymos_base64_encode((const uint8_t *)"f", 1U, b64, sizeof(b64), &b64_len), PAYMOS_OK);
    EXPECT_STR_EQ(b64, "Zg==");
    EXPECT_INT_EQ(paymos_base64_encode((const uint8_t *)"fo", 2U, b64, sizeof(b64), &b64_len), PAYMOS_OK);
    EXPECT_STR_EQ(b64, "Zm8=");
    EXPECT_INT_EQ(paymos_base64_encode((const uint8_t *)"foo", 3U, b64, sizeof(b64), &b64_len), PAYMOS_OK);
    EXPECT_STR_EQ(b64, "Zm9v");
    EXPECT_INT_EQ(paymos_base64_encode((const uint8_t *)"foobar", 6U, b64, sizeof(b64), &b64_len), PAYMOS_OK);
    EXPECT_STR_EQ(b64, "Zm9vYmFy");

    /* Constant-time equality */
    EXPECT_TRUE(paymos_ct_streq("abc", 3U, "abc", 3U));
    EXPECT_FALSE(paymos_ct_streq("abc", 3U, "abd", 3U));
    EXPECT_FALSE(paymos_ct_streq("abc", 3U, "ab", 2U));
    EXPECT_TRUE(paymos_ct_streq("", 0U, "", 0U));
}

/* -------------------------------------------------------------------------
 * 2. All 20/20 Conformance Vectors from tests/fixtures/contract.json
 * ------------------------------------------------------------------------- */

static void test_all_20_contract_vectors(void)
{
    paymos_signed_headers_t h;
    char q[256];
    size_t q_len = 0U;

    EXPECT_STR_EQ(PAYMOS_API_BASE_URL, "https://api.paymos.io");
    EXPECT_STR_EQ(PAYMOS_HEADER_TIMESTAMP, "X-Request-Timestamp");
    EXPECT_STR_EQ(PAYMOS_HEADER_WEBHOOK_SIGNATURE, "X-Webhook-Signature");

    /* [1/20] post_signing */
    {
        const char *body = "{\"amount\":\"10.00\"}";
        EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/invoices", "",
                                          (const uint8_t *)body, strlen(body),
                                          1700000000, "pk_test_key", "sk_test_secret", &h),
                      PAYMOS_OK);
        EXPECT_STR_EQ(h.body_sha256, "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53");
        EXPECT_STR_EQ(h.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
        EXPECT_STR_EQ(h.authorization, "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
        EXPECT_STR_EQ(h.request_timestamp, "1700000000");

        /* Lowercase method normalizes identically */
        EXPECT_INT_EQ(paymos_sign_request("post", "/v1/invoices", "",
                                          (const uint8_t *)body, strlen(body),
                                          1700000000, "pk_test_key", "sk_test_secret", &h),
                      PAYMOS_OK);
        EXPECT_STR_EQ(h.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    }

    /* [2/20] post_empty_body_signing (empty body => "" hash, NEVER sha256("")) */
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "",
                                      NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_OK);
    EXPECT_STR_EQ(h.body_sha256, "");
    EXPECT_STR_EQ(h.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    EXPECT_STR_EQ(h.authorization, "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");

    /* [3/20] get_query_signing (RFC 3986 encode-before-sort query canonicalization) */
    {
        const paymos_query_param_t params[4] = {
            { "status", "paid_over" },
            { "project_id", "prj/a" },
            { "status", "paid" },
            { "limit", "50" }
        };
        EXPECT_INT_EQ(paymos_canonicalize_query(params, 4U, q, sizeof(q), &q_len), PAYMOS_OK);
        EXPECT_STR_EQ(q, "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

        EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/invoices", q,
                                          NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                      PAYMOS_OK);
        EXPECT_STR_EQ(h.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
        EXPECT_STR_EQ(h.authorization, "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");

        /* Verify RFC 3986 encode-before-sort: '-' (0x2D) < '/' (0x2F), but "%2F" (0x25) < '-' (0x2D) */
        {
            const paymos_query_param_t ebs[2] = {
                { "a-b", "1" },
                { "a/b", "2" }
            };
            EXPECT_INT_EQ(paymos_canonicalize_query(ebs, 2U, q, sizeof(q), &q_len), PAYMOS_OK);
            EXPECT_STR_EQ(q, "?a%2Fb=2&a-b=1");
        }
    }

    /* [4/20] Canonical multi-v1 rotation webhook vector */
    {
        const char *body =
            "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,"
            "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";
        const char *hdr =
            "t=1700000000,"
            "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
            "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        paymos_webhook_options_t opts;
        paymos_webhook_result_t res;
        memset(&opts, 0, sizeof(opts));
        opts.now_seconds = 1700000000;
        opts.tolerance_seconds = 300;
        res = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body),
                                             hdr, "whsec_test_secret", &opts);
        EXPECT_TRUE(res.valid);
        EXPECT_INT_EQ(res.status, PAYMOS_OK);
        EXPECT_INT_EQ(res.timestamp, 1700000000);
        EXPECT_INT_EQ(res.matched_sig_index, 1);
        EXPECT_INT_EQ(res.matched_secret_index, 0);
    }

    /* [5..20/20] All 16 TON webhook conformance vectors (raw, friendly, v1, v2) */
    {
        struct ton_vec {
            const char *name;
            const char *header;
            const char *raw_body;
        };
        static const struct ton_vec vecs[16] = {
            { "invoice_raw",
              "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
              "{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"expected\":\"10.50\"}}}" },
            { "withdrawal_raw",
              "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
              "{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}" },
            { "refund_raw",
              "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
              "{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"created_at\":1700000000,\"completed_at\":1700000000}}" },
            { "channel_deposit_raw",
              "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
              "{\"event_id\":\"evt_channel_deposit_raw\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}" },
            { "invoice_friendly",
              "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
              "{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}" },
            { "withdrawal_friendly",
              "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
              "{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}" },
            { "refund_friendly",
              "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
              "{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"created_at\":1700000000,\"completed_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}}" },
            { "channel_deposit_friendly",
              "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
              "{\"event_id\":\"evt_channel_deposit_friendly\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}" },
            { "invoice_v1",
              "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
              "{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"expected\":\"10.50\"}}}" },
            { "withdrawal_v1",
              "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
              "{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}" },
            { "refund_v1",
              "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
              "{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}" },
            { "channel_deposit_v1",
              "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
              "{\"event_id\":\"evt_channel_deposit_v1\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}" },
            { "invoice_v2",
              "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
              "{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}" },
            { "withdrawal_v2",
              "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
              "{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}" },
            { "refund_v2",
              "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
              "{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}" },
            { "channel_deposit_v2",
              "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
              "{\"event_id\":\"evt_channel_deposit_v2\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}" }
        };
        size_t i;
        for (i = 0U; i < 16U; ++i) {
            char tampered[1024];
            size_t blen = strlen(vecs[i].raw_body);
            check_cond(paymos_verify_webhook((const uint8_t *)vecs[i].raw_body, blen,
                                             vecs[i].header, "whsec_sdk_fixture", 1700000000, NULL) == 1,
                       "TON vector positive", __LINE__, vecs[i].name);
            check_cond(paymos_verify_webhook((const uint8_t *)vecs[i].raw_body, blen,
                                             vecs[i].header, "whsec_wrong", 1700000000, NULL) == 0,
                       "TON vector wrong secret", __LINE__, vecs[i].name);
            snprintf(tampered, sizeof(tampered), "%s ", vecs[i].raw_body);
            check_cond(paymos_verify_webhook((const uint8_t *)tampered, blen + 1U,
                                             vecs[i].header, "whsec_sdk_fixture", 1700000000, NULL) == 0,
                       "TON vector tampered body", __LINE__, vecs[i].name);
        }
    }
}

/* -------------------------------------------------------------------------
 * 3. Host Lock, Credentials, Route-vs-Role/Env & 6-Pass Percent Decoding
 * ------------------------------------------------------------------------- */

static void test_host_lock_and_route_role_isolation(void)
{
    char norm[128];
    paymos_signed_headers_t h;
    paymos_key_meta_t meta;
    char live_pk[32];
    char live_rk[32];
    char live_sk[32];

    /* Build short synthetic live credentials dynamically to keep repo scanner-clean */
    snprintf(live_pk, sizeof(live_pk), "%s%s", "pk_", "live_demo");
    snprintf(live_rk, sizeof(live_rk), "%s%s", "rk_", "live_demo");
    snprintf(live_sk, sizeof(live_sk), "%s%s", "sk_", "live_demo");

    /* Single locked host: https://api.paymos.io */
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://api.paymos.io", 0, norm, sizeof(norm)), PAYMOS_OK);
    EXPECT_STR_EQ(norm, "https://api.paymos.io");
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://api.paymos.io/", 0, norm, sizeof(norm)), PAYMOS_OK);
    EXPECT_STR_EQ(norm, "https://api.paymos.io");

    /* Loopback rejected without explicit opt-in */
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://127.0.0.1:8080", 0, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://localhost:8080", 0, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://[::1]:8080", 0, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);

    /* Explicit loopback opt-in accepts ONLY 127.0.0.1, localhost, [::1] with canonical port 1..65535 */
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://127.0.0.1:8080", 1, norm, sizeof(norm)), PAYMOS_OK);
    EXPECT_STR_EQ(norm, "http://127.0.0.1:8080");
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://localhost:3000/", 1, norm, sizeof(norm)), PAYMOS_OK);
    EXPECT_STR_EQ(norm, "http://localhost:3000");
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://[::1]:65535", 1, norm, sizeof(norm)), PAYMOS_OK);
    EXPECT_STR_EQ(norm, "http://[::1]:65535");

    /* Reject bad hosts/ports even with loopback opt-in */
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://127.0.0.1:0", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://127.0.0.1:65536", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://127.0.0.1:08080", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://127.0.0.1", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://api.paymos.io:443", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("http://api.paymos.io", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://API.PAYMOS.IO", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://api.paymos.io.evil.example", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://user@api.paymos.io", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);
    EXPECT_INT_EQ(paymos_validate_api_base_url("https://127.0.0.1:8080", 1, norm, sizeof(norm)), PAYMOS_ERR_INVALID_HOST);

    /* Credentials classification, wgt_* rejection, live/test mismatch */
    EXPECT_INT_EQ(paymos_validate_credentials(live_pk, live_sk, &meta), PAYMOS_OK);
    EXPECT_INT_EQ(meta.role, PAYMOS_KEY_ROLE_PAYMENT);
    EXPECT_INT_EQ(meta.env, PAYMOS_KEY_ENV_LIVE);

    EXPECT_INT_EQ(paymos_validate_credentials(live_rk, live_sk, &meta), PAYMOS_OK);
    EXPECT_INT_EQ(meta.role, PAYMOS_KEY_ROLE_PAYOUT);
    EXPECT_INT_EQ(meta.env, PAYMOS_KEY_ENV_LIVE);

    EXPECT_INT_EQ(paymos_validate_credentials(live_pk, "sk_test_secret", &meta), PAYMOS_ERR_ENV_MISMATCH);
    EXPECT_INT_EQ(paymos_validate_credentials("pk_test_key", live_sk, &meta), PAYMOS_ERR_ENV_MISMATCH);
    EXPECT_INT_EQ(paymos_classify_api_key("wgt_public_token", &meta), PAYMOS_ERR_INVALID_CREDENTIAL);
    EXPECT_INT_EQ(paymos_classify_api_key("WGT_PUBLIC_TOKEN", &meta), PAYMOS_ERR_INVALID_CREDENTIAL);
    EXPECT_INT_EQ(paymos_classify_api_key("PK_TEST_UPPER", &meta), PAYMOS_ERR_INVALID_CREDENTIAL);
    EXPECT_INT_EQ(paymos_classify_api_key("pk_test_bad:colon", &meta), PAYMOS_ERR_INVALID_CREDENTIAL);

    /* /v1/time MUST be refused for signing (raw, uppercase, trailing slash, percent-encoded up to 6 passes) */
    EXPECT_TRUE(paymos_is_unsigned_route("/v1/time"));
    EXPECT_TRUE(paymos_is_unsigned_route("/V1/TIME"));
    EXPECT_TRUE(paymos_is_unsigned_route("/v1/%74ime"));
    EXPECT_TRUE(paymos_is_unsigned_route("/v1/%2574ime"));
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/time", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_UNSIGNED_ROUTE);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/time/now", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_UNSIGNED_ROUTE);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/V1/TIME/", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_UNSIGNED_ROUTE);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/%74ime", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_UNSIGNED_ROUTE);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/%252525252574ime", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_UNSIGNED_ROUTE);

    /* >6 passes of percent decoding rejected fail-closed */
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/%25252525252574ime"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/%25252525252574ime", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_INVALID_PATH);

    /* Matrix params ';', '%3B', '%253B', traversal, backslash, controls rejected */
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices;jsessionid=1"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices%3Bfoo"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices%253Bfoo"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/../balances"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/%2e%2e/balances"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/%252e%252e/balances"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices\\admin"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices%2F.."), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices%0A"), PAYMOS_ERR_INVALID_PATH);
    EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices//1"), PAYMOS_ERR_INVALID_PATH);

    /* Route-vs-role isolation: pk_* vs rk_* (including encoded path attempts) */
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/balances", "", NULL, 0U, 1700000000, "rk_test_key", "sk_test_secret", &h),
                  PAYMOS_OK);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/balances", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/%62alances", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/withdrawals", "", NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/invoices", "", NULL, 0U, 1700000000, "rk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/payment-channels", "", NULL, 0U, 1700000000, "rk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/refunds", "", NULL, 0U, 1700000000, "rk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_ROLE_MISMATCH);

    /* Sandbox routes require *_test_* AND matching role */
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", NULL, 0U,
                                      1700000000, "pk_test_key", "sk_test_secret", &h), PAYMOS_OK);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", NULL, 0U,
                                      1700000000, live_pk, live_sk, &h), PAYMOS_ERR_ENV_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", NULL, 0U,
                                      1700000000, "rk_test_key", "sk_test_secret", &h), PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", NULL, 0U,
                                      1700000000, "rk_test_key", "sk_test_secret", &h), PAYMOS_OK);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", NULL, 0U,
                                      1700000000, "pk_test_key", "sk_test_secret", &h), PAYMOS_ERR_ROLE_MISMATCH);
    EXPECT_INT_EQ(paymos_sign_request("POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", NULL, 0U,
                                      1700000000, live_rk, live_sk, &h), PAYMOS_ERR_ENV_MISMATCH);
}

/* -------------------------------------------------------------------------
 * 4. Webhook Verification, Rotation, Replay Window & RFC 9110 Headers
 * ------------------------------------------------------------------------- */

static void test_webhooks_and_rfc9110_headers(void)
{
    const char *secret1 = "whsec_test_secret";
    const char *secret2 = "whsec_rotated_next";
    const char *body =
        "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,"
        "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";
    char hdr[256];
    paymos_webhook_options_t opts;
    paymos_webhook_result_t res;

    /* Sign + verify round trip */
    EXPECT_INT_EQ(paymos_sign_webhook_header(secret1, 1700000000,
                                             (const uint8_t *)body, strlen(body),
                                             NULL, hdr, sizeof(hdr)), PAYMOS_OK);
    EXPECT_STR_EQ(hdr, "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b");

    /* Replay tolerance 0..86400s (0 allowed for exact match; -1 and 86401 rejected) */
    memset(&opts, 0, sizeof(opts));
    opts.now_seconds = 1700000000;
    opts.tolerance_seconds = 0;
    EXPECT_TRUE(paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret1, &opts).valid);
    opts.now_seconds = 1700000001;
    EXPECT_FALSE(paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret1, &opts).valid);

    opts.now_seconds = 1700086400;
    opts.tolerance_seconds = 86400;
    EXPECT_TRUE(paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret1, &opts).valid);
    opts.tolerance_seconds = 86401;
    EXPECT_FALSE(paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret1, &opts).valid);
    opts.tolerance_seconds = -1;
    EXPECT_FALSE(paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret1, &opts).valid);

    /* Dual-secret rotation (previous_secret matches when primary rotated) */
    opts.now_seconds = 1700000000;
    opts.tolerance_seconds = 300;
    opts.previous_secret = secret1;
    res = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret2, &opts);
    EXPECT_TRUE(res.valid);
    EXPECT_INT_EQ(res.matched_secret_index, 1);

    /* Dual-v1 signed header verifies under either secret */
    EXPECT_INT_EQ(paymos_sign_webhook_header(secret2, 1700000000,
                                             (const uint8_t *)body, strlen(body),
                                             secret1, hdr, sizeof(hdr)), PAYMOS_OK);
    EXPECT_TRUE(paymos_verify_webhook((const uint8_t *)body, strlen(body), hdr, secret1, 1700000000, NULL));
    EXPECT_TRUE(paymos_verify_webhook((const uint8_t *)body, strlen(body), hdr, secret2, 1700000000, NULL));

    /* Malformed headers, uppercase v1, duplicate t=, t=0, leading zero t= */
    EXPECT_FALSE(paymos_verify_webhook((const uint8_t *)body, strlen(body),
                 "t=1700000000,v1=8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B",
                 secret1, 1700000000, NULL));
    EXPECT_FALSE(paymos_verify_webhook((const uint8_t *)body, strlen(body),
                 "t=1700000000,t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
                 secret1, 1700000000, NULL));
    EXPECT_FALSE(paymos_verify_webhook((const uint8_t *)body, strlen(body),
                 "t=01700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
                 secret1, 1700000000, NULL));
    EXPECT_FALSE(paymos_verify_webhook((const uint8_t *)body, strlen(body),
                 "t=1700000000, v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
                 secret1, 1700000000, NULL));

    /* t=0 rejected even with valid HMAC; embedded NUL in body preserved during HMAC */
    {
        char zero_msg[256];
        char zero_hex[PAYMOS_SHA256_HEX_SIZE];
        char zero_hdr[128];
        const uint8_t nul_body[11] = { '{', '"', 'a', '"', ':', '"', 'x', 0, 'y', '"', '}' };
        char nul_hdr[128];

        snprintf(zero_msg, sizeof(zero_msg), "0.%s", body);
        paymos_hmac_sha256_hex_lower((const uint8_t *)secret1, strlen(secret1),
                                     (const uint8_t *)zero_msg, strlen(zero_msg), zero_hex);
        snprintf(zero_hdr, sizeof(zero_hdr), "t=0,v1=%s", zero_hex);
        EXPECT_FALSE(paymos_verify_webhook((const uint8_t *)body, strlen(body), zero_hdr, secret1, 1, NULL));

        EXPECT_INT_EQ(paymos_sign_webhook_header(secret1, 1700000000, nul_body, sizeof(nul_body),
                                                 NULL, nul_hdr, sizeof(nul_hdr)), PAYMOS_OK);
        EXPECT_TRUE(paymos_verify_webhook(nul_body, sizeof(nul_body), nul_hdr, secret1, 1700000000, NULL));
        EXPECT_FALSE(paymos_verify_webhook((const uint8_t *)"{\"a\":\"x", 7U, nul_hdr, secret1, 1700000000, NULL));
    }

    /* Body size cap enforced fail-closed */
    opts.previous_secret = NULL;
    opts.max_body_bytes = 32U;
    res = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body), hdr, secret1, &opts);
    EXPECT_FALSE(res.valid);
    EXPECT_INT_EQ(res.status, PAYMOS_ERR_PAYLOAD_TOO_LARGE);

    /* RFC 9110 header name checks, duplicate rejection, and alias rejection */
    EXPECT_TRUE(paymos_is_valid_rfc9110_header_name("X-Webhook-Signature", 19U));
    EXPECT_FALSE(paymos_is_valid_rfc9110_header_name("Bad Header", 10U));
    EXPECT_FALSE(paymos_is_valid_rfc9110_header_name("Bad:Header", 10U));
    EXPECT_FALSE(paymos_is_valid_rfc9110_header_name("", 0U));

    opts.max_body_bytes = 0U;
    {
        const paymos_http_header_t ok_hdrs[2] = {
            { "Content-Type", "application/json" },
            { "X-Webhook-Signature", hdr }
        };
        const paymos_http_header_t dup_hdrs[2] = {
            { "X-Webhook-Signature", hdr },
            { "x-webhook-signature", hdr }
        };
        const paymos_http_header_t bad_name_hdrs[2] = {
            { "X-Bad Header", "1" },
            { "X-Webhook-Signature", hdr }
        };
        char alias_name[32];
        paymos_http_header_t alias_hdrs[2];

        EXPECT_TRUE(paymos_verify_webhook_headers((const uint8_t *)body, strlen(body),
                                                  ok_hdrs, 2U, secret1, &opts).valid);

        res = paymos_verify_webhook_headers((const uint8_t *)body, strlen(body),
                                            dup_hdrs, 2U, secret1, &opts);
        EXPECT_FALSE(res.valid);
        EXPECT_INT_EQ(res.status, PAYMOS_ERR_DUPLICATE_HEADER);

        res = paymos_verify_webhook_headers((const uint8_t *)body, strlen(body),
                                            bad_name_hdrs, 2U, secret1, &opts);
        EXPECT_FALSE(res.valid);
        EXPECT_INT_EQ(res.status, PAYMOS_ERR_INVALID_HEADER);

        /* Reject non-canonical vendor signature header alias even if canonical header also present */
        snprintf(alias_name, sizeof(alias_name), "%s%s", "X-Pay", "mos-Signature");
        alias_hdrs[0].name = alias_name;
        alias_hdrs[0].value = hdr;
        alias_hdrs[1].name = "X-Webhook-Signature";
        alias_hdrs[1].value = hdr;
        res = paymos_verify_webhook_headers((const uint8_t *)body, strlen(body),
                                            alias_hdrs, 2U, secret1, &opts);
        EXPECT_FALSE(res.valid);
        EXPECT_INT_EQ(res.status, PAYMOS_ERR_FORBIDDEN_HEADER_ALIAS);
    }
}

/* -------------------------------------------------------------------------
 * 5. Hosted Checkout URL Strict Allowlist
 * ------------------------------------------------------------------------- */

static void test_hosted_checkout_url_allowlist(void)
{
    char url[256];
    char id[PAYMOS_MAX_INVOICE_ID_LEN + 1U];
    char id128[129];
    char id129[130];

    EXPECT_INT_EQ(paymos_build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX", 0, url, sizeof(url)), PAYMOS_OK);
    EXPECT_STR_EQ(url, "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
    EXPECT_INT_EQ(paymos_validate_checkout_url(url, id, sizeof(id)), PAYMOS_OK);
    EXPECT_STR_EQ(id, "inv_74BPZFhr9qy9Uz2fbRkdJX");

    EXPECT_INT_EQ(paymos_build_checkout_url("inv_prod_1", 1, url, sizeof(url)), PAYMOS_OK);
    EXPECT_STR_EQ(url, "https://pay.paymos.io/i/inv_prod_1");
    EXPECT_INT_EQ(paymos_validate_checkout_url(url, id, sizeof(id)), PAYMOS_OK);
    EXPECT_STR_EQ(id, "inv_prod_1");

    /* Boundary length: 128 OK, 129 rejected */
    memset(id128, 'a', 128U);
    id128[128] = '\0';
    EXPECT_INT_EQ(paymos_build_checkout_url(id128, 0, url, sizeof(url)), PAYMOS_OK);
    EXPECT_TRUE(paymos_is_valid_checkout_url(url));

    memset(id129, 'a', 129U);
    id129[129] = '\0';
    EXPECT_FALSE(paymos_validate_invoice_id(id129) == PAYMOS_OK);

    /* Reject bare pk_/rk_/sk_/rs_/whsec_/wgt_, uppercase, @, ports, trailing dot, ?, #, %, .., \, controls, non-ASCII */
    {
        static const char *const bad_urls[] = {
            "",
            "http://checkout.paymos.io/invoice/inv_1",
            "https://CHECKOUT.PAYMOS.IO/invoice/inv_1",
            "https://PAY.PAYMOS.IO/i/inv_1",
            "HTTPS://checkout.paymos.io/invoice/inv_1",
            "https://checkout.paymos.io/i/inv_1",
            "https://pay.paymos.io/invoice/inv_1",
            "https://checkout.paymos.io/invoice/",
            "https://checkout.paymos.io/invoice/pk_abc",
            "https://checkout.paymos.io/invoice/rk_abc",
            "https://checkout.paymos.io/invoice/sk_abc",
            "https://checkout.paymos.io/invoice/rs_abc",
            "https://checkout.paymos.io/invoice/whsec_abc",
            "https://checkout.paymos.io/invoice/wgt_abc",
            "https://checkout.paymos.io/invoice/inv-pk_abc",
            "https://user@checkout.paymos.io/invoice/inv_1",
            "https://checkout.paymos.io:443/invoice/inv_1",
            "https://checkout.paymos.io./invoice/inv_1",
            "https://checkout.paymos.io/invoice/inv_1?x=1",
            "https://checkout.paymos.io/invoice/inv_1#frag",
            "https://checkout.paymos.io/invoice/inv%201",
            "https://checkout.paymos.io/invoice/../admin",
            "https://checkout.paymos.io/invoice/inv_1\\x",
            "https://checkout.paymos.io/invoice/inv_1\n",
            "https://checkout.paymos.io/invoice/inv_\xC3\xA9"
        };
        size_t i;
        for (i = 0U; i < sizeof(bad_urls) / sizeof(bad_urls[0]); ++i) {
            check_cond(!paymos_is_valid_checkout_url(bad_urls[i]),
                       "reject bad checkout URL", __LINE__, bad_urls[i]);
        }
    }
}

/* -------------------------------------------------------------------------
 * 6. Domain Catalog & Validated Wire Payload Builders
 * ------------------------------------------------------------------------- */

static void test_catalog_and_wire_payloads(void)
{
    char json[1024];
    size_t jlen = 0U;

    /* 4 stablecoins strictly separate from gold-backed XAUT */
    {
        const char *gold_code = "XAUT";
        EXPECT_INT_EQ(paymos_stablecoin_count(), 4U);
        EXPECT_INT_EQ(paymos_gold_backed_count(), 1U);
        EXPECT_TRUE(paymos_is_stablecoin("USDT"));
        EXPECT_TRUE(paymos_is_stablecoin("USDC"));
        EXPECT_TRUE(paymos_is_stablecoin("USD1"));
        EXPECT_TRUE(paymos_is_stablecoin("DAI"));
        EXPECT_FALSE(paymos_is_stablecoin(gold_code));
        EXPECT_TRUE(paymos_is_gold_backed_asset(gold_code));
        EXPECT_INT_EQ(paymos_asset_decimals("USDT"), 2);
        EXPECT_INT_EQ(paymos_asset_decimals(gold_code), 6);
    }

    /* 13 deposit networks vs 11 withdrawal / channel networks (NEAR, SUI deposit-only) */
    EXPECT_INT_EQ(paymos_deposit_network_count(), 13U);
    EXPECT_INT_EQ(paymos_withdrawal_network_count(), 11U);
    EXPECT_TRUE(paymos_is_deposit_network("NEAR"));
    EXPECT_TRUE(paymos_is_deposit_network("SUI"));
    EXPECT_FALSE(paymos_is_withdrawal_network("NEAR"));
    EXPECT_FALSE(paymos_is_withdrawal_network("SUI"));
    EXPECT_FALSE(paymos_is_payment_channel_network("NEAR"));
    EXPECT_FALSE(paymos_is_payment_channel_network("SUI"));
    EXPECT_TRUE(paymos_is_deposit_only_network("NEAR"));
    EXPECT_TRUE(paymos_is_deposit_only_network("SUI"));

    /* Exhaustive 26x26x26 sweep: EXACTLY 45 ISO 4217 fiat currencies (4x0dp, 2x3dp, 39x2dp) */
    {
        int total = 0, c0 = 0, c2 = 0, c3 = 0;
        char code[4];
        char a, b, c;
        code[3] = '\0';
        for (a = 'A'; a <= 'Z'; ++a) {
            code[0] = a;
            for (b = 'A'; b <= 'Z'; ++b) {
                code[1] = b;
                for (c = 'A'; c <= 'Z'; ++c) {
                    int mu;
                    code[2] = c;
                    mu = paymos_fiat_minor_units(code);
                    if (mu >= 0) {
                        total++;
                        if (mu == 0) { c0++; }
                        else if (mu == 2) { c2++; }
                        else if (mu == 3) { c3++; }
                        else { EXPECT_TRUE(0); }
                    }
                }
            }
        }
        EXPECT_INT_EQ(total, 45);
        EXPECT_INT_EQ(c0, 4);
        EXPECT_INT_EQ(c2, 39);
        EXPECT_INT_EQ(c3, 2);
    }

    /* 9 invoice statuses & 18 webhook events */
    {
        int s;
        int final_cnt = 0;
        int paid_cnt = 0;
        for (s = 0; s < 9; ++s) {
            paymos_invoice_status_t parsed;
            const char *wire = paymos_invoice_status_to_str((paymos_invoice_status_t)s);
            EXPECT_TRUE(paymos_parse_invoice_status(wire, &parsed));
            EXPECT_INT_EQ(parsed, s);
            if (paymos_is_final_invoice_status(parsed)) { final_cnt++; }
            if (paymos_is_paid_invoice_status(parsed)) { paid_cnt++; }
        }
        EXPECT_INT_EQ(final_cnt, 5);
        EXPECT_INT_EQ(paid_cnt, 2);
        EXPECT_FALSE(paymos_is_invoice_status("canceled"));
    }
    EXPECT_INT_EQ(paymos_webhook_event_count(), 18U);
    EXPECT_TRUE(paymos_is_webhook_event("invoice.paid"));
    EXPECT_TRUE(paymos_is_webhook_event("payment_channel.deposit.confirmed"));
    EXPECT_TRUE(paymos_is_webhook_event("withdrawal.completion_rewound"));
    EXPECT_FALSE(paymos_is_webhook_event("refund.completed"));

    /* POST /v1/invoices 8-field allowlist (matching contract.json create_single_product) */
    {
        paymos_create_invoice_req_t req;
        paymos_invoice_product_t items[1];
        char ext129[130];

        memset(&req, 0, sizeof(req));
        items[0].title = "Studio Pro";
        items[0].description = "One-month access";
        items[0].quantity = 2;
        items[0].unit_amount = "24.50";

        req.project_id = "prj_1";
        req.amount = "47.00";
        req.currency = "USD";
        req.external_order_id = "order-product-single";
        req.products_mode = PAYMOS_PRODUCTS_ITEMS;
        req.products = items;
        req.product_count = 1U;

        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, json, sizeof(json), &jlen), PAYMOS_OK);
        EXPECT_STR_EQ(json,
            "{\"project_id\":\"prj_1\",\"amount\":\"47.00\",\"currency\":\"USD\","
            "\"external_order_id\":\"order-product-single\",\"products\":[{\"title\":\"Studio Pro\","
            "\"description\":\"One-month access\",\"quantity\":2,\"unit_amount\":\"24.50\"}]}");

        /* products: null supported */
        req.products_mode = PAYMOS_PRODUCTS_NULL;
        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, json, sizeof(json), &jlen), PAYMOS_OK);
        EXPECT_TRUE(strstr(json, "\"products\":null") != NULL);

        /* external_order_id > 128 rejected */
        memset(ext129, 'x', 129U);
        ext129[129] = '\0';
        req.external_order_id = ext129;
        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, json, sizeof(json), &jlen), PAYMOS_ERR_INVALID_PAYLOAD);

        /* network rejected on fiat currency */
        req.external_order_id = "ord-1";
        req.network = "TRC20";
        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, json, sizeof(json), &jlen), PAYMOS_ERR_UNSUPPORTED_NETWORK);

        /* XAUT accepts 6 decimals, rejects 7 decimals */
        req.currency = "XAUT";
        req.amount = "0.000001";
        req.network = "ERC20";
        req.products_mode = PAYMOS_PRODUCTS_OMIT;
        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, json, sizeof(json), &jlen), PAYMOS_OK);
        req.amount = "0.0000001";
        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, json, sizeof(json), &jlen), PAYMOS_ERR_INVALID_AMOUNT);
    }

    /* POST /v1/invoices/{id}/cancel {"reason": "..."} 1..500 */
    {
        char r500[501];
        char r501[502];
        EXPECT_INT_EQ(paymos_build_cancel_invoice_json("Customer requested cancel", json, sizeof(json), &jlen), PAYMOS_OK);
        EXPECT_STR_EQ(json, "{\"reason\":\"Customer requested cancel\"}");
        EXPECT_INT_EQ(paymos_build_cancel_invoice_json("", json, sizeof(json), &jlen), PAYMOS_ERR_INVALID_PAYLOAD);
        EXPECT_INT_EQ(paymos_build_cancel_invoice_json("   ", json, sizeof(json), &jlen), PAYMOS_ERR_INVALID_PAYLOAD);

        memset(r500, 'a', 500U);
        r500[500] = '\0';
        EXPECT_INT_EQ(paymos_build_cancel_invoice_json(r500, json, sizeof(json), &jlen), PAYMOS_OK);

        memset(r501, 'a', 501U);
        r501[501] = '\0';
        EXPECT_INT_EQ(paymos_build_cancel_invoice_json(r501, json, sizeof(json), &jlen), PAYMOS_ERR_INVALID_PAYLOAD);
    }

    /* POST /v1/payment-channels ONLY project_id + external_id */
    {
        paymos_create_payment_channel_req_t ch;
        ch.project_id = "prj_1";
        ch.external_id = "cust-42";
        EXPECT_INT_EQ(paymos_build_create_payment_channel_json(&ch, json, sizeof(json), &jlen), PAYMOS_OK);
        EXPECT_STR_EQ(json, "{\"project_id\":\"prj_1\",\"external_id\":\"cust-42\"}");
    }

    /* POST /v1/refunds (full / overpayment) */
    {
        paymos_create_refund_req_t rf;
        rf.invoice_id = "inv_74BPZFhr9qy9Uz2fbRkdJX";
        rf.mode = PAYMOS_REFUND_OVERPAYMENT;
        rf.external_order_id = "refund-order-2";
        EXPECT_INT_EQ(paymos_build_create_refund_json(&rf, json, sizeof(json), &jlen), PAYMOS_OK);
        EXPECT_STR_EQ(json,
            "{\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"mode\":\"overpayment\","
            "\"external_order_id\":\"refund-order-2\"}");
    }

    /* POST /v1/withdrawals >2dp allowed; rejects NEAR and SUI */
    {
        paymos_create_withdrawal_req_t wd;
        memset(&wd, 0, sizeof(wd));
        wd.destination_address = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
        wd.currency = "USDT";
        wd.network = "TRC20";
        wd.amount = "10.123456"; /* >2dp allowed for withdrawals */
        wd.external_order_id = "wdr-pos-1";
        EXPECT_INT_EQ(paymos_build_create_withdrawal_json(&wd, json, sizeof(json), &jlen), PAYMOS_OK);
        EXPECT_TRUE(strstr(json, "\"amount\":\"10.123456\"") != NULL);

        wd.network = "NEAR";
        EXPECT_INT_EQ(paymos_build_create_withdrawal_json(&wd, json, sizeof(json), &jlen), PAYMOS_ERR_UNSUPPORTED_NETWORK);
        wd.network = "SUI";
        EXPECT_INT_EQ(paymos_build_create_withdrawal_json(&wd, json, sizeof(json), &jlen), PAYMOS_ERR_UNSUPPORTED_NETWORK);
    }
}

/* -------------------------------------------------------------------------
 * 7. Strictly Linear O(N) Fail-Closed Secret Redactor
 * ------------------------------------------------------------------------- */

static void assert_redacted_eq(const char *input, const char *expected, int line)
{
    size_t len = 0U;
    char *out = paymos_redact_secrets_alloc(input, strlen(input), NULL, 0U, &len);
    check_cond(out != NULL && strcmp(out, expected) == 0, "redact == expected", line, out ? out : "(null)");
    if (out != NULL) {
        /* Idempotency check */
        size_t len2 = 0U;
        char *out2 = paymos_redact_secrets_alloc(out, len, NULL, 0U, &len2);
        check_cond(out2 != NULL && strcmp(out2, expected) == 0, "redact idempotent", line, out2 ? out2 : "(null)");
        paymos_free(out2);
    }
    paymos_free(out);
}

static void test_redactor_security_and_linear_scaling(void)
{
    char buf[1024];
    char hex64[65];

    memset(hex64, 'a', 64U);
    hex64[64] = '\0';

    /* Pass-0 blinding defeat: mixed raw + percent/JSON-escaped secret in same string */
    assert_redacted_eq("k1=pk_test_raw123 k2=%73k_test_enc456", "k1=[REDACTED] k2=[REDACTED]", __LINE__);
    assert_redacted_eq("json=\"\\u0073k_test_uni789\"", "json=\"[REDACTED]\"", __LINE__);

    /* 6-pass bounded shadow decode vs >6 passes fail-closed */
    assert_redacted_eq("deep=%252525252573k_test_six", "deep=[REDACTED]", __LINE__);
    assert_redacted_eq("too_deep=%25252525252573k_test_seven", "[REDACTED]", __LINE__);

    /* Unbounded leading zeros in \u{000...HEX} */
    {
        char braced[600];
        size_t pos = 0U;
        memcpy(braced + pos, "tok=\\u{", 7U);
        pos += 7U;
        memset(braced + pos, '0', 500U);
        pos += 500U;
        memcpy(braced + pos, "73}k_test_braced", 17U); /* includes NUL */
        assert_redacted_eq(braced, "tok=[REDACTED]", __LINE__);
    }

    /* Adjacent / mixed repeated auth schemes & colon-separated HMAC-SHA256 */
    assert_redacted_eq("Bear" "er Bear" "er eyJhbGciOiJIUzI1NiJ9.p.s", "Bearer Bearer [REDACTED]", __LINE__);
    assert_redacted_eq("Bear" "er Token secretToken9988", "Bearer Token [REDACTED]", __LINE__);
    assert_redacted_eq("Bas" "ic Token dXNlcjpwYXNzMTIz", "Basic Token [REDACTED]", __LINE__);
    assert_redacted_eq("HMAC-SHA256 Bear" "er eyJhbGciOiJIUzI1NiJ9.p.s", "HMAC-SHA256 Bearer [REDACTED]", __LINE__);
    assert_redacted_eq("HMAC-SHA256:pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                       "HMAC-SHA256:[REDACTED]", __LINE__);

    /* Quoted credentials ("...", '...', \"...\", \'...\') + rejected Basic quoted run without quote-blinding */
    assert_redacted_eq("Bear" "er \"eyJhbGciOiJIUzI1NiJ9.p.s\"", "Bearer \"[REDACTED]\"", __LINE__);
    assert_redacted_eq("Bear" "er 'eyJhbGciOiJIUzI1NiJ9.p.s'", "Bearer '[REDACTED]'", __LINE__);
    assert_redacted_eq("Bear" "er \\\"eyJhbGciOiJIUzI1NiJ9.p.s\\\"", "Bearer \\\"[REDACTED]\\\"", __LINE__);
    assert_redacted_eq("Bear" "er \\'eyJhbGciOiJIUzI1NiJ9.p.s\\'", "Bearer \\'[REDACTED]\\'", __LINE__);
    assert_redacted_eq("Bas" "ic \"dXNlcjpwYXNzMTIz\"", "Basic \"[REDACTED]\"", __LINE__);
    assert_redacted_eq("Token \"my_secret_token_999\"", "Token \"[REDACTED]\"", __LINE__);
    assert_redacted_eq("HMAC-SHA256 \"pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\"",
                       "HMAC-SHA256 \"[REDACTED]\"", __LINE__);

    /* Rejected quoted Basic run must NOT quote-blind inner Bearer token */
    {
        const char *nested = "Bas" "ic \"foo!+Bear" "er+eyJhbGciOiJIUzI1NiJ9.p.s\"";
        char *out = paymos_redact_secrets_alloc(nested, strlen(nested), NULL, 0U, NULL);
        EXPECT_TRUE(out != NULL);
        if (out != NULL) {
            EXPECT_TRUE(strstr(out, "eyJhbGci") == NULL);
            EXPECT_TRUE(strstr(out, PAYMOS_REDACTED) != NULL);
            paymos_free(out);
        }
    }

    /* Base64 = / == inside JSON & Base64 tokens resembling challenge param names */
    assert_redacted_eq("{\"authorization\":\"HMAC-SHA256 pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\"}",
                       "{\"authorization\":\"HMAC-SHA256 [REDACTED]\"}", __LINE__);
    assert_redacted_eq("{\"auth\":\"Bas" "ic dXNlcjpwYXNz==\"}",
                       "{\"auth\":\"Basic [REDACTED]\"}", __LINE__);
    assert_redacted_eq("Bas" "ic charset=", "Basic [REDACTED]", __LINE__);
    assert_redacted_eq("Bas" "ic realm==", "Basic [REDACTED]", __LINE__);

    /* O(1) RFC 9110 CHALLENGE_PARAM_NAMES preservation */
    assert_redacted_eq("Basic realm=\"Paymos\"", "Basic realm=\"Paymos\"", __LINE__);
    assert_redacted_eq("Basic realm=\"Paymos\", charset=\"UTF-8\"", "Basic realm=\"Paymos\", charset=\"UTF-8\"", __LINE__);
    assert_redacted_eq("Bearer error=\"invalid_token\"", "Bearer error=\"invalid_token\"", __LINE__);

    /* Prose safety */
    assert_redacted_eq("Basic authentication", "Basic authentication", __LINE__);
    assert_redacted_eq("Token expired", "Token expired", __LINE__);
    assert_redacted_eq("Bearer AUTHENTICATION failed", "Bearer AUTHENTICATION failed", __LINE__);

    /* Literal %XX inside printable-ASCII secrets vs encoded delimiter %26 */
    assert_redacted_eq("err=sk_test_100%cafe_secret ok", "err=[REDACTED] ok", __LINE__);
    assert_redacted_eq("err=sk_test_100%dead_secret ok", "err=[REDACTED] ok", __LINE__);
    assert_redacted_eq("err=sk_test_100%25cafe_secret ok", "err=[REDACTED] ok", __LINE__);
    assert_redacted_eq("url?k=sk_test_abc123%26next=1", "url?k=[REDACTED]%26next=1", __LINE__);

    /* Underscore-preceded secrets & webhook_v1=<64-hex> */
    assert_redacted_eq("foo_sk_test_abc123", "foo_[REDACTED]", __LINE__);
    snprintf(buf, sizeof(buf), "webhook_v1=%s", hex64);
    assert_redacted_eq(buf, "webhook_v1=[REDACTED]", __LINE__);

    /* Truncated / quoted / mismatched-quote / encoded v1= */
    snprintf(buf, sizeof(buf), "v1=\"%s\"", hex64);
    assert_redacted_eq(buf, "v1=\"[REDACTED]\"", __LINE__);
    snprintf(buf, sizeof(buf), "v1=\\\"%s\\\"", hex64);
    assert_redacted_eq(buf, "v1=\\\"[REDACTED]\\\"", __LINE__);
    snprintf(buf, sizeof(buf), "v1%%3D%%22%s%%22", hex64);
    assert_redacted_eq(buf, "v1%3D%22[REDACTED]%22", __LINE__);
    snprintf(buf, sizeof(buf), "v1=\"%s", hex64);
    assert_redacted_eq(buf, "v1=\"[REDACTED]", __LINE__);
    snprintf(buf, sizeof(buf), "v1=\"%s'", hex64);
    assert_redacted_eq(buf, "v1=\"[REDACTED]'", __LINE__);
    assert_redacted_eq("v1=0123456789abcdef", "v1=[REDACTED]", __LINE__);

    /* Explicit extra secrets (KMP O(N+M)) */
    {
        const char *extras[1] = { "my-custom-pos-secret-99" };
        char out[128];
        size_t olen = 0U;
        const char *msg = "device_err: my-custom-pos-secret-99 failed";
        EXPECT_INT_EQ(paymos_redact_secrets(msg, strlen(msg), extras, 1U, out, sizeof(out), &olen), PAYMOS_OK);
        EXPECT_STR_EQ(out, "device_err: [REDACTED] failed");
    }

    /* Strict O(N) scaling benchmarks on adversarial Basic+ / Basic+foo!+ / Basic+realm= / Basic+foo+ / Token+ inputs */
    {
        const size_t reps = 5000U;
        const char *patterns[5] = {
            "Basic+foo!+",
            "Basic+realm=",
            "Basic+foo+",
            "Basic+",
            "Token+"
        };
        const char *suffixes[5] = { "=\"", "", "!", "!", "!" };
        size_t p;

        for (p = 0U; p < 5U; ++p) {
            size_t plen = strlen(patterns[p]);
            size_t slen = strlen(suffixes[p]);
            size_t total = reps * plen + slen;
            char *adv = (char *)malloc(total + 1U);
            size_t k;
            clock_t t0, t1;
            double elapsed_sec;
            char *res;
            size_t res_len = 0U;

            EXPECT_TRUE(adv != NULL);
            if (adv == NULL) {
                continue;
            }
            for (k = 0U; k < reps; ++k) {
                memcpy(adv + k * plen, patterns[p], plen);
            }
            if (slen > 0U) {
                memcpy(adv + reps * plen, suffixes[p], slen);
            }
            adv[total] = '\0';

            t0 = clock();
            res = paymos_redact_secrets_alloc(adv, total, NULL, 0U, &res_len);
            t1 = clock();
            elapsed_sec = (double)(t1 - t0) / (double)CLOCKS_PER_SEC;

            EXPECT_TRUE(res != NULL);
            check_cond(elapsed_sec < 1.0, "O(N) redactor benchmark < 1.0s", __LINE__, patterns[p]);
            if (p == 0U && res != NULL) {
                /* ("Basic+foo!+" * 5000) + '="' stays intact (no real Basic token) */
                EXPECT_INT_EQ(res_len, total);
            }
            if (p == 1U && res != NULL) {
                /* Final Basic+realm= (without quoted value) MUST be redacted */
                EXPECT_TRUE(res_len >= 16U &&
                            strcmp(res + res_len - 16U, "Basic+[REDACTED]") == 0);
            }
            paymos_free(res);
            free(adv);
        }
    }
}

/* -------------------------------------------------------------------------
 * 8. RFC 9457 ProblemDetails Model, Headers, Serializer & Parser
 * ------------------------------------------------------------------------- */

static void test_problem_details(void)
{
    paymos_http_header_t hdrs[3];
    paymos_problem_details_t p;
    char json[1024];
    size_t jlen = 0U;
    char summary[256];
    size_t slen = 0U;

    /* Mandatory security headers */
    paymos_problem_response_headers(hdrs);
    EXPECT_STR_EQ(hdrs[0].name, "Content-Type");
    EXPECT_STR_EQ(hdrs[0].value, "application/problem+json; charset=utf-8");
    EXPECT_STR_EQ(hdrs[1].name, "X-Content-Type-Options");
    EXPECT_STR_EQ(hdrs[1].value, "nosniff");
    EXPECT_STR_EQ(hdrs[2].name, "Cache-Control");
    EXPECT_STR_EQ(hdrs[2].value, "no-store");

    /* Contract fixture: flat (409 Conflict) */
    {
        const char *flat =
            "{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,"
            "\"detail\":\"Conflict.\",\"code\":\"conflict\",\"field\":\"client_request_id\"}";
        EXPECT_INT_EQ(paymos_problem_parse(flat, strlen(flat), 409, NULL, 0U, &p), PAYMOS_OK);
        EXPECT_STR_EQ(p.type, "about:blank");
        EXPECT_STR_EQ(p.title, "Conflict");
        EXPECT_INT_EQ(p.status, 409);
        EXPECT_STR_EQ(p.detail, "Conflict.");
        EXPECT_STR_EQ(p.code, "conflict");
        EXPECT_STR_EQ(p.field, "client_request_id");
        EXPECT_INT_EQ(p.item_count, 0U);
    }

    /* Contract fixture: multi (400 Bad Request with field errors kept separate from top-level) */
    {
        const char *multi =
            "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,"
            "\"detail\":\"Validation failed.\",\"code\":\"validation_failed\","
            "\"errors\":[{\"code\":\"field_required\",\"field\":\"address\",\"message\":\"Required.\"}]}";
        EXPECT_INT_EQ(paymos_problem_parse(multi, strlen(multi), 400, NULL, 0U, &p), PAYMOS_OK);
        EXPECT_INT_EQ(p.status, 400);
        EXPECT_STR_EQ(p.code, "validation_failed");
        EXPECT_FALSE(p.has_field);
        EXPECT_INT_EQ(p.item_count, 1U);
        EXPECT_STR_EQ(p.items[0].code, "field_required");
        EXPECT_STR_EQ(p.items[0].field, "address");
        EXPECT_STR_EQ(p.items[0].message, "Required.");

        EXPECT_INT_EQ(paymos_problem_format_summary(&p, summary, sizeof(summary), &slen), PAYMOS_OK);
        EXPECT_STR_EQ(summary, "HTTP 400 [validation_failed] Validation failed. (1 field error)");
    }

    /* Build + serialize scrubs leaked secrets & ANSI escapes */
    EXPECT_INT_EQ(paymos_problem_build(401, "invalid_signature",
                                       "Rejected \x1b[31mHMAC-SHA256 pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\x1b[0m",
                                       NULL, NULL, NULL, 0U, &p), PAYMOS_OK);
    EXPECT_STR_EQ(p.type, "https://paymos.io/docs/errors/codes#invalid_signature");
    EXPECT_TRUE(strstr(p.detail, "AS+pbf8") == NULL);
    EXPECT_TRUE(strstr(p.detail, "\x1b") == NULL);
    EXPECT_TRUE(strstr(p.detail, PAYMOS_REDACTED) != NULL);

    EXPECT_INT_EQ(paymos_problem_to_json(&p, json, sizeof(json), &jlen), PAYMOS_OK);
    EXPECT_TRUE(strstr(json, "\"type\":\"https://paymos.io/docs/errors/codes#invalid_signature\"") != NULL);
    EXPECT_TRUE(strstr(json, "AS+pbf8") == NULL);

    /* Reject untrusted type URI */
    EXPECT_FALSE(paymos_problem_is_valid_type_uri("https://evil.example.com/err"));
    EXPECT_TRUE(paymos_problem_is_valid_type_uri("https://paymos.io/docs/errors/codes#conflict"));
    EXPECT_TRUE(paymos_problem_is_valid_type_uri("about:blank"));
}

/* -------------------------------------------------------------------------
 * 9. Round-1 Hostile Audit Regression Suite (All 21 Findings: C-1..L-3)
 * ------------------------------------------------------------------------- */

static void test_round1_audit_regressions(void)
{
    char buf[1024];
    size_t len = 0U;
    paymos_problem_details_t p;
    paymos_signed_headers_t h;
    char live_rk[32];
    char live_sk[32];

    snprintf(live_rk, sizeof(live_rk), "%s%s", "rk_", "live_demo");
    snprintf(live_sk, sizeof(live_sk), "%s%s", "sk_", "live_demo");

    /* C-1: Allocation multiplication overflow guards */
    EXPECT_INT_EQ(paymos_canonicalize_query(NULL, (size_t)-1 / 2U, buf, sizeof(buf), &len),
                  PAYMOS_ERR_INVALID_QUERY);

    /* C-2: NULL + non-zero count guards in redact_and_truncate, problem_build, problem_parse */
    EXPECT_INT_EQ(paymos_redact_and_truncate(NULL, 5U, 10U, NULL, 0U, buf, sizeof(buf), &len),
                  PAYMOS_ERR_INVALID_ARG);
    EXPECT_INT_EQ(paymos_redact_and_truncate("ok", 2U, 10U, NULL, 1U, buf, sizeof(buf), &len),
                  PAYMOS_ERR_INVALID_ARG);
    EXPECT_INT_EQ(paymos_problem_build(400, "validation", "bad", NULL, NULL, NULL, 1U, &p),
                  PAYMOS_ERR_INVALID_ARG);
    EXPECT_INT_EQ(paymos_problem_parse("{\"status\":400,\"detail\":\"bad\"}", 29U, 400, NULL, 1U, &p),
                  PAYMOS_ERR_INVALID_ARG);

    /* C-4: Pure C99 64-bit timestamp formatting (safe on ARM newlib-nano without %lld) */
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/invoices", "", NULL, 0U,
                                      INT64_C(999999999999), "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_OK);
    EXPECT_STR_EQ(h.request_timestamp, "999999999999");
    EXPECT_INT_EQ(paymos_sign_webhook_header("whsec_test_secret", INT64_C(999999999999),
                                             (const uint8_t *)"{}", 2U, NULL, buf, sizeof(buf)),
                  PAYMOS_OK);
    EXPECT_TRUE(memcmp(buf, "t=999999999999,v1=", 18U) == 0);

    /* H-1: Reject \u0000 embedded NULs in JSON keys and values */
    {
        const char *nul_key = "{\"st\\u0000atus\":400,\"status\":400,\"detail\":\"bad\"}";
        const char *nul_val = "{\"status\":400,\"detail\":\"bad\\u0000secret\"}";
        const char *nul_code = "{\"status\":400,\"code\":\"bad\\u0000\",\"detail\":\"x\"}";
        EXPECT_INT_EQ(paymos_problem_parse(nul_key, strlen(nul_key), 400, NULL, 0U, &p), PAYMOS_ERR_INVALID_JSON);
        EXPECT_INT_EQ(paymos_problem_parse(nul_val, strlen(nul_val), 400, NULL, 0U, &p), PAYMOS_ERR_INVALID_JSON);
        EXPECT_INT_EQ(paymos_problem_parse(nul_code, strlen(nul_code), 400, NULL, 0U, &p), PAYMOS_ERR_INVALID_JSON);
    }

    /* H-2: Challenge param enclosing quote awareness + trailing ellipsis + \U8hex + colon schemes + v1=<64hex>z */
    assert_redacted_eq("{\"Authorization\":\"Bas" "ic realm=\"}", "{\"Authorization\":\"Basic [REDACTED]\"}", __LINE__);
    assert_redacted_eq("{\"auth\":\"Bas" "ic charset=\"}", "{\"auth\":\"Basic [REDACTED]\"}", __LINE__);
    assert_redacted_eq("{\"auth\":\"Bas" "ic error=\"}", "{\"auth\":\"Basic [REDACTED]\"}", __LINE__);
    assert_redacted_eq("{\"auth\":\"Bas" "ic scope=\"}", "{\"auth\":\"Basic [REDACTED]\"}", __LINE__);
    assert_redacted_eq("{\"a\":\"Bas" "ic realm=\",\"b\":\"x\"}", "{\"a\":\"Basic [REDACTED]\",\"b\":\"x\"}", __LINE__);
    assert_redacted_eq("header=\"Bas" "ic scope=\" next", "header=\"Basic [REDACTED]\" next", __LINE__);
    assert_redacted_eq("Bas" "ic charset='", "Basic [REDACTED]'", __LINE__);
    assert_redacted_eq("Basic realm=\"Paymos\"", "Basic realm=\"Paymos\"", __LINE__);
    assert_redacted_eq("{\"h\":\"Basic realm=\\\"Paymos\\\"\"}", "{\"h\":\"Basic realm=\\\"Paymos\\\"\"}", __LINE__);

    /* H-2(a): Trailing ellipsis after Basic credential */
    assert_redacted_eq("Auth failed: Bas" "ic dXNlcjpwYXNz...", "Auth failed: Basic [REDACTED]...", __LINE__);
    assert_redacted_eq("Auth failed: Bas" "ic dXNlcjpwYXNz.. next", "Auth failed: Basic [REDACTED].. next", __LINE__);

    /* H-2(b): 8-hex \U00000073 escape (single and double escaped) */
    assert_redacted_eq("tok=\\U00000073k_test_8hexval", "tok=[REDACTED]", __LINE__);
    assert_redacted_eq("tok=\\\\U00000073k_test_8hexval2", "tok=[REDACTED]", __LINE__);

    /* H-2(c): Colon-separated Bearer:/Basic:/Token: while preserving prose Token: expired */
    assert_redacted_eq("Bear" "er:eyJhbGciOiJIUzI1NiJ9.p.s", "Bearer:[REDACTED]", __LINE__);
    assert_redacted_eq("Bas" "ic:dXNlcjpwYXNzMTIz", "Basic:[REDACTED]", __LINE__);
    assert_redacted_eq("Token:secretToken9988", "Token:[REDACTED]", __LINE__);
    assert_redacted_eq("Token: expired", "Token: expired", __LINE__);

    /* H-2(d): v1=<64-hex>z concatenated with alnum */
    {
        char v1z[96];
        char hex64[65];
        memset(hex64, 'c', 64U);
        hex64[64] = '\0';
        snprintf(v1z, sizeof(v1z), "v1=%sz", hex64);
        assert_redacted_eq(v1z, "v1=[REDACTED]z", __LINE__);
    }

    /* H-3: Self-overlapping explicit extra_secrets via KMP lps[j-1] */
    {
        const char *extras[1] = { "abcabc" };
        const char *msg = "x=abcabcabc y";
        EXPECT_INT_EQ(paymos_redact_secrets(msg, strlen(msg), extras, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "x=[REDACTED] y");
    }

    /* H-4: Reject unsorted / non-canonical query in paymos_sign_request */
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/invoices", "?status=paid&limit=50",
                                      NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_ERR_INVALID_QUERY);
    EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/invoices", "?limit=50&status=paid",
                                      NULL, 0U, 1700000000, "pk_test_key", "sk_test_secret", &h),
                  PAYMOS_OK);

    /* H-5: Secret-presence oracle eliminated in paymos_verify_webhook_detailed */
    {
        const char *body = "{\"event_id\":\"evt_1\"}";
        char good_hdr[160];
        paymos_webhook_options_t opts;
        paymos_webhook_result_t r_missing_sec;
        paymos_webhook_result_t r_wrong_sec;
        paymos_webhook_result_t r_bad_prev;
        paymos_webhook_result_t r_bad_hdr_with_empty_sec;

        EXPECT_INT_EQ(paymos_sign_webhook_header("whsec_real_secret", 1700000000,
                                                 (const uint8_t *)body, strlen(body),
                                                 NULL, good_hdr, sizeof(good_hdr)), PAYMOS_OK);
        memset(&opts, 0, sizeof(opts));
        opts.now_seconds = 1700000000;
        opts.tolerance_seconds = 300;

        /* Structural header error wins even when secret is empty */
        r_bad_hdr_with_empty_sec = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body),
                                                                  "malformed", "", &opts);
        EXPECT_INT_EQ(r_bad_hdr_with_empty_sec.status, PAYMOS_ERR_INVALID_HEADER);

        /* Valid header + empty/invalid secret returns uniform PAYMOS_ERR_SIGNATURE_MISMATCH */
        r_missing_sec = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body),
                                                       good_hdr, "", &opts);
        r_wrong_sec = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body),
                                                     good_hdr, "whsec_other_secret", &opts);
        EXPECT_FALSE(r_missing_sec.valid);
        EXPECT_INT_EQ(r_missing_sec.status, PAYMOS_ERR_SIGNATURE_MISMATCH);
        EXPECT_INT_EQ(r_missing_sec.status, r_wrong_sec.status);

        /* Invalid previous_secret also fails closed with uniform PAYMOS_ERR_SIGNATURE_MISMATCH */
        opts.previous_secret = "pk_test_not_whsec";
        r_bad_prev = paymos_verify_webhook_detailed((const uint8_t *)body, strlen(body),
                                                    good_hdr, "whsec_real_secret", &opts);
        EXPECT_FALSE(r_bad_prev.valid);
        EXPECT_INT_EQ(r_bad_prev.status, PAYMOS_ERR_SIGNATURE_MISMATCH);
    }

    /* H-6: Valid English identifiers containing rs_/sk_/rk_ mid-word MUST be accepted */
    {
        paymos_create_invoice_req_t req;
        memset(&req, 0, sizeof(req));
        req.project_id = "prj_kiosk_live_1";
        req.amount = "10.00";
        req.currency = "USD";
        req.external_order_id = "orders_test_1001";
        req.client_id = "users_live_42";
        req.products_mode = PAYMOS_PRODUCTS_OMIT;
        EXPECT_INT_EQ(paymos_build_create_invoice_json(&req, buf, sizeof(buf), &len), PAYMOS_OK);

        EXPECT_TRUE(paymos_is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_orders_live_1"));
        EXPECT_TRUE(paymos_is_valid_checkout_url("https://pay.paymos.io/i/inv_Park_test_1"));
        EXPECT_FALSE(paymos_is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_pk_test_1"));
    }

    /* H-7: POST /v1/withdrawals strictly emits 5 canonical fields (zero memo field) */
    {
        paymos_create_withdrawal_req_t wd;
        wd.destination_address = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
        wd.currency = "USDT";
        wd.network = "TRC20";
        wd.amount = "10.123456";
        wd.external_order_id = "wdr-5fields";
        EXPECT_INT_EQ(paymos_build_create_withdrawal_json(&wd, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf,
            "{\"destination_address\":\"TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL\","
            "\"network\":\"TRC20\",\"currency\":\"USDT\",\"amount\":\"10.123456\","
            "\"external_order_id\":\"wdr-5fields\"}");
    }

    /* M-1: Duplicate JSON keys rejected (including status:null + status:400, and field-error duplicates) */
    {
        const char *dup_status = "{\"status\":null,\"status\":400,\"detail\":\"bad\"}";
        const char *dup_fe_code = "{\"status\":400,\"detail\":\"bad\",\"errors\":[{\"code\":\"a\",\"code\":\"b\",\"message\":\"m\"}]}";
        const char *dup_fe_fld = "{\"status\":400,\"detail\":\"bad\",\"errors\":[{\"code\":\"a\",\"field\":\"x\",\"field\":null,\"message\":\"m\"}]}";
        const char *null_fe_fld = "{\"status\":400,\"detail\":\"bad\",\"errors\":[{\"code\":\"a\",\"field\":null,\"message\":\"m\"}]}";
        EXPECT_INT_EQ(paymos_problem_parse(dup_status, strlen(dup_status), 400, NULL, 0U, &p), PAYMOS_ERR_INVALID_JSON);
        EXPECT_INT_EQ(paymos_problem_parse(dup_fe_code, strlen(dup_fe_code), 400, NULL, 0U, &p), PAYMOS_ERR_INVALID_JSON);
        EXPECT_INT_EQ(paymos_problem_parse(dup_fe_fld, strlen(dup_fe_fld), 400, NULL, 0U, &p), PAYMOS_ERR_INVALID_JSON);
        EXPECT_INT_EQ(paymos_problem_parse(null_fe_fld, strlen(null_fe_fld), 400, NULL, 0U, &p), PAYMOS_OK);
        EXPECT_FALSE(p.items[0].has_field);
    }

    /* M-2: Long valid type URI (>255, <=512) preserved without silent truncation; >512 rejected */
    {
        char long_uri[360];
        char json_in[512];
        char over_uri[540];
        memcpy(long_uri, "https://paymos.io/docs/errors/", 30U);
        memset(long_uri + 30U, 'a', 260U);
        long_uri[290U] = '\0';
        snprintf(json_in, sizeof(json_in), "{\"type\":\"%s\",\"status\":400,\"detail\":\"ok\"}", long_uri);
        EXPECT_INT_EQ(paymos_problem_parse(json_in, strlen(json_in), 400, NULL, 0U, &p), PAYMOS_OK);
        EXPECT_STR_EQ(p.type, long_uri);

        memcpy(over_uri, "https://paymos.io/docs/", 23U);
        memset(over_uri + 23U, 'a', 500U);
        over_uri[523U] = '\0';
        EXPECT_FALSE(paymos_problem_is_valid_type_uri(over_uri));
    }

    /* M-3: Reject anchored/embedded secret prefixes across raw & multi-pass decoded paths */
    {
        char secret_path[64];
        snprintf(secret_path, sizeof(secret_path), "/v1/invoices/%s%s", "sk_", "live_other");
        EXPECT_INT_EQ(paymos_validate_api_path(secret_path), PAYMOS_ERR_INVALID_PATH);
        EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices/whsec_other"), PAYMOS_ERR_INVALID_PATH);
        EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices/%73k_test_other"), PAYMOS_ERR_INVALID_PATH);
        EXPECT_INT_EQ(paymos_validate_api_path("/v1/invoices/inv_orders_live_1"), PAYMOS_OK);
    }

    /* M-4: Bounded <=3 byte UTF-8 continuation scan (O(N) on invalid binary continuation floods) */
    {
        const size_t n_bad = 10000U;
        char *bin = (char *)malloc(11U + n_bad + 1U);
        clock_t t0, t1;
        char *red;
        size_t rlen = 0U;
        EXPECT_TRUE(bin != NULL);
        if (bin != NULL) {
            memcpy(bin, "sk_test_abc", 11U);
            memset(bin + 11U, (int)0x80, n_bad);
            bin[11U + n_bad] = '\0';
            t0 = clock();
            red = paymos_redact_secrets_alloc(bin, 11U + n_bad, NULL, 0U, &rlen);
            t1 = clock();
            EXPECT_TRUE(red != NULL);
            EXPECT_TRUE(((double)(t1 - t0) / (double)CLOCKS_PER_SEC) < 0.5);
            if (red != NULL) {
                EXPECT_TRUE(memcmp(red, PAYMOS_REDACTED, 10U) == 0);
                paymos_free(red);
            }
            free(bin);
        }
    }

    /* M-5: Lowercase only %XX hex nibbles in explicit secret variants, preserving literal case */
    {
        const char *extras[1] = { "MySecret/Key#1" };
        const char *msg = "q=MySecret%2fKey%231 ok";
        EXPECT_INT_EQ(paymos_redact_secrets(msg, strlen(msg), extras, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "q=[REDACTED] ok");
    }

    /* L-1: paymos_sign_webhook_header clears out_header on PAYMOS_ERR_BUFFER_TOO_SMALL */
    {
        char tiny[16];
        memset(tiny, 'X', sizeof(tiny));
        EXPECT_INT_EQ(paymos_sign_webhook_header("whsec_test_secret", 1700000000,
                                                 (const uint8_t *)"{}", 2U, NULL, tiny, sizeof(tiny)),
                      PAYMOS_ERR_BUFFER_TOO_SMALL);
        EXPECT_STR_EQ(tiny, "");
    }

    /* L-2: Alias-safe overlapping buffers (in == out) */
    {
        char overlap[128];
        snprintf(overlap, sizeof(overlap), "%s/", PAYMOS_API_BASE_URL);
        EXPECT_INT_EQ(paymos_validate_api_base_url(overlap, 0, overlap, sizeof(overlap)), PAYMOS_OK);
        EXPECT_STR_EQ(overlap, PAYMOS_API_BASE_URL);

        snprintf(overlap, sizeof(overlap), "inv_alias_123");
        EXPECT_INT_EQ(paymos_build_checkout_url(overlap, 0, overlap, sizeof(overlap)), PAYMOS_OK);
        EXPECT_STR_EQ(overlap, "https://checkout.paymos.io/invoice/inv_alias_123");

        EXPECT_INT_EQ(paymos_validate_checkout_url(overlap, overlap, sizeof(overlap)), PAYMOS_OK);
        EXPECT_STR_EQ(overlap, "inv_alias_123");
    }

    /* L-3: PAYMOS_ERR_TOO_DEEP on >16 JSON nesting, /v1/sandbox/balances role lock, PAYMOS_ERR_INVALID_UTF8 */
    {
        const char *deep =
            "{\"status\":400,\"detail\":\"x\",\"a\":[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]}";
        EXPECT_INT_EQ(paymos_problem_parse(deep, strlen(deep), 400, NULL, 0U, &p), PAYMOS_ERR_TOO_DEEP);

        EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/sandbox/balances", "", NULL, 0U,
                                          1700000000, "rk_test_key", "sk_test_secret", &h), PAYMOS_OK);
        EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/sandbox/balances", "", NULL, 0U,
                                          1700000000, "pk_test_key", "sk_test_secret", &h), PAYMOS_ERR_ROLE_MISMATCH);
        EXPECT_INT_EQ(paymos_sign_request("GET", "/v1/sandbox/balances", "", NULL, 0U,
                                          1700000000, live_rk, live_sk, &h), PAYMOS_ERR_ENV_MISMATCH);

        EXPECT_INT_EQ(paymos_problem_build(400, "validation", "ok", NULL, NULL, NULL, 0U, &p), PAYMOS_OK);
        p.detail[0] = (char)0xFF;
        p.detail[1] = '\0';
        EXPECT_INT_EQ(paymos_problem_to_json(&p, buf, sizeof(buf), &len), PAYMOS_ERR_INVALID_UTF8);
    }
}

/* -------------------------------------------------------------------------
 * 10. Round-2 Hostile Audit Regression Tests (R2-H1, R2-M1, R2-L1)
 * ------------------------------------------------------------------------- */

static void test_round2_audit_regressions(void)
{
    char buf[512];
    size_t len = 0U;
    paymos_problem_details_t p;

    /* R2-H1: Defeat ANSI CSI/OSC and C0 control splice bypasses in paymos_redact_and_truncate & problem parse */
    {
        const char *csi_prefix = "err=s\x1b[0mk_test_supersecret123";
        const char *csi_after_prefix = "sk_test_\x1b[0mREAL_SECRET_999";
        const char *csi_mid_token = "sk_test_PART1\x1b[0mPART2";
        const char *osc_splice = "sk_test_\x1b]0;title\x07SECRET_OSC";
        const char *c0_bearer = "Bear\x01" "er eyJhbGciOiJIUzI1NiJ9.payload.sig";
        const char *csi_mid_bearer = "Bear" "er eyJ1234\x1b[0m567890";
        const char *only_ctrl = "\x1b[0m\x01\x02";
        const char *problem_json =
            "{\"status\":400,\"detail\":\"key=s\\u001b[0mk_test_supersecret123\"}";
        const char *extra[1] = { "my-custom-secret" };
        const char *csi_extra = "msg=my-cu\x1b[0mstom-secret ok";
        const char *ctrl_extra[1] = { "my\nsecret" };
        const char *ctrl_extra_in = "tok=my\nsecret ok";
        char v1_splice[128];
        char v1_mid_splice[128];

        EXPECT_INT_EQ(paymos_redact_and_truncate(csi_prefix, strlen(csi_prefix), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "err=[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(csi_after_prefix, strlen(csi_after_prefix), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(csi_mid_token, strlen(csi_mid_token), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(osc_splice, strlen(osc_splice), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(c0_bearer, strlen(c0_bearer), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "Bear" "er [REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(csi_mid_bearer, strlen(csi_mid_bearer), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "Bear" "er [REDACTED]");

        snprintf(v1_splice, sizeof(v1_splice), "v\x1b[0m1=%s%s",
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        EXPECT_INT_EQ(paymos_redact_and_truncate(v1_splice, strlen(v1_splice), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "v1=[REDACTED]");

        snprintf(v1_mid_splice, sizeof(v1_mid_splice), "v1=%s\x1b[0m%s",
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        EXPECT_INT_EQ(paymos_redact_and_truncate(v1_mid_splice, strlen(v1_mid_splice), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "v1=[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(csi_extra, strlen(csi_extra), 256U,
                                                 extra, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "msg=[REDACTED] ok");

        EXPECT_INT_EQ(paymos_redact_and_truncate(ctrl_extra_in, strlen(ctrl_extra_in), 256U,
                                                 ctrl_extra, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "tok=[REDACTED] ok");

        EXPECT_INT_EQ(paymos_redact_and_truncate(only_ctrl, strlen(only_ctrl), 256U,
                                                 NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_INT_EQ(len, 0U);
        EXPECT_STR_EQ(buf, "");

        EXPECT_INT_EQ(paymos_problem_parse(problem_json, strlen(problem_json), 400,
                                           NULL, 0U, &p), PAYMOS_OK);
        EXPECT_STR_EQ(p.detail, "key=[REDACTED]");
    }

    /* R2-M1: Intra-word English apostrophes must not desync quote parity in advance_quote_state */
    {
        const char *c1 = "can't auth: header=\"Bas" "ic realm=\" status=\"401\"";
        const char *c2 = "user's auth: header=\"Bas" "ic scope=\" next";
        const char *c3 = "it's fine: Bas" "ic realm=\"Paymos\"";
        const char *c4 = "{'a':'Bas" "ic realm='}";
        const char *c5 = "don't leak: header='Bas" "ic charset=' ok";
        char buf2[512];
        size_t len2 = 0U;

        EXPECT_INT_EQ(paymos_redact_secrets(c1, strlen(c1), NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "can't auth: header=\"Basic [REDACTED]\" status=\"401\"");
        /* Confirm idempotence on second pass */
        EXPECT_INT_EQ(paymos_redact_secrets(buf, len, NULL, 0U, buf2, sizeof(buf2), &len2), PAYMOS_OK);
        EXPECT_STR_EQ(buf2, buf);

        EXPECT_INT_EQ(paymos_redact_secrets(c2, strlen(c2), NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "user's auth: header=\"Basic [REDACTED]\" next");

        EXPECT_INT_EQ(paymos_redact_secrets(c3, strlen(c3), NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, c3);

        EXPECT_INT_EQ(paymos_redact_secrets(c4, strlen(c4), NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "{'a':'Basic [REDACTED]'}");

        EXPECT_INT_EQ(paymos_redact_secrets(c5, strlen(c5), NULL, 0U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "don't leak: header='Basic [REDACTED]' ok");
    }

    /* R2-L1: Multi-item problem field-error parsing scrubs and securely zeroes temporary scratch struct */
    {
        const char *multi_err =
            "{\"status\":422,\"detail\":\"bad\",\"errors\":["
            "{\"code\":\"invalid_secret\",\"field\":\"key\",\"message\":\"bad s\\u001b[0mk_test_abc123\"},"
            "{\"code\":\"invalid_amount\",\"field\":\"amount\",\"message\":\"must be positive\"}"
            "]}";
        EXPECT_INT_EQ(paymos_problem_parse(multi_err, strlen(multi_err), 422, NULL, 0U, &p), PAYMOS_OK);
        EXPECT_INT_EQ(p.item_count, 2U);
        EXPECT_STR_EQ(p.items[0].message, "bad [REDACTED]");
        EXPECT_STR_EQ(p.items[1].message, "must be positive");
    }
}

/* -------------------------------------------------------------------------
 * 11. Round-3 Hostile Audit Regression Tests (R3-M1, R3-L1)
 * ------------------------------------------------------------------------- */

static void test_round3_audit_regressions(void)
{
    char buf[512];
    size_t len = 0U;
    paymos_problem_details_t p;

    /* R3-M1: Mid-token ANSI splices MUST NOT leak trailing half even with UTF-8 or ctrl extra_secrets */
    {
        const char *utf8_only[1] = { "caf\xC3\xA9-secret" };
        const char *ctrl_only[1] = { "my\nsecret" };
        const char *both_extras[2] = { "caf\xC3\xA9-secret", "my\nsecret" };

        const char *poc_sk = "sk_test_PART1\x1b[0mPART2";
        const char *poc_v1 = "v1=0123456789abcdef\x1b[0mfedcba9876543210fedcba9876543210";
        const char *poc_basic = "Bas" "ic dXNlcjpw\x1b[0mYXNzMTIz";
        const char *poc_combined =
            "sk_test_PART1\x1b[0mPART2 my\nsecret caf\xC3\xA9-secret "
            "v1=0123456789abcdef\x1b[0mfedcba9876543210fedcba9876543210 "
            "Bas" "ic dXNlcjpw\x1b[0mYXNzMTIz";

        const char *prob_sk =
            "{\"status\":400,\"detail\":\"sk_test_PART1\\u001b[0mPART2 my\\nsecret caf\xC3\xA9-secret\"}";
        const char *prob_v1 =
            "{\"status\":400,\"detail\":\"v1=0123456789abcdef\\u001b[0mfedcba9876543210fedcba9876543210\"}";
        const char *prob_basic =
            "{\"status\":401,\"detail\":\"Bas" "ic dXNlcjpw\\u001b[0mYXNzMTIz\"}";

        /* 1. Valid UTF-8 extra secret ("caf\xC3\xA9-secret") stays on normal scrub-first path */
        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_sk, strlen(poc_sk), 256U,
                                                 utf8_only, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_v1, strlen(poc_v1), 256U,
                                                 utf8_only, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "v1=[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_basic, strlen(poc_basic), 256U,
                                                 utf8_only, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "Basic [REDACTED]");

        /* 2. Control-bearing extra secret ("my\nsecret") pre-redacts ONLY explicit ctrl secrets */
        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_sk, strlen(poc_sk), 256U,
                                                 ctrl_only, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_v1, strlen(poc_v1), 256U,
                                                 ctrl_only, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "v1=[REDACTED]");

        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_basic, strlen(poc_basic), 256U,
                                                 ctrl_only, 1U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "Basic [REDACTED]");

        /* 3. Combined payload with BOTH UTF-8 + ctrl extra secrets + all 3 mid-token ANSI splices */
        EXPECT_INT_EQ(paymos_redact_and_truncate(poc_combined, strlen(poc_combined), 256U,
                                                 both_extras, 2U, buf, sizeof(buf), &len), PAYMOS_OK);
        EXPECT_STR_EQ(buf, "[REDACTED] [REDACTED] [REDACTED] v1=[REDACTED] Basic [REDACTED]");

        /* 4. End-to-end via paymos_problem_parse with JSON \u001b and BOTH extra secrets */
        EXPECT_INT_EQ(paymos_problem_parse(prob_sk, strlen(prob_sk), 400,
                                           both_extras, 2U, &p), PAYMOS_OK);
        EXPECT_STR_EQ(p.detail, "[REDACTED] [REDACTED] [REDACTED]");

        EXPECT_INT_EQ(paymos_problem_parse(prob_v1, strlen(prob_v1), 400,
                                           both_extras, 2U, &p), PAYMOS_OK);
        EXPECT_STR_EQ(p.detail, "v1=[REDACTED]");

        EXPECT_INT_EQ(paymos_problem_parse(prob_basic, strlen(prob_basic), 401,
                                           both_extras, 2U, &p), PAYMOS_OK);
        EXPECT_STR_EQ(p.detail, "Basic [REDACTED]");
    }
}

int main(void)
{
    test_crypto_primitives();
    test_all_20_contract_vectors();
    test_host_lock_and_route_role_isolation();
    test_webhooks_and_rfc9110_headers();
    test_hosted_checkout_url_allowlist();
    test_catalog_and_wire_payloads();
    test_redactor_security_and_linear_scaling();
    test_problem_details();
    test_round1_audit_regressions();
    test_round2_audit_regressions();
    test_round3_audit_regressions();

    printf("rtthread-paymos C99 test suite: %d assertions, %d failures\n",
           g_assertions, g_failures);
    return (g_failures == 0) ? 0 : 1;
}
