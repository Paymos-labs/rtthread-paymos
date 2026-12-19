# Paymos SDK for RT-Thread (`rtthread-paymos`)

Zero-dependency ISO C99 crypto payment and POS SDK for [RT-Thread](https://www.rt-thread.io/) embedded microcontrollers (STM32, ESP32, GD32, RISC-V POS terminals, vending controllers, and IoT gateways) integrating with [Paymos](https://paymos.io).

- **Custodial Payment Processor:** [Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) — no cards, no bank off-ramps, no forced conversion, and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **Pricing:** Standard **1.0%** incoming processing fee per settled transfer (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Supported Assets & Networks:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and **gold-backed `XAUT`** (6 invoice decimal places) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only), plus **45 ISO 4217 fiat invoicing currencies**. See [Supported Currencies](https://paymos.io/docs/supported-currencies).

## Features

- **Pure ISO C99, Zero External Dependencies:** Compiles cleanly with `-std=c99 -Wall -Wextra -Werror -Wpedantic` under GCC and Clang (and arm-none-eabi-gcc / riscv-none-embed-gcc in RT-Thread). Automatically uses `rt_malloc`/`rt_realloc`/`rt_free` when `__RTTHREAD__` is defined.
- **Built-In Cryptography:** Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, branchless constant-time equality (`paymos_ct_memeq`), and volatile secret wiping (`paymos_secure_zero`).
- **Canonical Request Signing:** Signs `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp` for the single shared API host `https://api.paymos.io` (Production via `pk_live_*`/`rk_live_*`, Sandbox via `pk_test_*`/`rk_test_*`), using `""` for empty request bodies and RFC 3986 encode-before-sort query canonicalization.
- **Route-vs-Role & Environment Guardrails:** Validates paths on raw and up to 6 percent-decoded passes, rejecting matrix parameters (`;`, `%3B`, `%253B`), dot traversal, backslashes, and control bytes; refuses signing `/v1/time`; isolates `rk_*` payout keys from `pk_*` payment keys; locks `/v1/sandbox/*` to `*_test_*` credentials; and rejects `wgt_*` widget tokens.
- **Constant-Time Webhook Verification:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) across all `(secret, v1)` pairs with zero early exit, RFC 9110 header name checks rejecting aliases and duplicates, dual-secret rotation (`previous_secret`), and `0..86400s` replay tolerance.
- **Hosted Checkout QR URL Allowlist:** Validates and builds `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` before rendering payment QR codes on POS screens or thermal receipts.
- **Validated Wire Payload Builders:** Strict RFC 8259 JSON builders for `POST /v1/invoices` (8-field allowlist), `POST /v1/invoices/{id}/cancel` (`{"reason":"..."}`), `POST /v1/payment-channels` (`project_id` + `external_id` only), `POST /v1/refunds` (`full` / `overpayment`), `POST /v1/withdrawals` (>2dp precision up to 18dp; rejects `NEAR`/`SUI`), and `POST /v1/invoices/{id}/confirm-payment`.
- **Linear `O(N)` Fail-Closed Secret Redactor:** Scrubs Paymos keys/secrets, auth headers (`HMAC-SHA256`, `Bearer`, `Basic`, `Token`), `v1=` signatures, and explicit secrets across 6 shadow decode passes without regex backtracking while preserving RFC 9110 challenges (e.g. `Basic realm="Paymos"`).
- **RFC 9457 `ProblemDetails`:** Builds, parses, and formats sanitized RFC 9457 problem payloads with mandatory headers (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

## Installation (RT-Thread Env / `menuconfig`)

Select the package in RT-Thread `menuconfig`:

```text
RT-Thread online packages --->
    IoT - internet of things --->
        [*] paymos: Zero-dependency ISO C99 Paymos crypto payment & POS SDK --->
            [*] Enable Paymos POS terminal sample (MSH command)
            Version (v1.0.0) --->
```

Then fetch and compile with RT-Thread Env:

```sh
pkgs --update
scons
```

Ready-to-submit `RT-Thread/packages` index manifests are included in [`rtthread-registry/package.json`](rtthread-registry/package.json) and [`rtthread-registry/Kconfig`](rtthread-registry/Kconfig).

## Quick Start (Embedded C99 POS Terminal)

```c
#include "paymos.h"
#include <string.h>

void create_pos_invoice_request(void)
{
    paymos_create_invoice_req_t req;
    char body[512];
    size_t body_len = 0U;
    paymos_signed_headers_t headers;
    char checkout_url[256];

    memset(&req, 0, sizeof(req));
    req.project_id = "prj_pos_01";
    req.amount = "12.50";
    req.currency = "USD";
    req.external_order_id = "pos-order-1001";
    req.products_mode = PAYMOS_PRODUCTS_OMIT;

    if (paymos_build_create_invoice_json(&req, body, sizeof(body), &body_len) == PAYMOS_OK) {
        if (paymos_sign_request("POST", PAYMOS_PATH_INVOICES, "",
                                (const uint8_t *)body, body_len,
                                1700000000, "pk_test_key", "sk_test_secret",
                                &headers) == PAYMOS_OK) {
            /* Send HTTPS POST to https://api.paymos.io/v1/invoices using your RT-Thread TLS/HTTP client
             * with headers:
             *   Authorization:       headers.authorization
             *   X-Request-Timestamp: headers.request_timestamp
             *   Content-Type:        application/json
             */
        }
    }

    /* Validate Hosted Checkout URL returned in payment_url before generating QR code */
    if (paymos_build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX", 0,
                                  checkout_url, sizeof(checkout_url)) == PAYMOS_OK &&
        paymos_is_valid_checkout_url(checkout_url)) {
        /* Render checkout_url QR code on POS display */
    }
}
```

See [`examples/paymos_pos_sample.c`](examples/paymos_pos_sample.c) for a complete RT-Thread FinSH/MSH sample (`paymos_pos_demo`).

## Running Host Conformance & Security Tests

The standalone C99 test suite verifies all **20/20** canonical conformance vectors from [`tests/fixtures/contract.json`](tests/fixtures/contract.json) along with adversarial security, route-isolation, webhook rotation, checkout URL, RFC 9457 ProblemDetails, and `O(N)` redactor tests:

```sh
gcc -std=c99 -O2 -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined \
    -Iinc src/*.c tests/test_paymos.c -o test_paymos && ./test_paymos

clang -std=c99 -O2 -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined \
    -Iinc src/*.c tests/test_paymos.c -o test_paymos && ./test_paymos
```

## Documentation & Resources

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing) | [Terms](https://paymos.io/terms) | [Privacy](https://paymos.io/privacy)

## License

MIT — Copyright (c) 2026 Paymos Labs. Support: `support@paymos.io`.
