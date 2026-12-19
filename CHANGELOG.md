# Changelog

All notable changes to `rtthread-paymos` (`paymos-rtthread`) are documented in this file.

## [1.0.0] - 2026-12-19

### Added
- Initial zero-dependency ISO C99 release targeting the RT-Thread package ecosystem (`RT-Thread/packages`, `SConscript`, `Kconfig`, `package.json`).
- Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, and branchless constant-time comparison with volatile secret wiping (`paymos_secure_zero`).
- Canonical Paymos Merchant API v1 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), empty-body `""` rule, RFC 3986 encode-before-sort query canonicalization, single locked host `https://api.paymos.io` (with explicit loopback opt-in), and 6-pass percent-decoded route-vs-role/environment enforcement.
- Constant-time `X-Webhook-Signature` verification with RFC 9110 header validation, alias/duplicate rejection, dual-secret rotation (`secret` + `previous_secret`), and `0..86400s` replay tolerance.
- Strict Hosted Checkout URL builder and allowlist validator (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
- Validated RFC 8259 JSON payload builders for invoices (8-field allowlist), invoice cancellation (`{"reason":"..."}`), payment channels (`project_id` + `external_id` only), refunds (`full` / `overpayment`), withdrawals (>2dp precision up to 18dp; rejects deposit-only `NEAR` and `SUI`), and payment confirmation.
- Canonical domain catalog: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) kept strictly separate from gold-backed `XAUT`, 13 mainnet deposit networks vs. 11 withdrawal / Payment Channel networks, 45 ISO 4217 fiat invoicing currencies, 9 invoice statuses, and 18 webhook event types.
- Fail-closed strictly linear `O(N)` secret redactor (zero regex) with 6-pass shadow decoding, RFC 9110 challenge parameter preservation, and fail-closed post-check.
- RFC 9457 `ProblemDetails` model, mandatory security headers, serializer, and zero-dependency strict JSON parser.
- Standalone host test suite pinning all 20/20 conformance vectors from `contract.json` plus adversarial security and `O(N)` scaling tests.
