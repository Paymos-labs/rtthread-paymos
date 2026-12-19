# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos-rtthread` (`rtthread-paymos`), please report it privately to **security@paymos.io** instead of opening a public issue.

Please include:
- A concise description of the issue and affected C99 module (`src/paymos_*.c` or `inc/paymos.h`).
- Minimal reproduction input or test case.
- Expected vs. actual behavior and impact assessment.

We acknowledge security reports within 2 business days and coordinate disclosure with reporters.

## Embedded Security Guarantees

- **Single Locked API Host:** All requests target `https://api.paymos.io` exclusively (Production and Sandbox are selected strictly by API key prefix `pk_live_*` / `rk_live_*` vs. `pk_test_*` / `rk_test_*`). Loopback HTTP (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`) requires explicit opt-in for local automated testing only.
- **Route-vs-Role & Environment Isolation:** Enforced on both raw and up to 6 passes of percent-decoded lowercase paths (rejecting matrix parameters `;` / `%3B` / `%253B`, dot traversal, backslashes, control characters, and deeper encoding). `/v1/time` is refused for signing, payout routes require `rk_*`, payment routes require `pk_*`, `/v1/sandbox/*` requires `*_test_*`, and widget tokens (`wgt_*`) are rejected.
- **Constant-Time Webhook Verification:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) using branchless constant-time comparison across all `(secret, v1)` pairs with zero early exit, RFC 9110 header name checks rejecting aliases and duplicates, dual-secret rotation, and `0..86400s` replay tolerance.
- **Hosted Checkout URL Allowlist:** Accepts only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` (`1..128` ASCII `[A-Za-z0-9_-]`), rejecting embedded key prefixes, uppercase hosts/schemes, ports, userinfo, queries, fragments, percent-encoding, and traversal.
- **Fail-Closed Linear `O(N)` Secret Redaction:** Defeats Pass-0 prefix blinding across up to 6 shadow decode passes, handles quoted and repeated auth schemes, preserves RFC 9110 challenge parameters (`Basic realm="Paymos"`), and runs a fail-closed post-check on emitted output.
- **Memory & Key Hygiene:** Cryptographic contexts wipe intermediate buffers and HMAC outer-pad key material with volatile writes (`paymos_secure_zero`) on finalization. Verified under GCC and Clang with `-std=c99 -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined`.

For canonical API and webhook documentation, see [Paymos Overview](https://paymos.io/docs/overview) and [Webhook Verification](https://paymos.io/docs/webhooks/verify).
