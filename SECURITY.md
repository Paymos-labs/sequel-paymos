# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to `security@paymos.io` instead of opening a public issue.

Include:
- Affected version of `sequel-paymos`, Ruby version, Sequel version, and database adapter.
- Minimal reproduction steps or failing test case (redact any live credentials).
- Expected versus observed security behavior.

We acknowledge security reports within 2 business days and coordinate disclosure once a fix is released.

## Security Architecture

- **Constant-time dual-secret webhook verification**: Evaluates both primary and rotated `whsec_*` slots across every `v1=` digest via `OpenSSL.fixed_length_secure_compare` without early exit, using a non-prefixed constant-work dummy HMAC key when secret material is missing or malformed so verification fails closed with a uniform HTTP `401` and zero secret-presence oracle.
- **Strict HTTP framing & RFC 8259 JSON parsing**: Rejects non-POST methods and override headers/parameters (`405` + `Allow: POST`), enforces a 1 MiB body limit (`413`), restricts `Content-Encoding` to absent or single `identity` (`415`), blocks `Content-Length`/`Transfer-Encoding` smuggling, forbidden signature header aliases, and duplicate headers (`400`), and parses JSON with a hand-written RFC 8259 parser rejecting duplicate keys (including `\uXXXX` escapes), nesting depth > 32, numeric tokens > 64 chars or exponent DoS, lone surrogates, and control/format characters.
- **Database & model invariants**: Enforces monotonic invoice terminal-state transitions, immutable `is_test` (sandbox-to-live isolation), immutable terminal financial fields, strict 11-network Payment Channel enforcement (rejecting deposit-only `NEAR` and `SUI`), and non-regressing confirmed deposits on both Sequel model saves and dataset bulk updates.
- **Transactional lease isolation**: `SequelPaymos::WebhookStore` uses unique `event_id` constraints, 128-bit random `owner_token` leases, nested savepoints, and ownership-verified rollbacks so failed handlers never corrupt outer caller transactions or release another worker's lease.
- **Linear-time secret redaction**: `SequelPaymos::Redactor` scrubs credentials, auth headers, `v1=` digests, ANSI/ECMA-48 control-string splices, and multi-pass escaped secrets in guaranteed `O(N)` time.
