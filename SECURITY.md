# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in Portus Protocol, please **do not** open a public GitHub issue. Instead, report it privately via GitHub Security Advisories on this repository with:

- A clear description of the vulnerability and affected crate(s)
- Minimal reproduction steps or a failing test case
- Potential impact and any suggested mitigation

## Enforced Security Invariants

This implementation enforces the normative Portus `v0.1.0` security invariants at compile time and runtime:

- **Memory Safety:** `#![forbid(unsafe_code)]` is enforced workspace-wide, and private keys, passphrases, and bearer tokens are wrapped in `zeroize::Zeroizing`.
- **Zero-LLM Gatekeeper:** Policy evaluation (`portus-policy`) is strictly deterministic with bounded CEL depth/chain limits (`PORTUS-SEC-009`), linear-time segment glob matching, and bounded JSON Schema validation.
- **Zero-Custody Human Signing:** Escalation resolutions use human-signed `ResolutionEnvelope`s with single-use replay receipts; the daemon never requires custody of human private keys.
- **SSRF & DNS-Rebinding Defense (`PORTUS-SEC-003`):** Outbound HTTP clients use `SsrfSafeDnsResolver` (`reqwest::dns::Resolve`), `.no_proxy()`, and `redirect::Policy::none()`, unconditionally blocking cloud metadata and link-local IP ranges at connect time.
- **Transport & Admin Hardening:** Router-level rate limiting (separate write and `5x` read/discovery buckets, `/healthz` exempt), concurrency admission caps, CSRF `Origin` checks, security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`), and refusal of `--allow-local-admin-unlock` on non-loopback binds or behind reverse-proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`).
- **Fail-Closed Key Rotation & Atomic Quorum:** Rotated-out keys fail closed by default on live packets (`rotated_key_grace_seconds = 0`), and state/ledger/quorum transitions commit atomically inside single `BEGIN IMMEDIATE` SQLite transactions.
