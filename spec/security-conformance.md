# Portus Security Conformance Matrix

**Scope:** `PORTUS-SEC-001` through `PORTUS-SEC-017`, plus the Phase 1 identity
paths. This matrix is normative for the security regression budget, not a claim
that every item is fully covered by the portable vector runner.

| Class | Control | Conformance evidence |
| :--- | :--- | :--- |
| `PORTUS-SEC-001` | HTML escaping and HTTP security headers | `tests/unit/security-hardening.test.ts`; CSP assertions |
| `PORTUS-SEC-002` | Forged `LEGACY_BRIDGE` signer rejected | `auth-legacy-bridge-untrusted`; `tests/unit/security-hardening.test.ts` |
| `PORTUS-SEC-003` | SSRF and unsafe peer endpoint schemes | `tests/unit/security-hardening.test.ts`; `policy`/bridge tests |
| `PORTUS-SEC-004` | Prototype-pollution stripping; 1 MiB body cap | `state-prototype-keys` vector; `tests/unit/security-hardening.test.ts` |
| `PORTUS-SEC-005` | CRLF/angle-bracket MIME and SMTP injection | `tests/unit/security-hardening.test.ts` |
| `PORTUS-SEC-006` | Negative `scope_delta_usd` rejected | `tests/unit/security-hardening.test.ts`; `policy-deliverable-scope` |
| `PORTUS-SEC-007` | Direct `RESOLVE` cannot bypass quorum/TTL | `tests/unit/security-hardening.test.ts`; `quorum-*` vectors |
| `PORTUS-SEC-008` | Quorum action/payload substitution rejected | `quorum-action-mismatch`, `quorum-payload-override` |
| `PORTUS-SEC-009` | CEL concat bound and duration overflow | `tests/unit/security-hardening.test.ts` |
| `PORTUS-SEC-010` | Unregistered-role self-signed packets rejected | `tests/unit/security-audit-regressions.test.ts`; `state` missing-role path |
| `PORTUS-SEC-011` | `HUMAN_DIRECT` restricted to escalation humans | `auth-human-direct-unauthorized`, `policy-resolve-unauthorized`; security test |
| `PORTUS-SEC-012` | `LEGACY_BRIDGE` requires trusted bridge DID | `auth-legacy-bridge-trusted`, `auth-legacy-bridge-untrusted`; security test |
| `PORTUS-SEC-013` | Tampered `RoleContract` rejected | `sig-role-tampered` |
| `PORTUS-SEC-014` | Cross-origin HTTP/WS rejected | `tests/unit/security-audit-regressions.test.ts` |
| `PORTUS-SEC-015` | IPv4-mapped IPv6 metadata endpoints blocked | `tests/unit/security-audit-regressions.test.ts` |
| `PORTUS-SEC-016` | Inbound email cannot reply into another sender's thread | `tests/unit/security-audit-regressions.test.ts` |
| `PORTUS-SEC-017` | `QUERY` cannot mutate state or regress status | `state-query-non-mutation` |
| Phase 1 auth | Signed `ResolutionEnvelope`; no private keys over HTTP | `tests/integration/http-api.test.ts`; `sig-resolution-envelope` |
| Phase 1 identity | Keyring, rotation, revocation, key history | `tests/integration/identity-lifecycle.test.ts`; `sig-revocation` |
| Phase 2 replay | Duplicate `packet_id` rejected | `state-duplicate-packet-id` |

## Fuzz Budget

`npm run fuzz` runs deterministic seeded fuzz loops for:

- `parseRfc5322Message`
- `ImapStreamReader`
- CEL tokenizer/parser/evaluator
- `validateIntentPacket`

Default budget is `250 ms` per target, overridable with `PORTUS_FUZZ_MS`. CI runs
the default bounded budget. Failures are implementation bugs, not vector
mismatches, and MUST be fixed before release.
