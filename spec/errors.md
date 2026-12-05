# Portus Protocol v0.1.0 — Stable Error Codes

**Status:** Normative for wire protocol `0.1.0`.

Every HTTP error response carries a stable machine-readable `error_code` and a
human-readable `error` string. Clients MUST branch on `error_code`, never on the
message text. Error messages are diagnostic and may change without a protocol
version bump.

## Error Code Table

| Code | HTTP | Meaning | Retryable | Typical condition |
| :--- | :--- | :--- | :--- | :--- |
| `PORTUS-E-VALIDATION` | `400` | Structural or field validation failed | No | Missing field, malformed URI, invalid payload schema, stale signed-envelope timestamp |
| `PORTUS-E-AUTH` | `401` | Sender authentication or human authorization failed | No | `HUMAN_DIRECT` from an unauthorized actor, missing deck session |
| `PORTUS-E-CAPABILITY` | `403` | Capability claim is invalid or does not authorize the operation | No | Wrong subject, audience, role, state, intent, expiry, `nbf`, `prf` |
| `PORTUS-E-POLICY` | `400` | Policy configuration is invalid or cannot be evaluated | No | Invalid CEL expression, negative limit, malformed role policy |
| `PORTUS-E-CONFLICT` | `409` | Optimistic concurrency or causal DAG conflict | Yes, after re-read | Wrong `state_version` or `parent_packet_id` |
| `PORTUS-E-REPLAY` | `409` | Duplicate or replayed packet | No | Duplicate `packet_id` |
| `PORTUS-E-QUERY` | `400` | `QUERY` is invalid for the target state | No | `QUERY` against a non-existent state object |
| `PORTUS-E-ROLE` | `400` | Governing role is missing or invalid | No | Unregistered `role_uri`, role signature failure |
| `PORTUS-E-REVOKED` | `403` | Actor, role, or capability is revoked | No | Signed revocation is effective at submission time |
| `PORTUS-E-TTL` | `409` | Escalation TTL expired | No | Human action at or after `expires_at` |
| `PORTUS-E-QUORUM` | `409` | Quorum action is invalid | No | Duplicate signer, mixed `action_id`, payload override on multi-human commit |
| `PORTUS-E-BODY` | `413` | HTTP body exceeds `1 MiB` | No | Oversized JSON request |
| `PORTUS-E-ORIGIN` | `403` | Cross-origin browser request rejected | No | `Origin` host does not match `Host` |
| `PORTUS-E-NOT_FOUND` | `404` | Requested resource does not exist | No | Unknown state URI or route |
| `PORTUS-E-SCHEMA` | `400` | Payload schema is unregistered or structurally invalid | No | Unknown `schema://` URI |
| `PORTUS-E-SIGNATURE` | `400` | ML-DSA-65 signature verification failed | No | Packet, role, envelope, or revocation signature mismatch |
| `PORTUS-E-TRUST` | `403` | Trust proof is not accepted by this node | No | Untrusted `LEGACY_BRIDGE`, peer without `KNOWN_PEER`/`INTRO_TOKEN` |
| `PORTUS-E-QUOTA` | `429` | Per-peer request quota exceeded | After `Retry-After` | Federation peer rate limit |
| `PORTUS-E-INTERNAL` | `500` | Unhandled server failure | Maybe | SQLite I/O, unexpected exception |

## Precedence

The implementation classifies errors in this order:

1. Explicit `PortusError.code`.
2. `OptimisticConcurrencyError` → `PORTUS-E-CONFLICT`.
3. `EscalationExpiredError` → `PORTUS-E-TTL`.
4. `PayloadTooLargeError` → `PORTUS-E-BODY`.
5. Message classification in `src/transport/error-codes.ts`.

The message classification exists only for existing thrown `Error` paths. New
code MUST throw `PortusError` with an explicit code.

## HTTP Response Shape

```json
{
  "error": "Human 'did:key:z5Fb...' is not an authorized escalation human for role 'role://acme-studio/accounts-payable'.",
  "error_code": "PORTUS-E-AUTH"
}
```

Packet ingestion additionally returns `"accepted": false`. Deck resolution
returns `"resolved": false`. Clients MUST NOT depend on those fields for error
classification; `error_code` is authoritative.

## Security Notes

- `PORTUS-E-SIGNATURE`, `PORTUS-E-CAPABILITY`, `PORTUS-E-REVOKED`, and
  `PORTUS-E-TRUST` are security-relevant and MUST be logged without secrets.
- `PORTUS-E-CONFLICT` and `PORTUS-E-REPLAY` are expected under concurrent
  writers and MUST NOT be treated as authentication failures.
- Error responses MUST NOT echo private keys, passphrases, capability tokens, or
  raw SQLite statements. The current implementation returns only the error
  message; operators MUST keep detailed traces in local logs.

## Conformance

`spec/vectors/state.json` includes `expect.error_code` and
`expect.http_status` for conflict, replay, and query cases. The TypeScript
runner compares both. The Python verifier covers wire and policy codes that do
not require an HTTP server.
