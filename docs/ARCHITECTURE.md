# Portus Protocol (`v0.1.0`) — Architecture

Portus Protocol is implemented as a 7-crate Rust workspace with strict hexagonal dependency boundaries, compiling into a single static binary (`portus-protocol`) and a native Rust SDK (`portus-protocol-sdk`).

---

## 1. Hexagonal Crate Boundaries

Dependency direction flows strictly inward toward `portus-protocol-core`:

```text
                ┌────────────────────────┐
                │   portus-protocol-cli  │  (single static binary)
                └───────┬────────┬───────┘
                        │        │
        ┌───────────────┘        └───────────────┐
        ▼                                        ▼
┌───────────────────────────┐        ┌────────────────────────┐
│ portus-protocol-transport │        │  portus-protocol-sdk   │
└─────────────┬─────────────┘        └───────────┬────────────┘
              ▼                                  │
┌───────────────────────────┐                    │
│  portus-protocol-daemon   │                    │
└──────┬────────────┬───────┘                    │
       ▼            ▼                            │
┌────────────┐ ┌─────────────────────────┐       │
│  -policy   │ │ portus-protocol-storage │       │
└─────┬──────┘ └────────────┬────────────┘       │
      └──────────────┬──────┴────────────────────┘
                     ▼
        ┌─────────────────────────┐
        │  portus-protocol-core   │  (pure logic, zero I/O)
        └─────────────────────────┘
```

| Crate | Responsibility | Allowed Internal Dependencies |
| :--- | :--- | :--- |
| `portus-protocol-core` | Wire contracts, URI/JSON Schema/CEL validators, RFC 8785 JCS canonicalizer, post-quantum ML-DSA-65 (FIPS 204)/`did:key`, bounded monotonic UCAN `prf` chains (**zero I/O**: no `tokio`, `rusqlite`, `reqwest`, `std::fs`, or `std::net`) | None |
| `portus-protocol-policy` | Deterministic 7-rule gatekeeper, server-side A2H card synthesizer, and read-only historical policy simulator | `portus-protocol-core` |
| `portus-protocol-storage` | Bundled SQLite WAL persistence (`rusqlite`), AES-256-GCM + scrypt encrypted `FileKeyring` (`zeroize`), and repositories | `portus-protocol-core` |
| `portus-protocol-daemon` | `StateDaemon` composition root, 7-stage packet pipeline, escalation/quorum engine, background TTL sweeper, admin RBAC & audit, declarative YAML config bootstrap | `portus-protocol-core`, `portus-protocol-policy`, `portus-protocol-storage` |
| `portus-protocol-transport` | Axum HTTP REST + WebSocket server, router-level rate-limit & admission middleware, DNS-pinning SSRF peer client, signed outbound webhooks, untrusted `ADR-023` relay, structured `stderr` logging, zero-dependency Prometheus `/metrics`, opt-in local Web Attention Deck | `portus-protocol-core`, `portus-protocol-daemon` |
| `portus-protocol-sdk` | Native async Rust `PortusClient`, `AgentClient`, `AgentInbox` (poll + WebSocket `/v1/stream`), `HumanClient`, and `PortusRelayClient` | `portus-protocol-core` |
| `portus-protocol-cli` | Single `portus-protocol` binary composing daemon, relay, conformance runner, and agent/admin/deck CLI | Workspace crates |

---

## 2. Packet Pipeline & Human-in-the-Loop Flow

1. **Ingress & Auth:** Agent submits a signed `IntentPacket` to `POST /v1/packets` carrying a UCAN capability token (`prf` chain).
2. **Cryptographic & Schema Verification:** `StateDaemon` verifies RFC 8785 JCS canonical ML-DSA-65 (FIPS 204) signature, actor key history (fail-closed on rotated keys), UCAN attenuation/expiry/depth, and payload schema validity.
3. **Deterministic 7-Rule Gatekeeper (`portus-protocol-policy`):** Evaluates allowed namespaces, allowed intents, spend cap, schedule-shift cap, hop limit, external-commit guard, and bounded CEL expressions (`SEC-009`). **No LLM is ever invoked.**
4. **Commit or Escalate:**
   - Within bounds → state advances (`NEGOTIATING` / `COMMITTED`) atomically in SQLite WAL.
   - Policy breached → state transitions to `ESCALATED` with server-synthesized A2H decision controls and optional `escalation_ttl`.
5. **Zero-Custody Human Resolution:** Authorized human(s) sign a `ResolutionEnvelope` locally using the encrypted CLI keyring (`portus-protocol deck sign` / `deck resolve`) and submit via `POST /v1/deck/resolve`. Multi-human quorum tracks distinct authorized signers atomically in SQLite until quorum is satisfied (`COMMITTED`) or rejected (`REJECTED`).

---

## 3. Security & Engineering Invariants

- **Post-quantum cryptography & strict algorithm policy:** All signatures and `did:key` identities use **ML-DSA-65 (FIPS 204)** (`SignatureAlgorithm::MlDsa65`, multicodec `0x1211`, 1,952-byte public keys, 3,309-byte signatures, 32-byte deterministic seeds) with zero legacy downgrade paths. Outbound TLS uses `rustls` with `aws-lc-rs` and `prefer-post-quantum` (`X25519MLKEM768`). At-rest keyring encryption uses AES-256-GCM + `scrypt`. See [`docs/CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) for the full cryptographic bill of materials.
- **Memory safety:** `unsafe_code = "forbid"` enforced workspace-wide via `[workspace.lints.rust]`.
- **Strict lints:** Clippy `pedantic`, `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, and `dbg_macro` denied with `-D warnings`.
- **Secret hygiene:** Private keys, keyring passphrases, and bearer tokens are wrapped in `zeroize::Zeroizing`; structured operational logs recursively redact sensitive keys.
- **Network & UI hardening:** Outbound peer/webhook HTTP clients pin DNS resolution against SSRF (blocking cloud metadata and private ranges by default); the opt-in Web Attention Deck (`--ui`) is strictly loopback-only with `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`.

---

## 4. Normative Specification & Conformance

- `spec/` contains the normative Portus Protocol `v0.1.0` specification (`spec/portus-0.1.0.md`, `spec/security-conformance.md`, `spec/errors.md`, `spec/compatibility.md`) and `121` wire conformance vectors (`spec/vectors/`).
- Run `portus-protocol conformance --vectors spec/vectors` (or `cargo test --workspace`) to verify full wire conformance.
