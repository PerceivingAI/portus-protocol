# AGENTS.md — Portus Protocol (`v0.1.0`)

## Overview
This repository implements the normative **Portus Protocol `v0.1.0`** in Rust as a single static binary (`portus-protocol`) and native Rust SDK (`portus-protocol-sdk`).

## Workspace & Hexagonal Architecture
Dependency direction is strictly enforced across `crates/`:

- `portus-protocol-core`: Pure wire contracts, URI/JSON Schema/CEL validators, RFC 8785 JCS canonicalizer, post-quantum ML-DSA-65 (FIPS 204)/`did:key`, bounded monotonic UCAN `prf` chains. **Zero I/O rule:** MUST NOT depend on `tokio`, `rusqlite`, `reqwest`, `std::fs`, or `std::net`.
- `portus-protocol-policy`: Deterministic 7-rule gatekeeper and policy simulator. Depends **only** on `portus-protocol-core`.
- `portus-protocol-storage`: Bundled SQLite WAL persistence (`rusqlite`), encrypted keyring (`zeroize`), and repositories. Depends on `portus-protocol-core`.
- `portus-protocol-daemon`: `StateDaemon` composition root, staged packet pipeline, escalation/quorum, and admin audit. Depends on `portus-protocol-core`, `portus-protocol-policy`, `portus-protocol-storage`.
- `portus-protocol-transport`: HTTP REST + WebSocket server, peer client, federation sync/mirroring, and untrusted store-and-forward relay (`ADR-023`). Depends on `portus-protocol-core`, `portus-protocol-daemon`.
- `portus-protocol-sdk`: Native Rust `PortusClient`, `AgentClient`, `AgentInbox` (poll + WebSocket `/v1/stream`), and `PortusRelayClient`. Depends on `portus-protocol-core`.
- `portus-protocol-cli` (`crates/portus-protocol-cli`): Single `portus-protocol` binary (`0`/`1`/`2`/`3` deterministic exit codes). Composes daemon, transport, and SDK crates.

## Normative Specification & Profiles
- `spec/` contains the normative Portus `v0.1.0` specification and `121` wire conformance vectors (`spec/vectors/`). **Do not edit `spec/`** unless syncing an upstream normative spec revision.
- `config/` contains canonical declarative YAML profiles (`default.yaml`, `agent-mesh.example.yaml`, `tier1-personal.example.yaml`, `tier2-smb.example.yaml`).

## Engineering & Security Invariants
- `unsafe_code = "forbid"` is enforced workspace-wide via `[workspace.lints.rust]`.
- Keep `[workspace.lints.clippy]` clean (`pedantic`, `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`).
- Never introduce an LLM into the policy gatekeeper or daemon.
- Wrap private keys, keyring passphrases, and bearer tokens in `zeroize::Zeroizing`.

## Standard Verification Commands
```bash
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --locked --bin portus-protocol
```
