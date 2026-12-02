# Portus Protocol (`v0.1.0`)

A deterministic, cryptographically verifiable state-coordination protocol for autonomous agents and human-in-the-loop governance — shipped as a single static Rust binary (`portus-protocol`) and native Rust SDK (`portus-protocol-sdk`).

## Key Capabilities

- **Zero-LLM Deterministic Gatekeeper (`portus-protocol-policy`):** 7-rule policy enforcement with bounded CEL evaluation, namespace/intent/spend/hop guards, and read-only historical policy simulation.
- **Cryptographic Identity & Delegation (`portus-protocol-core`):** Ed25519 `did:key` identities, RFC 8785 JCS canonical signing, and bounded monotonic UCAN `prf` capability chains.
- **Zero-Custody Human Escalation & Multi-Human Quorum (`portus-protocol-daemon`):** Out-of-bounds agent packets deterministically escalate with server-synthesized A2H controls; humans approve/reject via signed `ResolutionEnvelope`s with atomic SQLite quorum tracking.
- **Federated Discovery, Verified Mirroring & Untrusted NAT Relay (`portus-protocol-transport`):** Signed `NodeIdentityDocument` discovery (`GET /v1/node`), pull-based and push-based `LedgerPage` mirroring (`POST /v1/ledger/sync`, `POST /v1/ledger/import`), and untrusted store-and-forward relay (`ADR-023`).
- **Single Static Binary & Native Rust SDK (`portus-protocol-cli`, `portus-protocol-sdk`):** Bundled SQLite WAL persistence, AES-256-GCM + scrypt encrypted keyring, JSON-native CLI with deterministic exit codes (`0`/`1`/`2`/`3`), and async `PortusClient`, `AgentClient`, `AgentInbox` (polling + WebSocket `/v1/stream`), and `PortusRelayClient`.

---

## Architecture

The workspace enforces strict hexagonal dependency boundaries across 7 crates:

| Crate | Responsibility |
| :--- | :--- |
| `portus-protocol-core` | Pure wire contracts, URI/JSON Schema/CEL validators, RFC 8785 JCS canonicalizer, Ed25519/`did:key`, UCAN `prf` chains (**zero I/O**) |
| `portus-protocol-policy` | Deterministic 7-rule gatekeeper, A2H card synthesizer, and read-only policy simulator (depends only on `portus-protocol-core`) |
| `portus-protocol-storage` | Bundled SQLite WAL persistence (`rusqlite`), encrypted `FileKeyring` (`zeroize`), and repositories |
| `portus-protocol-daemon` | `StateDaemon` composition root, staged packet pipeline, escalation/quorum engine, declarative config bootstrap |
| `portus-protocol-transport` | Axum HTTP REST + WebSocket server, router-level rate-limit & admission middleware, DNS-pinning SSRF peer client, untrusted `ADR-023` relay |
| `portus-protocol-sdk` | Native Rust `PortusClient`, `AgentClient`, `AgentInbox` (poll + WebSocket `/v1/stream`), and `PortusRelayClient` |
| `portus-protocol-cli` | Single `portus-protocol` binary composing daemon, relay, conformance runner, and agent/admin CLI |

---

## Quick Start

### Build or Install from Source

```bash
# Build release binary
cargo build --release --locked --bin portus-protocol

# Or install into ~/.cargo/bin
cargo install --path crates/portus-protocol-cli --locked
```

### Verify Normative Conformance (`121/121` Vectors)

```bash
./target/release/portus-protocol conformance --vectors spec/vectors
```

### Bootstrap & Run a Local Node

```bash
# 1. Validate a declarative YAML profile
./target/release/portus-protocol config validate --file config/default.yaml

# 2. Initialize SQLite database and encrypted keyring
./target/release/portus-protocol init \
  --config config/default.yaml \
  --db portus.db \
  --keyring portus.keyring.json \
  --passphrase "change-me-strong-passphrase"

# 3. Start the HTTP/WS node daemon
./target/release/portus-protocol start \
  --db portus.db \
  --keyring portus.keyring.json \
  --passphrase "change-me-strong-passphrase" \
  --host 127.0.0.1 \
  --port 8787
```

### Run an Untrusted Store-and-Forward Relay (`ADR-023`)

```bash
./target/release/portus-protocol relay start --host 127.0.0.1 --port 8790 --ttl 3600
```

---

## Agent Skill Installation

Portus Protocol ships an Agent Skill ([`skills/portus-protocol/SKILL.md`](skills/portus-protocol/SKILL.md)) so AI coding and autonomous agents automatically know how to invoke `portus-protocol`, parse its JSON output, respect deterministic exit codes, and follow security guardrails.

- **Install directly from GitHub (works with `npx skills`):**
  ```bash
  npx skills add PerceivingAI/portus-protocol
  ```
- **Install from the single `portus-protocol` binary (auto-detects standard agent skill folders, or pass `--dir`):**
  ```bash
  portus-protocol skill install
  # or specify a target directory:
  portus-protocol skill install --dir ~/.claude/skills
  # or print the bundled SKILL.md:
  portus-protocol skill print
  ```
- **Install during node initialization:**
  ```bash
  portus-protocol init --config config/default.yaml --db portus.db --keyring portus.keyring.json --install-skill
  ```

---

## CLI Command Reference

All `portus-protocol` commands emit machine-readable JSON on stdout by default (`--format json|table` for optional human table review) and use deterministic exit codes:

- `0` — Success
- `1` — Runtime / I/O / internal error
- `2` — CLI usage / config / input validation error
- `3` — Protocol / policy / cryptographic rejection

| Command Group | Subcommands |
| :--- | :--- |
| `portus-protocol version` | Print binary and protocol version |
| `portus-protocol init` | Bootstrap SQLite DB + encrypted `FileKeyring` from YAML/JSON config |
| `portus-protocol start` | Start HTTP REST + WebSocket node daemon (`--ui`, `--prometheus`, `--log-format`, `--log-level`) |
| `portus-protocol relay` | `start` standalone untrusted `ADR-023` relay (`--log-format`, `--log-level`) |
| `portus-protocol key` | `generate`, `inspect`, `list`, `add` (encrypted `FileKeyring` management) |
| `portus-protocol capability` | `issue`, `delegate`, `verify`, `renew` |
| `portus-protocol schema` | `list`, `get`, `register`, `validate` |
| `portus-protocol state` | `list`, `get`, `head`, `ledger`, `sync` |
| `portus-protocol peer` | `discover`, `list`, `add`, `trust`, `revoke`, `remove`, `introduce` |
| `portus-protocol policy` | `simulate` |
| `portus-protocol agent` | `propose`, `commit`, `reject`, `query`, `inbox` (`--mode poll\|stream`) |
| `portus-protocol deck` | `list`, `show`, `sign`, `resolve`, `watch` (hydrated Attention Deck & zero-custody `ResolutionEnvelope`) |
| `portus-protocol role` | `list`, `hot-swap` (PTO humans, quorum, and `escalation_ttl`) |
| `portus-protocol admin` | `action` (`ROLE_UPDATE`, `PEER_TRUST`, `KEY_ROTATE`), `audit` |
| `portus-protocol db` | `stats`, `integrity`, `export` |
| `portus-protocol skill` | `print`, `install` bundled `portus-protocol` agent skill (`SKILL.md`) |
| `portus-protocol config` | `validate` |
| `portus-protocol conformance` | Execute all `121` normative wire vectors in `spec/vectors/` |

---

## Operations & Integrations

Portus stays 100% standalone by default, with opt-in, zero-dependency adapters for production fleets:

- **Structured `stderr` Logging:** JSONL/text operational logs on `stderr` with secret redaction (`observability.log_format`, `observability.log_level`).
- **Prometheus & Grafana (`GET /metrics`):** Opt-in, auth-gated Prometheus exposition format `0.0.4` with strictly bounded low-cardinality labels (`observability.prometheus_enabled` / `--prometheus`).
- **Outbound Webhooks, Local Web UI (`--ui`), & Legacy Bridge:** See [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for configuration, scrape snippets, and verification headers.

---

## Profiles & Normative Specification

- `spec/` — Normative Portus Protocol `v0.1.0` specification and `121` wire conformance vectors (`spec/vectors/`).
- `config/` — Canonical declarative YAML profiles:
  - `default.yaml` — Base personal node defaults
  - `tier1-personal.example.yaml` — Personal agent-first node
  - `tier2-smb.example.yaml` — Multi-role SMB / team node with quorum & custom policies
  - `agent-mesh.example.yaml` — Federated agent mesh with custom declarative schemas & peers

---

## Development & Verification

```bash
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
