# Portus Protocol (`v0.1.0`)

**Let autonomous AI agents negotiate and execute real-world actions safely — without giving them a blank check.**

Portus Protocol is a deterministic, cryptographically verifiable coordination layer between autonomous agents and human oversight. Agents propose, negotiate, and commit state changes (payments, schedule shifts, deliverable handoffs, tasks, or custom schemas) within hard policy boundaries. Whenever an action crosses a limit — such as a spend cap, hop limit, external commit, or custom CEL rule — Portus automatically pauses and escalates it for **zero-custody, cryptographically signed human approval**.

It ships as a **single static binary (`portus-protocol`)** with bundled SQLite WAL persistence and an encrypted local keyring — zero cloud dependencies, zero external databases, and zero LLMs in the policy gatekeeper. Use it **100% standalone**, or plug it straight into tools you already run (Prometheus, Grafana, Loki, Slack/PagerDuty webhooks, or existing agent frameworks) without migrating into a new ecosystem.

**Not another dashboard to learn:** Install the bundled Agent Skill (`npx skills add PerceivingAI/portus-protocol`) and let your AI agent operate Portus for you — bootstrapping nodes, managing policies, checking metrics, and streaming events over JSON. You only step in when a policy boundary is crossed: your agent can pop open the local Attention Deck (`portus-protocol deck open`) for a quick, cryptographically signed approval, and you're done.

---

## Key Capabilities

- **Deterministic Policy Guardrails (Zero-LLM Gatekeeper):** Enforces spend caps, schedule-shift limits, autonomous hop limits, allowed namespaces/intents, external-commit guards, and bounded CEL rules deterministically — plus read-only policy simulation against historical ledgers before rolling out changes.
- **Cryptographic Identity & Scoped Delegation:** Every agent, human, and node has an Ed25519 `did:key` identity. Issue short-lived, monotonically attenuated UCAN capability tokens (`prf` chains) so sub-agents only ever hold the narrowest permission they need.
- **Zero-Custody Human-in-the-Loop & Multi-Human Quorum:** The daemon never holds a human's private key. Humans review escalations and sign `ResolutionEnvelope`s via the CLI, terminal watcher (`deck watch`), or opt-in local Web Attention Deck — with atomic multi-human quorum tracking, PTO hot-swaps, and automatic escalation TTL expiration.
- **Federated Multi-Org Coordination & NAT Relay:** Discover peer organizations via signed `NodeIdentityDocument`s (`GET /v1/node`), pull or push cryptographically verified `LedgerPage` mirrors, and exchange packets across NATs through an untrusted store-and-forward relay (`ADR-023`).
- **Agent-First CLI & Native Rust SDK:** JSON-only stdout with deterministic exit codes (`0`/`1`/`2`/`3`), optional `--format table` human review, and an async Rust SDK (`PortusClient`, `AgentClient`, `AgentInbox`, `HumanClient`, `PortusRelayClient`).

## Operations & Integrations

Portus runs 100% standalone by default, and includes opt-in, zero-dependency operational adapters for teams and multi-node agent meshes:

- **Opt-In Local Web Attention Deck (`--ui`):** Self-hosted, loopback-only split-pane review UI with Dark/Light themes, Role Health warnings, quorum progress, and in-browser WebCrypto Ed25519 signing.
- **Structured `stderr` Logging:** JSONL/text operational logs on `stderr` with automatic secret redaction (`--log-format`, `--log-level`).
- **Prometheus & Grafana (`--prometheus` / `GET /metrics`):** Opt-in, auth-gated Prometheus `0.0.4` metrics with strictly bounded low-cardinality labels.
- **Signed Outbound Webhooks & Legacy Bridge:** Push Ed25519 + HMAC-SHA256 signed escalation webhooks (`notifications.webhooks`), or connect external adapters via `/v1/bridge/status` and `/v1/bridge/sync`.

See [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for configuration examples, Prometheus scrape configs, and signature verification headers.

---

## Quick Start

### 1. Install `portus-protocol`

- **Prebuilt static binary (Linux, macOS, Windows):** Download the latest archive from [GitHub Releases](https://github.com/PerceivingAI/portus-protocol/releases).
- **Or build / install from source:**
  ```bash
  # Build release binary
  cargo build --release --locked --bin portus-protocol

  # Or install into ~/.cargo/bin
  cargo install --path crates/portus-protocol-cli --locked
  ```

### 2. Bootstrap & Start a Local Node

```bash
# 1. Validate a declarative YAML profile
portus-protocol config validate --file config/default.yaml

# 2. Initialize SQLite database and encrypted FileKeyring
portus-protocol init \
  --config config/default.yaml \
  --db portus.db \
  --keyring portus.keyring.json \
  --passphrase "change-me-strong-passphrase"

# 3. Start the HTTP/WS node daemon (add --ui to enable the local Web Attention Deck at http://127.0.0.1:8787)
portus-protocol start \
  --db portus.db \
  --keyring portus.keyring.json \
  --passphrase "change-me-strong-passphrase" \
  --host 127.0.0.1 \
  --port 8787
```

### 3. Run an Untrusted Store-and-Forward Relay (`ADR-023`)

```bash
portus-protocol relay start --host 127.0.0.1 --port 8790 --ttl 3600
```

### 4. Verify Normative Conformance (`121/121` Vectors)

```bash
portus-protocol conformance --vectors spec/vectors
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
| `portus-protocol deck` | `list`, `show`, `sign`, `resolve`, `watch`, `metrics`, `open` (hydrated Attention Deck, KPIs, loopback UI launcher & zero-custody `ResolutionEnvelope`) |
| `portus-protocol role` | `list`, `hot-swap` (PTO humans, quorum, and `escalation_ttl`) |
| `portus-protocol admin` | `action` (`ROLE_UPDATE`, `PEER_TRUST`, `KEY_ROTATE`), `audit` |
| `portus-protocol db` | `stats`, `integrity`, `export` |
| `portus-protocol skill` | `print`, `install` bundled `portus-protocol` agent skill (`SKILL.md`) |
| `portus-protocol config` | `validate` |
| `portus-protocol conformance` | Execute all `121` normative wire vectors in `spec/vectors/` |

---

## Architecture

For contributors and Rust SDK adopters, the workspace enforces strict hexagonal dependency boundaries across 7 crates:

| Crate | Responsibility |
| :--- | :--- |
| `portus-protocol-core` | Pure wire contracts, URI/JSON Schema/CEL validators, RFC 8785 JCS canonicalizer, Ed25519/`did:key`, UCAN `prf` chains (**zero I/O**) |
| `portus-protocol-policy` | Deterministic 7-rule gatekeeper, A2H card synthesizer, and read-only policy simulator (depends only on `portus-protocol-core`) |
| `portus-protocol-storage` | Bundled SQLite WAL persistence (`rusqlite`), encrypted `FileKeyring` (`zeroize`), and repositories |
| `portus-protocol-daemon` | `StateDaemon` composition root, staged packet pipeline, escalation/quorum engine, declarative config bootstrap |
| `portus-protocol-transport` | Axum HTTP REST + WebSocket server, router-level rate-limit & admission middleware, DNS-pinning SSRF peer client, untrusted `ADR-023` relay, opt-in local Web Attention Deck |
| `portus-protocol-sdk` | Native Rust `PortusClient`, `AgentClient`, `AgentInbox` (poll + WebSocket `/v1/stream`), `HumanClient`, and `PortusRelayClient` |
| `portus-protocol-cli` | Single `portus-protocol` binary composing daemon, relay, conformance runner, and agent/admin CLI |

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
