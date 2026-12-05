# Portus Protocol (`v0.1.0`)

**Let autonomous AI agents negotiate and execute real-world actions safely — without giving them a blank check.**

Portus Protocol is a deterministic, cryptographically verifiable coordination layer between autonomous agents and human oversight. Agents propose, negotiate, and commit state changes (payments, schedule shifts, deliverable handoffs, tasks, or custom schemas) within hard policy boundaries. Whenever an action crosses a limit — such as a spend cap, hop limit, external commit, or custom CEL rule — Portus automatically pauses and escalates it for **zero-custody, cryptographically signed human approval**.

It ships as a **single static binary (`portus-protocol`)** with bundled SQLite WAL persistence and an encrypted local keyring — zero cloud dependencies, zero external databases, and zero LLMs in the policy gatekeeper. Use it **100% standalone**, or plug it straight into tools you already run (Prometheus, Grafana, Loki, Slack/PagerDuty webhooks, or existing agent frameworks) without migrating into a new ecosystem.

**Not another dashboard to learn:** Install the bundled Agent Skill (`npx skills add PerceivingAI/portus-protocol`) and let your AI agent operate Portus for you — bootstrapping nodes, managing policies, checking metrics, and streaming events over JSON. You only step in when a policy boundary is crossed: your agent can pop open the local Attention Deck (`portus-protocol deck open`) for a quick, cryptographically signed approval, and you're done.

---

## Key Capabilities

- **Deterministic Policy Guardrails (Zero-LLM Gatekeeper):** Enforces spend caps, schedule-shift limits, autonomous hop limits, allowed namespaces/intents, external-commit guards, and bounded CEL rules deterministically — plus read-only policy simulation against historical ledgers before rolling out changes.
- **Post-Quantum Cryptographic Identity & Scoped Delegation:** Every agent, human, and node has an ML-DSA-65 (FIPS 204) `did:key` identity (`0x1211` multicodec), with hybrid post-quantum TLS (`X25519MLKEM768` via `rustls` + `aws-lc-rs`). Issue short-lived, monotonically attenuated UCAN capability tokens (`prf` chains) so sub-agents only ever hold the narrowest permission they need.
- **Zero-Custody Human-in-the-Loop & Multi-Human Quorum:** The daemon never holds a human's private key. Humans review escalations and sign `ResolutionEnvelope`s via the CLI, terminal watcher (`deck watch`), or opt-in local Web Attention Deck — with atomic multi-human quorum tracking, PTO hot-swaps, and automatic escalation TTL expiration.
- **Federated Multi-Org Coordination & NAT Relay:** Discover peer organizations via signed `NodeIdentityDocument`s (`GET /v1/node`), pull or push cryptographically verified `LedgerPage` mirrors, and exchange packets across NATs through an untrusted store-and-forward relay (`ADR-023`).
- **Agent-First CLI & Native Rust SDK:** JSON-only stdout with deterministic exit codes (`0`/`1`/`2`/`3`), optional `--format table` human review, and an async Rust SDK (`PortusClient`, `AgentClient`, `AgentInbox`, `HumanClient`, `PortusRelayClient`).

## Operations & Integrations

Portus runs 100% standalone by default, and includes opt-in, zero-dependency operational adapters for teams and multi-node agent meshes:

- **Opt-In Local Web Attention Deck (`--ui`):** Self-hosted, loopback-only split-pane review UI with Dark/Light themes, Role Health warnings, quorum progress, and zero-custody CLI sign & resolve commands (private keys stay strictly in your encrypted terminal keyring).
- **Structured `stderr` Logging:** JSONL/text operational logs on `stderr` with automatic secret redaction (`--log-format`, `--log-level`).
- **Prometheus & Grafana (`--prometheus` / `GET /metrics`):** Opt-in, auth-gated Prometheus `0.0.4` metrics with strictly bounded low-cardinality labels.
- **Signed Outbound Webhooks & Legacy Bridge:** Push ML-DSA-65 + HMAC-SHA256 signed escalation webhooks (`notifications.webhooks`), or connect external adapters via `/v1/bridge/status` and `/v1/bridge/sync`.

See [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for configuration examples, Prometheus scrape configs, and signature verification headers.

---

## Quick Start

### 1. Install `portus-protocol`

- **Windows (MSI Installer — recommended):** Download and run `portus-protocol-x86_64-pc-windows-msvc.msi` from [GitHub Releases](https://github.com/PerceivingAI/portus-protocol/releases) (per-user install, no admin required, adds `portus-protocol` to `PATH`, and installs the bundled agent skill; pass `INSTALL_SKILL=0` to skip).
- **Windows (PowerShell one-liner — installs binary + agent skill; set `PORTUS_NO_SKILL=1` to skip skill):**
  ```powershell
  irm https://raw.githubusercontent.com/PerceivingAI/portus-protocol/main/scripts/install.ps1 | iex
  ```
- **macOS / Linux (one-liner — installs binary + agent skill; set `PORTUS_NO_SKILL=1` to skip skill):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/PerceivingAI/portus-protocol/main/scripts/install.sh | sh
  ```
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

## CLI Overview

All `portus-protocol` commands emit machine-readable JSON on `stdout` by default (`--format json|table`) with deterministic exit codes (`0` success, `1` runtime error, `2` validation error, `3` protocol/policy rejection):

- **Lifecycle & Conformance:** `init`, `start` (`--ui`, `--prometheus`, `--log-format`, `--log-level`), `relay start`, `config validate`, `conformance`
- **Identity & Capabilities:** `key` (`generate|inspect|list|add`), `capability` (`issue|delegate|verify|renew`)
- **Agents & Ledger:** `agent` (`propose|commit|reject|query|inbox`), `state` (`list|get|head|ledger|sync`), `schema`, `peer`
- **Human-in-the-Loop & Governance:** `deck` (`list|show|sign|resolve|watch|metrics|open`), `role` (`list|hot-swap`), `admin` (`action|audit`), `policy simulate`
- **Utilities:** `db` (`stats|integrity|export`), `skill` (`print|install`), `version`

See [`docs/CLI.md`](docs/CLI.md) for the complete command and flag reference.

---

## Architecture

Portus Protocol is built as a 7-crate Rust workspace with strict hexagonal dependency boundaries (`portus-protocol-core` has zero I/O; `unsafe_code = "forbid"` workspace-wide), compiling into a single static binary (`portus-protocol`) and a native Rust SDK (`portus-protocol-sdk`).

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the crate dependency graph, packet pipeline, and security invariants, and [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md) for the full post-quantum cryptographic bill of materials (ML-DSA-65, `X25519MLKEM768` TLS, zero-custody keyring, and algorithm policy).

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
