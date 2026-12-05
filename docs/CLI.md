# Portus Protocol (`v0.1.0`) — CLI Reference

`portus-protocol` is an agent-first, single-binary CLI for running Portus nodes, relays, conformance suites, autonomous agent workflows, and zero-custody human-in-the-loop approvals.

---

## Global Conventions

- **Output format (`--format json|table`):** All commands emit machine-readable JSON on `stdout` by default (`--format json`). Pass `--format table` for compact terminal tables during human review.
- **`stdout` vs. `stderr`:** `stdout` is strictly structured command output. Long-running server commands (`start`, `relay start`) emit operational logs strictly to `stderr`.
- **Keyring passphrases:** Prefer setting `PORTUS_KEYRING_PASSPHRASE` in the environment instead of passing `--passphrase` in shell history.
- **Deterministic exit codes:**
  - `0` — Success
  - `1` — Runtime / I/O / network / internal error
  - `2` — CLI usage / config / input validation error
  - `3` — Protocol / policy / cryptographic rejection (e.g., capability denied, invalid signature, version conflict)

---

## 1. Node Lifecycle, Config & Conformance

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| `portus-protocol version` | Print binary & protocol version (`0.1.0`) | — |
| `portus-protocol config validate` | Validate a declarative YAML/JSON node profile | `--file <path>` |
| `portus-protocol init` | Bootstrap SQLite DB + encrypted `FileKeyring` | `--config`, `--db`, `--keyring`, `--passphrase`, `--install-skill` |
| `portus-protocol start` | Start HTTP REST + WebSocket node daemon | `--db`, `--keyring`, `--host`, `--port`, `--ui`, `--prometheus`, `--log-format json\|text`, `--log-level off\|error\|warn\|info\|debug`, `--ttl-sweep-seconds`, `--allow-local-admin-unlock` |
| `portus-protocol relay start` | Start standalone untrusted `ADR-023` relay | `--host`, `--port`, `--ttl`, `--log-format`, `--log-level` |
| `portus-protocol conformance` | Execute all `121` normative wire vectors | `--vectors spec/vectors` |

---

## 2. Keys & UCAN Capability Delegation

| Command | Purpose |
| :--- | :--- |
| `portus-protocol key generate [--seed-hex <64-hex>]` | Generate an ML-DSA-65 (FIPS 204) `did:key` keypair (or derive deterministically from a 32-byte seed) |
| `portus-protocol key inspect --did <DID>` | Decode an ML-DSA-65 `did:key` into its 3,904-hex (1,952-byte) public key |
| `portus-protocol key list --keyring <path>` | List public key metadata in an encrypted `FileKeyring` (never prints private keys) |
| `portus-protocol key add --keyring <path> --key-id <id> --kind HUMAN\|AGENT\|ROOT` | Generate or import a key into an encrypted `FileKeyring` |
| `portus-protocol capability issue` | Issue a root-signed UCAN token (`--issuer-seed-hex`, `--subject-did`, `--role-uri`, `--with`, `--can`, `--ttl-seconds`) |
| `portus-protocol capability delegate` | Monotonically attenuate and sub-delegate a parent UCAN token (`prf` chain) |
| `portus-protocol capability verify` | Verify a UCAN token offline against role, state URI, intent, and root public key |
| `portus-protocol capability renew` | Re-issue an expiring UCAN token with a fresh TTL |

---

## 3. Agent Coordination & State Ledger

| Command | Purpose |
| :--- | :--- |
| `portus-protocol agent propose` | Sign and submit a `PROPOSE` `IntentPacket` to `POST /v1/packets` |
| `portus-protocol agent commit` | Sign and submit a `COMMIT` `IntentPacket` |
| `portus-protocol agent reject` | Sign and submit a `REJECT` `IntentPacket` |
| `portus-protocol agent query` | Sign and submit a `QUERY` `IntentPacket` |
| `portus-protocol agent inbox --mode poll\|stream` | Poll pending states or stream live events over WebSocket `/v1/stream` |
| `portus-protocol state list [--status <STATUS>] [-q|--query <TEXT>]` | List and search state objects (`NEGOTIATING`, `ESCALATED`, `COMMITTED`, `REJECTED`) |
| `portus-protocol state get <state_uri>` | Fetch a single materialized state object |
| `portus-protocol state head <state_uri>` | Fetch the current head packet ID and state version |
| `portus-protocol state ledger <state_uri>` | Fetch the full signed packet ledger history |
| `portus-protocol state sync --peer-did <DID> --state-uri <URI>` | Pull and cryptographically verify a signed `LedgerPage` from a trusted peer |

---

## 4. Human-in-the-Loop Attention Deck (`deck`)

| Command | Purpose |
| :--- | :--- |
| `portus-protocol deck list` | List and search hydrated escalated cards (`--human-did`, `--role-uri`, `--urgency`, `-q`/`--query`) |
| `portus-protocol deck show <state_uri>` | Inspect a single hydrated Attention Deck card |
| `portus-protocol deck sign` | Offline-sign a zero-custody `ResolutionEnvelope` using `--keyring` + `--key-id` (or `--human-seed-hex`) |
| `portus-protocol deck resolve` | Submit a signed `ResolutionEnvelope` (`--envelope-file` or inline signing flags) to `POST /v1/deck/resolve` |
| `portus-protocol deck watch` | Interactive terminal review mode for pending escalations (`--once` for non-interactive snapshot) |
| `portus-protocol deck metrics` | Fetch autonomy rate, urgency breakdown, median resolution latency, and top policy breaches (`GET /v1/metrics/attention`) |
| `portus-protocol deck open` | Open the loopback Web Attention Deck (`/deck`) in the default OS browser (`--url`, `--print-only`; strictly loopback-only) |

---

## 5. Roles, Admin Audit & Policy Simulation

| Command | Purpose |
| :--- | :--- |
| `portus-protocol role list` | List roles and derived operational health (`HEALTHY`, `NEEDS_ROTATION`, `QUORUM_UNREACHABLE`) |
| `portus-protocol role hot-swap` | Sign and submit a `ROLE_UPDATE` to hot-swap escalation humans, quorum, or `escalation_ttl` |
| `portus-protocol admin action` | Sign and submit an `AdminAction` (`ROLE_UPDATE`, `PEER_TRUST`, `KEY_ROTATE`) to `POST /v1/admin/action` |
| `portus-protocol admin audit [--limit N]` | Query the append-only signed admin audit log (`GET /v1/admin/audit`) |
| `portus-protocol policy simulate` | Dry-run a candidate role policy against historical ledger packets with attention-impact diffing |

---

## 6. Federation Peers, Schemas, Database & Agent Skill

| Command | Purpose |
| :--- | :--- |
| `portus-protocol peer discover\|list\|add\|trust\|revoke\|remove\|introduce` | Discover signed `NodeIdentityDocument`s and manage peer trust & introduction tokens |
| `portus-protocol schema list\|get\|register\|validate` | List built-in core schemas and register/validate custom declarative JSON Schemas |
| `portus-protocol db stats\|integrity\|export` | Inspect local SQLite database metrics, run `PRAGMA integrity_check`, or export state JSON |
| `portus-protocol skill print\|install` | Print or install the bundled `portus-protocol` Agent Skill (`SKILL.md`) into agent skill directories |

---

For operational adapters (structured logs, Prometheus `/metrics`, webhooks, local `--ui`, and legacy bridge routes), see [`docs/INTEGRATIONS.md`](INTEGRATIONS.md).
