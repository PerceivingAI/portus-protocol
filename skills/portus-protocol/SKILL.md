---
name: portus-protocol
description: Operate the Portus Protocol v0.1.0 CLI (`portus-protocol`) and daemon for cryptographically verifiable agent state coordination, UCAN capability delegation, human-in-the-loop escalation, policy simulation, peer federation, and untrusted ADR-023 relay messaging. Use when an agent needs to bootstrap a Portus Protocol node, issue/delegate/verify UCAN tokens, propose/commit/query/reject state packets, inspect or sync ledgers, manage federated peers or custom schemas, or run conformance checks.
---

# Portus Protocol (`portus-protocol`) Agent Guide

Use this skill whenever interacting with a Portus Protocol `v0.1.0` node, relay, or local database via the `portus-protocol` CLI.

## Core Conventions

- **JSON-only stdout:** Every `portus-protocol` command outputs structured JSON on stdout by default (always keep the default `--format json`; `--format table` is for human terminal review). Long-running `start` and `relay start` commands emit structured operational logs strictly to `stderr`.
- **Deterministic exit codes:**
  - `0` — Success
  - `1` — Runtime / I/O / network / internal error
  - `2` — Usage / config / input validation error
  - `3` — Protocol / policy / cryptographic rejection (e.g., capability denied, signature invalid, conflict)
- **Passphrases & secrets:** Prefer passing `PORTUS_KEYRING_PASSPHRASE` via environment variable rather than `--passphrase` in shell history. Never log or commit private keys (`*_seed_hex`), keyring files, or bearer tokens.
- **Post-quantum cryptography:** All signatures and `did:key` identities use ML-DSA-65 (FIPS 204, multicodec `0x1211`, 32-byte deterministic seeds); outbound TLS prefers hybrid `X25519MLKEM768` via `rustls` + `aws-lc-rs`.
- **Zero-LLM Gatekeeper:** All policy decisions are deterministic. If a packet breaches role policy (spend cap, hop limit, namespace, external commit, or CEL rule), the daemon escalates it for human-signed `ResolutionEnvelope` approval rather than executing it autonomously.

## Quick Workflows

### 1. Check Installation & Conformance
```bash
portus-protocol version
portus-protocol conformance --vectors spec/vectors
```

### 2. Bootstrap & Start a Local Node
```bash
# Validate a YAML/JSON node profile
portus-protocol config validate --file config/default.yaml

# Initialize SQLite database + AES-256-GCM/scrypt encrypted keyring
portus-protocol init --config config/default.yaml --db portus.db --keyring portus.keyring.json

# Start HTTP REST + WebSocket node daemon (bind loopback for local use; opt-in --ui / --prometheus / --log-format json|text / --log-level off|error|warn|info|debug)
portus-protocol start --db portus.db --keyring portus.keyring.json --host 127.0.0.1 --port 8787
```

### 3. Keys & UCAN Capability Delegation
```bash
# Generate, inspect, or manage encrypted FileKeyring keys (never prints private keys)
portus-protocol key generate
portus-protocol key inspect --did <DID>
portus-protocol key list --keyring portus.keyring.json
portus-protocol key add --keyring portus.keyring.json --key-id backup_human --kind HUMAN

# Issue a root-signed capability token
portus-protocol capability issue \
  --issuer-seed-hex <ROOT_SEED_HEX> \
  --subject-did <AGENT_DID> \
  --role-uri role://org/ap \
  --with "state://org/invoices/*" \
  --can PROPOSE \
  --ttl-seconds 3600

# Monotonically attenuate and sub-delegate to another agent
portus-protocol capability delegate \
  --parent-token <PARENT_TOKEN> \
  --delegator-seed-hex <AGENT_SEED_HEX> \
  --subject-did <SUB_AGENT_DID> \
  --with "state://org/invoices/inv_1" \
  --can PROPOSE \
  --ttl-seconds 1800

# Verify or renew a capability token
portus-protocol capability verify \
  --token <TOKEN> \
  --role-uri role://org/ap \
  --state-uri state://org/invoices/inv_1 \
  --intent PROPOSE \
  --issuer-public-key <ROOT_PUBLIC_KEY_HEX>

portus-protocol capability renew --token <OLD_TOKEN> --issuer-seed-hex <ROOT_SEED_HEX> --ttl-seconds 3600
```

### 4. Submit Agent Packets & Consume Inbox
```bash
# Propose or commit a state change
portus-protocol agent propose \
  --url http://127.0.0.1:8787 \
  --actor-seed-hex <AGENT_SEED_HEX> \
  --role-uri role://org/ap \
  --token <UCAN_TOKEN> \
  --state-uri state://org/invoices/inv_1 \
  --schema-uri schema://core/financial-commitment/v1 \
  --data-file payload.json \
  --state-version 1

portus-protocol agent commit \
  --url http://127.0.0.1:8787 \
  --actor-seed-hex <AGENT_SEED_HEX> \
  --role-uri role://org/ap \
  --token <UCAN_TOKEN> \
  --state-uri state://org/invoices/inv_1 \
  --schema-uri schema://core/financial-commitment/v1 \
  --data-file payload.json \
  --parent-packet-id <PREV_PACKET_ID> \
  --state-version 2

# Reject or query a state
portus-protocol agent reject --url http://127.0.0.1:8787 --actor-seed-hex <SEED> --role-uri <ROLE> --token <TOKEN> --state-uri <URI> --schema-uri <SCHEMA> --state-version 2
portus-protocol agent query  --url http://127.0.0.1:8787 --actor-seed-hex <SEED> --role-uri <ROLE> --token <TOKEN> --state-uri <URI> --schema-uri <SCHEMA> --state-version 1

# Poll escalated/negotiating items or stream live events over WebSocket (/v1/stream)
portus-protocol agent inbox --url http://127.0.0.1:8787 --token <TOKEN> --mode poll
portus-protocol agent inbox --url http://127.0.0.1:8787 --token <TOKEN> --mode stream --limit 5

# Attention Deck inspection & zero-custody human resolution
portus-protocol deck list --url http://127.0.0.1:8787 --token <TOKEN> [--human-did <DID>] [--role-uri <ROLE>] [--urgency CRITICAL_INTERRUPT] [-q "acme 5000"]
portus-protocol deck show --url http://127.0.0.1:8787 --token <TOKEN> state://org/invoices/inv_1
portus-protocol deck sign --state-uri state://org/invoices/inv_1 --action-id APPROVE_ONCE --keyring portus.keyring.json --key-id owner_human --out env.json
portus-protocol deck resolve --url http://127.0.0.1:8787 --token <TOKEN> --envelope-file env.json
portus-protocol deck watch --url http://127.0.0.1:8787 --token <TOKEN> --keyring portus.keyring.json --key-id owner_human [--once]
portus-protocol deck metrics --url http://127.0.0.1:8787 --token <TOKEN>
portus-protocol deck open --url http://127.0.0.1:8787 [--print-only]

# Role PTO hot-swap & signed admin actions / audit
portus-protocol role list --url http://127.0.0.1:8787 --token <TOKEN>
portus-protocol role hot-swap --url http://127.0.0.1:8787 --token <TOKEN> --role-uri role://org/ap --human-did <HUMAN_DID> --quorum 1 --escalation-ttl 24h --keyring portus.keyring.json --key-id root
portus-protocol admin action --url http://127.0.0.1:8787 --token <TOKEN> --kind PEER_TRUST --target <PEER_DID> --payload-file peer.json --keyring portus.keyring.json --key-id root
portus-protocol admin audit --url http://127.0.0.1:8787 --token <TOKEN> --limit 50
```

### 5. Query State, Ledgers & Pull-Sync from Peers
```bash
portus-protocol state list   --url http://127.0.0.1:8787 --token <TOKEN> [--status ESCALATED] [-q "invoice"]
portus-protocol state get    --url http://127.0.0.1:8787 --token <TOKEN> state://org/invoices/inv_1
portus-protocol state head   --url http://127.0.0.1:8787 state://org/invoices/inv_1
portus-protocol state ledger --url http://127.0.0.1:8787 state://org/invoices/inv_1

# Pull and cryptographically verify a signed LedgerPage from a trusted peer
portus-protocol state sync \
  --url http://127.0.0.1:8787 \
  --token <TOKEN> \
  --peer-did <PEER_DID> \
  --state-uri state://partner/invoices/inv_9
```

### 6. Federation Peers, Schemas, Policy Simulation & Database
```bash
# Peer discovery and trust management
portus-protocol peer discover  --endpoint https://peer.example [--expected-did <PEER_DID>]
portus-protocol peer list      --db portus.db
portus-protocol peer add       --db portus.db --peer-did <DID> --org org://partner --endpoint https://peer.example --role role://partner/ap
portus-protocol peer trust     --db portus.db --peer-did <DID> --mirror-grant true
portus-protocol peer revoke    --db portus.db --peer-did <DID>
portus-protocol peer remove    --db portus.db --peer-did <DID>
portus-protocol peer introduce --url https://peer.example --issuer-seed-hex <SEED> --subject-did <SUB> --audience-did <AUD> --org org://acme

# Built-in & custom declarative schemas
portus-protocol schema list     [--db portus.db]
portus-protocol schema get      --schema-uri schema://core/task-negotiation/v1 [--url http://127.0.0.1:8787 | --db portus.db]
portus-protocol schema register --db portus.db --schema-uri schema://acme/ticket/v1 --name ticket --file schema.json
portus-protocol schema validate --schema-uri schema://acme/ticket/v1 --file payload.json [--db portus.db]

# Read-only policy simulation against historical ledger packets
portus-protocol policy simulate --db portus.db --role-uri role://org/ap --policy-file candidate_policy.json

# Database inspection & export
portus-protocol db stats     --db portus.db
portus-protocol db integrity --db portus.db
portus-protocol db export    --db portus.db [--state-uri state://org/invoices/inv_1]

# Untrusted ADR-023 store-and-forward relay
portus-protocol relay start --host 127.0.0.1 --port 8790 --ttl 3600
```

## Security Guardrails for Agents

- Never pass `--allow-local-admin-unlock` on a non-loopback `--host`; the CLI refuses it with exit code `2`.
- Always use the lowest-privilege UCAN attenuation (`--with` scoped to a specific state URI or namespace, short `--ttl-seconds`) when delegating to sub-agents.
- When `portus-protocol` returns exit code `3` with `PORTUS-E-CONFLICT`, fetch `portus-protocol state head` and rebase `parent_packet_id` and `state_version` before retrying.
- When `portus-protocol` escalates a packet (`status: ESCALATED`), do not attempt to bypass policy; wait for human resolution via the Attention Deck / `ResolutionEnvelope`.
