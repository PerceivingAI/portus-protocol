# Portus Protocol 0.1.0 — Normative Specification

**Protocol version:** `0.1.0`  
**Status:** Normative wire contract (`portus-protocol` v0.2.0).
**Conformance:** `spec/vectors/`, `npm run conformance`.

This document is normative. The TypeScript implementation is a reference
implementation, not the specification. Behavior not described here is not part
of protocol `0.1.0` and MUST NOT be relied on by interoperating peers.

Keywords **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**,
**MAY**, and **OPTIONAL** are interpreted as RFC 2119.

---

## 1. Protocol Version and Compatibility

1. `IntentPacket.protocol_version` and `NodeConfig.protocol_version` MUST be the
   literal `"0.1.0"`.
2. Any wire-incompatible change to packet fields, state ownership, trust-proof
   semantics, capability claims, event fields, or state transitions MUST use a
   new protocol version.
3. Additive fields that old implementations ignore MAY remain `0.1.0` only when
   the old implementation can safely ignore them. The compatibility policy is in
   [`compatibility.md`](compatibility.md).
4. Payload schema URIs carry their own major version (`/v1`, `/v2`). A payload
   schema change that is not backward compatible MUST use a new schema URI.

### 1.1 Scope and Non-Goals

Portus `0.1.0` specifies a **verifiable state-synchronization and commitment
protocol** for autonomous agent-to-agent (A2A) coordination over role-owned
`state://*` objects. It defines cryptographic identity (`did:key`), canonical
signing (RFC 8785), monotonic UCAN `prf` capability attenuation, deterministic
policy enforcement, optimistic concurrency, and verified cross-organization
mirroring.

Portus `0.1.0` is **intentionally not** an ephemeral chat bus, an N-party
broadcast room or presence protocol, or a duplex low-latency token-streaming
transport. Implementations MUST NOT weaken signature, schema, or concurrency
verification to emulate unstructured chat semantics.

---

## 2. Canonical JSON and Signatures

All signatures cover **RFC 8785 JSON Canonicalization Scheme (JCS)** bytes of the
signed body, encoded as UTF-8.

1. Object keys MUST be sorted by UTF-16 code units.
2. Strings, numbers, booleans, `null`, arrays, and objects MUST serialize using
   the JCS rules. Non-finite numbers MUST throw.
3. `-0` MUST serialize as `0`.
4. Object properties whose value is `undefined` MUST be omitted. Array entries
   whose value is `undefined` MUST serialize as `null`.
5. The signature field itself MUST be excluded from the signed body:
   - `IntentPacket`: exclude `signature`.
   - `RoleContract`: exclude `org_root_signature`.
   - `CapabilityClaim`: exclude `sig`.
   - `ResolutionEnvelope`: exclude `signature`.
   - `Revocation`: exclude `signature`.
6. Signatures are ML-DSA-65 (FIPS 204) signatures encoded as base64url without padding.
7. Verifiers MUST reject signatures that are not exactly 3,309 decoded bytes
   (4,412 base64url characters) or that do not use canonical unpadded base64url.
   Alternate alphabets, whitespace, and padding MUST be rejected.

The canonicalization vectors are in
[`vectors/canonicalization.json`](vectors/canonicalization.json).

---

## 3. Keys and `did:key`

1. An actor identity is an ML-DSA-65 (FIPS 204) public key encoded as
   `did:key:z<base58btc>`.
2. The base58btc payload MUST be the unsigned LEB128 multicodec prefix `0x91 0x24`
   (`mldsa-65-pub = 0x1211`) followed by exactly 1,952 public-key bytes. The
   decoded payload MUST be exactly 1,954 bytes.
3. The human-readable DID regex is:

   ```text
   ^did:key:z[1-9A-HJ-NP-Za-km-z]{2500,2800}$
   ```

4. Base58 decoding MUST reject characters outside the Bitcoin base58 alphabet.
5. Private keys are 32-byte ML-DSA-65 key-generation seeds (`FIPS 204 KG`). They
   are never transmitted in a `0.1.0` wire message and MUST NOT be accepted by
   any HTTP endpoint.

---

## 4. Canonical URI Schemes

All protocol identifiers are absolute URIs. Email addresses and display names
are not identifiers.

| Identifier | Grammar | Example |
| :--- | :--- | :--- |
| Organization | `^org://[a-z0-9][a-z0-9-_]{0,62}$` | `org://acme-studio` |
| Role | `^role://([a-z0-9][a-z0-9-_]{0,62})/([a-z0-9][a-z0-9-_]{0,62})$` | `role://acme-studio/accounts-payable` |
| State object | `^state://([a-z0-9][a-z0-9-_]{0,62})/([a-z0-9][a-z0-9-_]{0,62})/([a-zA-Z0-9][a-zA-Z0-9-_.:]{0,127})$` | `state://acme-studio/invoices/inv_2026_042` |
| State pattern | `^state://(org\|*)/(domain\|*)(/(object-glob))?$` | `state://acme-studio/invoices/*` |
| Schema | `^schema://([a-z0-9][a-z0-9-_]{0,62})/([a-z0-9][a-z0-9-_]{0,62})/v([1-9][0-9]*)$` | `schema://core/financial-commitment/v1` |

- The organization segment of a `role://` URI MUST equal
  `RoleContract.org_namespace`.
- The organization segment of a `state://` URI defines its `org_namespace`.
- `state://` object ids are case-sensitive.

### 4.1 Namespace matching

`RolePolicy.allowed_namespaces` uses the following algorithm, in order:

1. Reject invalid state URIs or patterns.
2. Exact string equality matches.
3. A pattern without `*` does not match a different state URI.
4. A two-segment pattern `state://<org>/*` matches any valid state URI whose
   organization segment matches `<org>`.
5. A three-segment pattern matches segment by segment. `*` matches any segment;
   a `*` inside a segment matches zero or more characters within that segment.
6. Otherwise the pattern does not match.

This matcher is segment-aware. It is distinct from capability `with` matching in
Section 7, which treats `*` as a cross-segment wildcard.

---

## 5. `IntentPacket`

The JSON Schema is
[`schemas/intent-packet.schema.json`](schemas/intent-packet.schema.json).

| Field | Requirement |
| :--- | :--- |
| `packet_id` | Non-empty string. Globally unique per node ledger. |
| `protocol_version` | `"0.1.0"`. |
| `timestamp` | Non-empty ISO-8601 timestamp accepted by JavaScript `Date.parse`. |
| `sender.actor_did` | Valid `did:key`. |
| `sender.on_behalf_of_role` | Valid `role://` URI. |
| `sender.capability_token` | Non-empty. `"HUMAN_DIRECT"` is a reserved literal. |
| `target` | MUST contain `role_uri`, `actor_did`, or both. |
| `state_context.state_uri` | Valid `state://` URI. |
| `state_context.parent_packet_id` | `null` for the first packet on a state, otherwise the previous `packet_id`. |
| `state_context.state_version` | Integer `>= 1`; MUST equal `current_version + 1`. |
| `state_context.hop_count` | Integer `>= 0`. |
| `intent` | One of `PROPOSE`, `COMMIT`, `ESCALATE`, `RESOLVE`, `REJECT`, `QUERY`. |
| `payload.schema_uri` | Valid `schema://` URI. |
| `payload.patch_op` | `MERGE`, `REPLACE`, or `APPEND`. |
| `payload.data` | JSON object. |
| `gatekeeper.within_role_policy` | Boolean. |
| `gatekeeper.breach_reasons` | Optional array of non-empty strings. |
| `gatekeeper.trust_proof.type` | Optional `ORG_INTERNAL`, `KNOWN_PEER`, `INTRO_TOKEN`, or `LEGACY_BRIDGE`. |
| `a2h_presentation.headline` | If present, non-empty and `<= 160` characters. |
| `signature` | Non-empty base64url ML-DSA-65 (FIPS 204) signature. |

Unknown fields MUST be ignored. This allows additive evolution.

### 5.1 Intent semantics

| Verb | Meaning | State effect |
| :--- | :--- | :--- |
| `PROPOSE` | Propose a new object or counter-proposal | `NEGOTIATING` |
| `COMMIT` | Finalize an agreed transition | `COMMITTED` |
| `ESCALATE` | Halt autonomous flow and request human resolution | `ESCALATED` |
| `RESOLVE` | Authorized human decision | `COMMITTED`, `NEGOTIATING`, or `REJECTED` via signed `resolves_to_intent` (defaults to `COMMIT` when omitted) |
| `REJECT` | Terminal rejection | `REJECTED`; prior materialized state is preserved |
| `QUERY` | Scoped read/intersection request | No mutation; status and data preserved |

`QUERY` and `REJECT` MUST NOT validate the payload against a registered schema.
`QUERY` against a non-existent state object MUST be rejected.
A policy breach MUST NOT promote QUERY or REJECT into an intent that applies
its payload as a state patch. Such submissions MUST be rejected. For existing
state, both intents preserve schema identity together with materialized data.

---

## 6. Core Payload Schemas

| Schema URI | JSON Schema |
| :--- | :--- |
| `schema://core/financial-commitment/v1` | [`financial-commitment.schema.json`](schemas/financial-commitment.schema.json) |
| `schema://core/schedule-slot/v1` | [`schedule-slot.schema.json`](schemas/schedule-slot.schema.json) |
| `schema://core/deliverable-handoff/v1` | [`deliverable-handoff.schema.json`](schemas/deliverable-handoff.schema.json) |
| `schema://core/task-negotiation/v1` | [`task-negotiation.schema.json`](schemas/task-negotiation.schema.json) |

For `PROPOSE`, `COMMIT`, `ESCALATE`, and `RESOLVE`, the schema URI MUST be
registered. A registered adapter validates `payload.data`; an unregistered URI is
rejected with `PORTUS-E-SCHEMA`. `QUERY` and `REJECT` retain their non-mutation
rules and do not require payload validation.

Implementations MAY register additional adapters or declarative JSON Schema
Draft 2020-12 subset definitions (via `config.schemas` `json_schema` /
`schema_file` or `registerDeclarativeSchema`). Pure A2A schemas require no A2H
presentation or legacy email hooks. Configuration MUST NOT supply executable
validation logic.

`ScheduleSlotPayload.proposed_end` MUST parse as a timestamp and be strictly
later than `proposed_start`.

`DeliverableHandoffPayload.scope_delta_usd`, when present, MUST be `>= 0`.

---

## 7. Capability Claims

The JSON Schema is
[`schemas/capability-claim.schema.json`](schemas/capability-claim.schema.json).

A capability token is the base64url encoding of the UTF-8 canonical JSON of a
signed `CapabilityClaim`.

### 7.1 Verification order

Verification MUST be deterministic and fail closed in this order:

1. Decode base64url and parse JSON. Malformed input is invalid.
2. Validate the claim structure.
3. If `prf` is present, verify the bounded delegation proof chain (max depth 4,
   no cycles):
   - Every token in `prf` MUST decode and validate structurally and verify its
     ML-DSA-65 (FIPS 204) signature against its `iss` DID.
   - Each child's `iss` MUST equal its parent's `sub`, and the chain root MUST
     verify against the expected organization root key.
   - Attenuation MUST be strictly monotonic: identical `role_uri`, `exp <= parent.exp`,
     `nbf >= parent.nbf`, compatible `aud`, subset `with` resource patterns,
     subset `can` intents, and `nb` limits `<=` parent limits (tightest-bound
     intersection across the chain).
   - Revocations MUST be evaluated across the leaf subject, every intermediate
     delegator DID, and every token hash in the chain.
4. Resolve the root issuer key. If an expected issuer DID is supplied and it differs
   from the chain root `iss`, reject.
5. Verify `sig` over the claim excluding `sig`. A failure is
   `PORTUS-E-SIGNATURE`.
6. `exp` MUST be an integer and `exp > now`; otherwise reject.
7. If `nbf` is present, `nbf <= now`; otherwise reject.
8. If `expectedSubjectDid` is supplied, `sub` MUST equal it.
9. If `expectedAudienceDid` is supplied and `aud != "*"`, `aud` MUST equal it.
10. `role_uri` MUST equal the governing role.
11. At least one attenuation MUST match the exact state URI and intent.
12. The first matching attenuation is authoritative for `nb` narrow bounds.

### 7.2 Attenuation matching

Capability `with` patterns use:

1. Exact string equality.
2. If the pattern contains `*`, escape regex metacharacters except `*`, replace
   `*` with `.*`, and test the full state URI.

`can` MUST be `"*"` or an `IntentVerb`; it matches the packet intent.

`nb.max_amount_usd` and `nb.max_shift_minutes`, when present, further restrict
the effective role policy limits using `Math.min(roleLimit, nbLimit)`.

---

## 8. Roles, Authentication, and Trust

The JSON Schema is
[`schemas/role-contract.schema.json`](schemas/role-contract.schema.json).

`RoleContract.org_root_signature` MUST verify against the node's organization
root key before the role is used for policy evaluation. A role with an invalid
signature MUST be rejected.

### 8.1 Governing role

The governing role is resolved in this order:

1. If the state object exists, its `owner_role_uri`.
2. Otherwise, `target.role_uri` when that role is registered.
3. Otherwise, `sender.on_behalf_of_role` when that role is registered.
4. Otherwise, the requested URI fails as `PORTUS-E-ROLE`.

### 8.2 Sender authentication

For every packet, in order:

1. The sender actor MUST exist and be active when it is registered locally.
2. The packet signature MUST verify against the sender DID, the registered
   actor's public key, or a historical key valid at the packet timestamp.
3. A signed revocation effective at submission time MUST reject the actor for
   the governing role or the presented capability.
4. Authentication then follows one of these modes:
   - `capability_token == "HUMAN_DIRECT"` is accepted only when the sender DID
     is in the governing role's `escalation_human_dids`.
   - `gatekeeper.trust_proof.type == "LEGACY_BRIDGE"` is accepted only from an
     explicitly trusted bridge DID.
   - A configured trusted peer DID MUST present `KNOWN_PEER` or `INTRO_TOKEN`.
   - Every other sender MUST present a capability signed by the organization
     root, with `sub == sender.actor_did`, the governing `role_uri`, and an
     attenuation covering the exact state URI and intent.
5. A role with an invalid root signature MUST be rejected before policy.

`ORG_INTERNAL` is the absence of an external trust proof; it is not itself an
authorization token.

### 8.3 Direct `RESOLVE`

A direct `RESOLVE` packet submitted through normal packet ingestion MUST be
rejected when the state is `ESCALATED` and the governing role has
`quorum_required > 1` or a non-null TTL. Such states MUST be resolved through
the quorum/TTL-aware resolution path.

---

## 9. Deterministic Policy Gatekeeper

`evaluatePacketAgainstRolePolicy(packet, role, context)` MUST evaluate in this
order. Implementations MAY represent the rules as an ordered internal registry;
the rule order and outcomes below are normative. `policy_version` and
`policy.rules` are not `0.1.0` wire fields. `context.capabilityNarrowBounds` may
only tighten role limits.

### Rule 1 — Human resolution

If `intent == "RESOLVE"`:

- If `sender.actor_did` is in `escalation_human_dids`, return within bounds with
  `enforced_intent = "RESOLVE"` and no breach.
- Otherwise add the breach
  `Actor (<did>) is not an authorized escalation human for <role_uri>.` and
  downgrade to `ESCALATE`.

If `intent == "ESCALATE"`, return `within_bounds = false`, preserve
`gatekeeper.breach_reasons` when non-empty, otherwise use
`Explicit escalation requested by agent.`.

### Rule 2 — Hop count

Add a breach when:

```text
state_context.hop_count > (policy.max_autonomous_hops ?? 6)
```

Message:
`Negotiation exceeded max autonomous hop count (<actual> > <limit>).`

### Rule 3 — Namespace

Add a breach when the state URI does not match any `allowed_namespaces` pattern.

Message:
`Unauthorized namespace: state '<state_uri>' is outside allowed namespaces for <role_uri>.`

### Rule 4 — Intent

Add a breach when `intent` is not in `policy.allowed_intents`.

Message:
`Intent verb '<intent>' is not permitted by role policy for <role_uri>.`

### Rule 5 — External `COMMIT`

A counterparty is external when any of the following is true:

- `trust_proof.type` is `KNOWN_PEER`, `INTRO_TOKEN`, or `LEGACY_BRIDGE`.
- The organization of `sender.on_behalf_of_role` differs from the role's
  `org_namespace`.
- The organization of `target.role_uri` differs.
- The organization of `state_context.state_uri` differs.

When `intent == "COMMIT"`, `require_human_on_external_commit == true`, and the
counterparty is external, add:

`External counterparty COMMIT requires human approval under <role_uri> policy.`

### Rule 6 — Quantitative limits and CEL

Only evaluated for `PROPOSE` and `COMMIT`.

Effective limits:

```text
spend = min(policy.max_autonomous_spend_usd ?? 0, nb.max_amount_usd ?? +∞)
shift = min(policy.max_schedule_shift_minutes ?? 0, nb.max_shift_minutes ?? +∞)
```

For `financial-commitment/v1`:

- Breach when `amount_usd_equivalent > spend`.
- Message: `Financial commitment ($<amount.toFixed(2)>) exceeds autonomous spend limit ($<spend.toFixed(2)>).`

For `schedule-slot/v1`:

- Breach when `abs(shift_from_previous_minutes) > shift`.
- Message: `Schedule shift (<abs> minutes) exceeds autonomous shift tolerance (<shift> minutes).`

For `deliverable-handoff/v1`:

- Breach when `scope_delta_usd < 0` or `abs(scope_delta_usd) > spend`.
- Message: `Deliverable scope delta ($<value.toFixed(2)>) exceeds autonomous spend limit ($<spend.toFixed(2)>).`
- Breach when `abs(deadline_delta_minutes) > shift`.
- Message: `Deliverable deadline shift (<abs> minutes) exceeds autonomous shift tolerance (<shift> minutes).`

If `policy.custom_cel_expression` is non-empty, evaluate it against the
activation context in Section 10. A parse error, non-boolean result, thrown
evaluation error, or `false` result adds:

`Custom CEL policy violation [<expression>]` plus ` (<error>)` when an error
message exists, followed by `.`.

### Rule 7 — Downgrade

If any breach exists:

- `within_bounds = false`
- `enforced_intent = "ESCALATE"`
- `gatekeeper.within_role_policy = false`
- `gatekeeper.breach_reasons` contains the breaches in rule order
- `a2h_presentation` is synthesized

Otherwise:

- `within_bounds = true`
- `enforced_intent` is the original intent
- `gatekeeper.within_role_policy = true`
- `gatekeeper.breach_reasons` is omitted

Breach ordering is stable and MUST be preserved.

---

## 10. CEL Subset

`custom_cel_expression` is a deterministic expression language. It MUST NOT use
`eval`, `Function`, network access, or LLM calls.

### 10.1 Activation context

| Identifier | Value |
| :--- | :--- |
| `packet` | Full packet |
| `payload` | `packet.payload` |
| `data` | `packet.payload.data` |
| `sender` | `packet.sender` |
| `target` | `packet.target` |
| `state_context` | `packet.state_context` |
| `gatekeeper` | `packet.gatekeeper` |
| `role` | Governing `RoleContract` |

### 10.2 Grammar and limits

- Maximum expression length: 2048 characters.
- Maximum nesting depth: 32.
- Literals: numbers, single/double-quoted strings, `true`, `false`, `null`.
- Operators, lowest to highest precedence:
  `?:`, `||`, `&&`, `== != < <= > >= in`, `+ -`, `* / %`, unary `! -`,
  member access `.`, index `[expr]`, calls.
- Lists: `[a, b, c]` with optional trailing comma.
- Global functions: `has(path)`, `size(value)`, `abs(number)`.
- Receiver methods on strings: `.size()`, `.startsWith(s)`, `.endsWith(s)`,
  `.contains(s)`.
- `has()` MUST take an identifier or member-access path.
- Forbidden identifiers/properties: `__proto__`, `constructor`, `prototype`.
- Numeric division or modulo by zero MUST fail closed.
- String concatenation MUST NOT exceed 8192 characters.
- Only bool results pass. All errors fail closed.

This is a strict subset of CEL. Expressions outside this subset MUST be rejected
at role validation time.

---

## 11. State Machine and Persistence

### 11.1 Version and parent

For a state URI:

```text
expected_version = current_version + 1   (current_version = 0 when absent)
```

The packet's `state_version` MUST equal `expected_version`.
`parent_packet_id` MUST be `null` when absent and MUST equal the existing
`last_packet_id` otherwise.

Violations produce `PORTUS-E-CONFLICT` (`409`).

`packet_id` MUST be unique across the node's intent ledger. A duplicate produces
`PORTUS-E-REPLAY` (`409`).

### 11.2 Patch operations

Applied to `payload.data` using the prior materialized state:

- `REPLACE`: replace the state with a sanitized copy of the delta.
- `MERGE`: recursively merge object properties. Arrays and scalars replace.
- `APPEND`: append delta arrays to existing arrays; append a scalar to an array;
  otherwise assign.

`__proto__`, `constructor`, and `prototype` keys MUST be stripped recursively.
These keys MUST NOT be accepted as state data.

### 11.3 Status transitions

| Intent | Status |
| :--- | :--- |
| `PROPOSE` | `NEGOTIATING` |
| `COMMIT` | `COMMITTED` |
| `ESCALATE` | `ESCALATED` |
| `RESOLVE` | `COMMITTED` unless a resolution target override applies |
| `REJECT` | `REJECTED` |
| `QUERY` | Unchanged |

`REJECT` preserves prior materialized state. `QUERY` preserves prior state and
status and MUST reject a missing state object.

The owner role of an existing state object never changes.

### 11.4 Timestamp freshness

Protocol `0.1.0` does not enforce a packet timestamp freshness window. Replay
protection is based on `state_version`, `parent_packet_id`, and unique
`packet_id`. Signed resolution envelopes have a five-minute HTTP window. A future
protocol version may add packet freshness; implementations MUST NOT assume it.

---

## 12. Escalation, Quorum, and TTL

### 12.1 Quorum approvals

An escalation cycle begins at the latest `ESCALATE` packet on a state.

For a human resolution:

1. The state MUST be `ESCALATED`.
2. The human MUST be in `escalation_human_dids`.
3. The human MUST not be revoked.
4. The TTL is computed from the cycle's `escalated_at`.

For `COMMIT` resolutions:

- A human MUST NOT sign twice in one cycle.
- All `COMMIT` signers MUST use the same `action_id`.
- `payload_override` MUST be empty when `quorum_required > 1`.
- Each approval increments the count. The state remains `ESCALATED` until
  `approvals >= quorum_required`, then becomes `COMMITTED`.

A `REJECT` resolution is a single-key veto and immediately sets `REJECTED`.

A `PROPOSE` resolution sets `NEGOTIATING`.

Violations produce `PORTUS-E-QUORUM` (`409`).

### 12.2 TTL

Effective TTL is `escalation_ttl` if it parses, otherwise
`escalation_ttl_seconds`, otherwise no TTL. `escalation_ttl` accepts duration
tokens such as `30m`, `4h`, `1h30m`, `7d`, or a positive integer string of
seconds. `"never"`, `"none"`, `"no limit"`, empty, and `0` mean no TTL.
Maximum TTL is 315,360,000 seconds (10 years).

When `now >= escalated_at + ttl`:

1. The state becomes `REJECTED`.
2. Partial quorum approvals are discarded.
3. A `TTL_EXPIRED` receipt is recorded.
4. The resolution attempt fails with `PORTUS-E-TTL` (`409`).

`no limit` and omitted TTL never expire.

---

## 13. Human Actions and Key Lifecycle

### 13.1 Resolution envelope

The JSON Schema is
[`schemas/resolution-envelope.schema.json`](schemas/resolution-envelope.schema.json).

An external human resolution is signed by the human DID. HTTP callers MUST use a
signed envelope or a local deck session. Private keys MUST NOT be sent over HTTP.
The envelope timestamp MUST be within five minutes of the server clock.

### 13.2 Revocation

The JSON Schema is
[`schemas/revocation.schema.json`](schemas/revocation.schema.json).

Revocations are signed by the organization root and scoped:

- `ALL`: all roles for the subject.
- `ROLE`: `scope_ref` is the role URI.
- `CAPABILITY`: `scope_ref` is the SHA-256 hex of the presented capability token.

Revocation is evaluated at **submission time**, not packet timestamp. A
backdated packet MUST NOT bypass a revocation. A revocation record with an
invalid root signature MUST be rejected.

### 13.3 Rotation

- `ROOT_ROTATION` is signed by the old root and records the new root DID and
  public key.
- `ACTOR_ROTATION` is signed by the organization root and records the old/new
  actor DIDs and the new public key.
- `key_history` records public keys with `valid_from`/`valid_to`. Historical
  packet signature verification MAY use a key valid at the packet timestamp.
- After actor rotation, the old actor is inactive and MUST NOT submit new
  packets.

---

## 14. HTTP and WebSocket

The HTTP reference is [`../docs/API.md`](../docs/API.md). The stable parts of
`0.1.0` are:

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/v1/node` | Signed `NodeIdentityDocument` with roles, schemas, and protocol features |
| `GET` | `/v1/schemas` | List registered schemas and canonical SHA-256 digests |
| `GET` | `/v1/schemas/:encodedUri` | Inspect a registered schema and its JSON Schema definition |
| `POST` | `/v1/packets` | Ingest an `IntentPacket` |
| `GET` | `/v1/deck` | Escalation queue (filterable by `human_did`, `intermediary_agent_did`, `role_uri`) |
| `POST` | `/v1/deck/resolve` | Signed `ResolutionEnvelope` or local human resolution |
| `GET` | `/v1/roles` | List roles and actors |
| `PUT` | `/v1/roles/:encodedUri/humans` | Hot-swap humans, quorum, TTL |
| `GET` | `/v1/state` | List state objects (`include_mirrored=true` includes read-only mirrors) |
| `GET` | `/v1/state/:encodedUri` | State object (or mirrored state) and causal history |
| `GET` | `/v1/state/:encodedUri/head` | Compact head (`current_version`, `last_packet_id`, `state_digest`) |
| `GET` | `/v1/ledger/:encodedUri` | Signed ledger page + `owner_role` |
| `POST` | `/v1/ledger/:encodedUri/import` | Import peer proposals (`mode: "proposal"`) or verified mirror (`mode: "mirror"`) |
| `POST` | `/v1/ledger/sync` | Pull and verify a peer-owned state mirror |
| `GET` | `/v1/bridge/status` | Optional legacy email bridge status |
| `POST` | `/v1/bridge/sync` | Optional legacy email bridge IMAP sync |
| `WS` | `/v1/stream` | Event stream |

All HTTP error responses include `error` and `error_code`. See
[`errors.md`](errors.md).

The WebSocket frame envelope is:

```json
{ "event": "<event-name>", "event_version": 1, "timestamp": "<ISO-8601>", "data": { } }
```

`event_version` is `1` in `0.1.0`. Consumers MUST ignore unknown fields.

---

## 15. Federation

Federation is single-writer per state. `owner_role_uri` is the only committer.
A remote peer may submit `PROPOSE` or `QUERY`; a remote `COMMIT` MUST carry a
capability issued by the owner organization's root (or be a local human
resolution). An ordinary trusted peer is not a mirror.

### 15.1 Peer trust

`peer_trust` records contain `peer_did`, `org_namespace`, `root_public_key`,
`role_uris`, `endpoint`, `status` (`PENDING`/`TRUSTED`/`REVOKED`), `trusted_at`,
`expires_at`, `introduction_id`, and an explicit `mirror_grant`. Expired or
revoked records MUST fail closed before packet authorization.

### 15.2 Handshake and introduction

`GET /v1/node` returns a root-signed `NodeIdentityDocument`
([schema](schemas/node-identity.schema.json)) advertising `protocol_features`,
`advertised_roles`, and `schemas` (with canonical SHA-256 digests). Peers MAY
inspect full JSON Schema definitions on `GET /v1/schemas` and
`GET /v1/schemas/:encodedUri`, and MAY submit an `IntroductionToken`
([schema](schemas/introduction-token.schema.json)) to `POST /v1/peers/introduce`.
The issuer MUST chain to a locally pinned root, the audience MUST equal the
local node DID, and `exp`/`nbf` MUST be valid. New introductions are `PENDING`
until explicit local trust.

### 15.3 Ledger sync, verified mirroring, and conflicts

`GET /v1/ledger/:encodedUri?from_version=N` returns signed entries, the current
head, and (for local authoritative states) the root-signed `owner_role`
`RoleContract`. `GET /v1/state/:encodedUri/head` returns the compact head and
`state_digest`. Import MUST verify every packet signature, payload binding, and
the parent chain; `packet_id` is idempotent. Conflicting versions/parents return
`409` with the current head, expected/received parent, and digest; no partial
write is allowed. Ledger entries MUST retain the original sender-signed packet
separately from derived policy decisions.

Verified `COMMIT` mirroring (`POST /v1/ledger/:encodedUri/import` with
`mode: "mirror"`, or pull-based `POST /v1/ledger/sync`) requires an active
`TRUSTED` peer with `mirror_grant = true`, exact org-namespace isolation, no
local authoritative state collision, peer-root verification of `owner_role` and
every `COMMIT`/`RESOLVE`/`REJECT` entry, and deterministic state replay matching
the advertised `state_digest`. Mirrored states are persisted read-only and MUST
NOT be mutated locally.

### 15.4 Replay, clock skew, quotas

`packet_id` is unique. Implementations MAY enforce a bounded remote-peer clock
window and per-peer quotas; the quota response is `429` with `Retry-After` and
`PORTUS-E-QUOTA`.

### 15.5 Optional untrusted store-and-forward relay (NAT traversal)

Outbound-only nodes behind NAT MAY federate through an optional, untrusted
store-and-forward relay without exposing an inbound HTTP port:

1. **Blind enqueue (`POST /v1/relay/enqueue`):** Accepts `{ recipient_did, envelope_type, sender_did?, payload, ttl_seconds? }` where `envelope_type` is `"PACKET"`, `"MIRROR_PAGE"`, or `"INTRODUCTION"` and `ttl_seconds` is bounded (`1..86400`, default `3600`). Relays MUST enforce payload size caps, per-IP rate limits, per-recipient queue limits, and TTL expiration.
2. **Authenticated pull and ack (`POST /v1/relay/pull`):** The recipient MUST submit `{ recipient_did, timestamp, nonce, limit?, ack_ids?, signature }` signed over RFC 8785 canonical JSON (excluding `signature`) with `recipient_did`'s ML-DSA-65 private key. Relays MUST verify the signature against `recipient_did`, reject timestamps outside `±60` seconds, and reject replayed `(recipient_did, nonce)` pairs.
3. **Signed node identity directory (`PUT /v1/relay/node`, `GET /v1/relay/node/:encodedDid`):** Relays MUST verify `NodeIdentityDocument` signatures before storing; peers MUST re-verify the returned document against pinned keys.
4. **End-to-end verification:** Relays hold no signing keys and MUST NOT be trusted for authorization or state integrity. Recipient nodes MUST validate every pulled `PACKET` and `MIRROR_PAGE` through the exact same cryptographic and policy pipelines as direct HTTP delivery.

## 16. Conformance

A conforming implementation MUST pass every vector in `spec/vectors/`:

- TypeScript: `npm run conformance` (or `portus conformance --vectors spec/vectors --json`).
