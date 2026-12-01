# Portus Protocol Compatibility Policy

**Current wire protocol:** `0.1.0`  
**Package version:** independent of the wire protocol.

## 1. Version Surfaces

| Surface | Identifier | Change rule |
| :--- | :--- | :--- |
| Wire protocol | `IntentPacket.protocol_version` | Breaking change -> new minor protocol version (`0.2.0`) |
| Payload schema | `schema://core/<name>/v<N>` | Breaking payload change -> new major schema URI |
| HTTP API | `/v1/*` | Breaking route/body change -> `/v2` or a new protocol version |
| WebSocket event | `event` name + payload | Breaking event field change -> `event_version` bump |
| SQLite | internal | Migrations only; not a peer wire contract |

## 2. `protocol_version` Semver

`0.1.0` is a frozen baseline for `archive/ADDITIONS_PLAN.md` Phase 2.

- **Patch (`0.1.x`):** editorial fixes, conformance vectors, error-message
  corrections that do not change machine-readable behavior. Patch releases do
  not change `protocol_version`.
- **Minor (`0.x.0`):** additive optional fields that old implementations can
  safely ignore, new event names, new schema URIs, new error codes. The
  `protocol_version` string MUST change to the new minor.
- **Major (`1.0.0`):** freedom to remove or reinterpret fields. `0.1.0` is the
  only pre-1.0 baseline in this plan.

A change is **breaking** if it changes any of:

- State ownership or `owner_role_uri` semantics.
- Trust-proof semantics or authentication precedence.
- Required `IntentPacket` fields or their meaning.
- `state_version` / `parent_packet_id` rules.
- Capability attenuation matching.
- Policy rule order or outcome.
- Quorum/TTL math.
- HTTP response status or stable `error_code` for an existing condition.
- WebSocket event payload fields consumed by the Attention Deck.

Breaking changes require protocol `0.2.0` and a migration note.

## 3. Compatibility Matrix

| Consumer / producer | `0.1.0` producer | `0.2.0` producer |
| :--- | :--- | :--- |
| `0.1.0` consumer | Supported | MUST reject on `protocol_version` mismatch |
| `0.2.0` consumer | Supported only with an explicit compatibility mode | Supported |
| Unknown future | MUST reject | MUST reject unless negotiated |

Nodes MUST reject a packet whose `protocol_version` is not exactly their
configured version. They MUST NOT silently downgrade.

## 4. Deprecation Rules

1. A field may be removed only if it existed in a documented prior version.
2. The removal MUST be announced in the spec changelog and the release notes.
3. The removal MUST include a migration note describing the replacement.
4. A deprecated field MUST remain readable for at least one minor version before
   removal.
5. Event payload changes follow the same rule; `event_version` identifies the
   payload contract.

## 5. Error Codes

`PORTUS-E-*` codes are stable identifiers. Adding a code is additive. Removing or
reusing a code is breaking. Human-readable error strings are not stable.

## 6. SQLite and Migrations

SQLite is an internal persistence contract, not a peer wire contract.
Migrations are additive, checksum-verified, and recorded in
`schema_migrations`. A node MUST fail closed when a migration checksum does not
match. A downgrade that removes columns or tables requires a backup and is not
supported in place.

## 7. Test Vectors

`spec/vectors/` is versioned with the protocol. A vector change that alters an
expected result is a protocol change and MUST follow this policy. Editorial
vector fixes that do not alter outcomes may ship in a patch.
