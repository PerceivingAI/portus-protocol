# Portus Protocol Specification

**Protocol version:** `0.1.0`

This directory is the normative wire contract. The TypeScript implementation is
one implementation of it.

| Path | Purpose |
| :--- | :--- |
| [`portus-0.1.0.md`](portus-0.1.0.md) | Normative protocol specification |
| [`compatibility.md`](compatibility.md) | Versioning, breaking-change, and deprecation rules |
| [`errors.md`](errors.md) | Stable `PORTUS-E-*` codes and HTTP mappings |
| [`security-conformance.md`](security-conformance.md) | Security regression matrix and fuzz budget |
| [`schemas/`](schemas/) | JSON Schemas for packets, roles, capabilities, payloads, actions, and events |
| [`vectors/`](vectors/) | Deterministic positive and negative conformance vectors |

## Conformance

```bash
npm run conformance
```

The TypeScript conformance runner executes the published positive and negative
vectors against the implementation (canonical JSON, DID decoding, signatures,
capabilities, policy rules, state transitions, authentication, federation, and
quorum/TTL math).

## Test-Key Warning

`spec/vectors/keys.json` contains public, deterministic ML-DSA-65 (FIPS 204) **test seeds**.
They are not secrets and MUST NOT be used for a real node, capability, or
revocation. A production node uses the encrypted keyring in `docs/KEYRING.md`.

## Regenerating Vectors

Vectors are fixed at generation time. Do not hand-edit expected signatures or
timestamps.

```bash
npm run vectors:generate
npm run conformance
```

Regeneration MUST be deterministic. Review the diff before committing; a changed
expected outcome is a protocol change and follows [`compatibility.md`](compatibility.md).
`security.json` is a static security matrix and is not overwritten by the generator.
