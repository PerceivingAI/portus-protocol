# Portus Protocol — Cryptography

Portus Protocol is designed for **verifiable, zero-custody, post-quantum-ready governance** between autonomous agents, human operators, and federated nodes. Every wire artifact is deterministically canonicalized, self-certifying, and verified under a strict algorithm policy with zero legacy downgrade paths.

---

## 1. Cryptographic Bill of Materials (CBOM)

| Layer | Primitive / Standard | Parameters / Sizes | Crate / Implementation | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Signatures & Identities** | **ML-DSA-65** (NIST FIPS 204) | 32 B seed · 1,952 B public key · 3,309 B signature (4,412 base64url chars) | `fips204` (`ml_dsa_65`, pure Rust, `unsafe_code = "forbid"`) | Active |
| **DID Encoding** | **Multiformats `did:key`** | Multicodec `mldsa-65-pub` (`0x1211`, LEB128 `[0x91, 0x24]`), Base58BTC (`z` prefix) | `portus-protocol-core::did` | Active |
| **Delegation Tokens** | **UCAN-style `prf` chains** | ML-DSA-65 signed, bounded depth (`<= 8`), monotonic attenuation | `portus-protocol-core::capability` | Active |
| **Canonicalization** | **RFC 8785 JCS** + **Unpadded Base64URL** | Deterministic UTF-8 JSON canonicalization; strict non-canonical rejection | `portus-protocol-core::canonical` | Active |
| **Transport (TLS)** | **TLS 1.3 / 1.2 + Hybrid PQ Key Exchange** | `X25519MLKEM768` preferred (`prefer-post-quantum`) | `rustls` (`0.23.x`) + `aws-lc-rs` (no `ring`) | Active |
| **Keyring Encryption (At Rest)** | **AES-256-GCM** | 256-bit key, random 96-bit nonce per save | `aes-gcm` | Active |
| **Keyring KDF** | **scrypt** (RFC 7914) | Passphrase-derived 32-byte encryption key with random 16-byte salt | `scrypt` | Active |
| **Hashing & Integrity** | **SHA-256** | 256-bit digests (`state_hash`, `prev_hash`, `capability_hash`, `payload_hash`) | `sha2` | Active |
| **Webhook MAC (Optional)** | **HMAC-SHA256** (RFC 2104) | `X-Portus-Signature-256: sha256=<hex>` alongside node ML-DSA-65 signature | `hmac` + `sha2` | Active |
| **Memory Hygiene** | **Zero-on-Drop** | Private seeds, keyring passphrases, and bearer tokens wrapped in `Zeroizing` | `zeroize` | Active |

---

## 2. Strict Algorithm Policy & Cryptographic Agility

Portus Protocol decouples wire verification from any single hardcoded primitive through `SignatureAlgorithm` in `portus-protocol-core::did`:

- **Single active policy (`SignatureAlgorithm::MlDsa65`):** Every node, agent, and human enforces `ML-DSA-65` (FIPS 204). There is **no runtime algorithm negotiation** and **no Ed25519 or RSA fallback**, preventing downgrade attacks.
- **Self-certifying `did:key`:** Because the `did:key` embeds the `0x1211` multicodec prefix and the full 1,952-byte ML-DSA-65 public key, every signed wire artifact (`IntentPacket`, `CapabilityClaim`, `ResolutionEnvelope`, `RoleContract`, `AdminAction`, `RevocationRecord`, `IntroductionToken`, `LedgerPage`, and relay pull requests) can be verified statelessly against the signer's DID without external key servers.
- **Deterministic key derivation:** Private keys are stored and passed as 32-byte seeds (`FIPS 204 KG`), preserving compact encrypted keyring files and deterministic test vectors.
- **Future versioned migrations:** Introducing a higher-parameter or hash-based signature suite (such as `ML-DSA-87` / FIPS 204 or `SLH-DSA` / FIPS 205) requires only a new `SignatureAlgorithm` variant, its Multiformats multicodec prefix, and a deliberate protocol version cutover.

---

## 3. Post-Quantum Transport Security (TLS)

Outbound HTTPS and WebSocket connections (federated peer mirroring, outbound webhooks, untrusted NAT relay clients, and `portus-protocol-sdk`) use `rustls` backed by **`aws-lc-rs`** with the `prefer-post-quantum` feature enabled:

- **Hybrid PQ key exchange:** Clients advertise and prefer **`X25519MLKEM768`** during TLS 1.3 handshakes, protecting traffic in transit against "harvest now, decrypt later" adversaries.
- **No `ring` dependency:** `aws-lc-rs` is installed explicitly via `rustls::crypto::aws_lc_rs::default_provider().install_default()` at process and client initialization; `ring` is excluded from the compiled dependency graph.
- **SSRF pinning:** Outbound peer and webhook HTTP clients resolve DNS before connecting, block cloud metadata IPs unconditionally, and block private/loopback ranges by default unless explicitly opted in.

---

## 4. Zero-Custody Key Lifecycle

Portus nodes **never** hold or accept human or external agent private signing keys over HTTP:

- **Encrypted local keyring (`FileKeyring`):** Private 32-byte ML-DSA-65 seeds are encrypted at rest with `AES-256-GCM` using a key derived via `scrypt` from the operator's passphrase (`PORTUS_KEYRING_PASSPHRASE`).
- **Browser UI (`--ui`) stays zero-custody:** The opt-in local Web Attention Deck never loads or requests private signing keys in browser memory. Escalation approvals and rejections are signed strictly in the operator's local terminal (`portus-protocol deck sign` / `portus-protocol deck resolve`) against the encrypted `FileKeyring`.
- **Fail-closed key rotation:** Actor key rotations are recorded in `actor_key_history`. Historical signatures from rotated keys fail closed by default unless an explicit grace window is configured (`security.rotated_key_grace_seconds`).
- **Pre-signature verification guards:** Daemon ingress rejects malformed envelopes, invalid signatures, and unauthorized signers before performing state lookups or mutations.

---

## 5. Verification & Supply-Chain Auditing

- **Normative conformance:** `portus-protocol conformance --vectors spec/vectors` executes all `121` wire conformance vectors covering RFC 8785 canonicalization, ML-DSA-65 `did:key` encoding/decoding, signature verification (including strict base64url padding/whitespace/alphabet rejection), UCAN `prf` chains, federation introductions, policy evaluation, state transitions, auth, and quorum.
- **Memory safety:** `unsafe_code = "forbid"` is enforced across every workspace crate in `Cargo.toml`.
- **Continuous vulnerability auditing:** GitHub Actions CI runs `cargo audit` against the RustSec advisory database on every push and pull request.
