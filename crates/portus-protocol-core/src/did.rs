//! Ed25519 keypair generation, `Zeroizing` seed hygiene, and `did:key:z6Mk...` encoding/decoding.

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::errors::CoreError;

/// Multicodec varint prefix for Ed25519 public key (`0xed`, `0x01`).
const ED25519_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];

/// An Ed25519 keypair with `Zeroizing` private seed storage.
#[derive(Clone)]
pub struct Ed25519Keypair {
    pub did: String,
    pub public_key_hex: String,
    pub public_key_bytes: [u8; 32],
    private_seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("did", &self.did)
            .field("public_key_hex", &self.public_key_hex)
            .field("public_key_bytes", &self.public_key_bytes)
            .field("private_seed", &"[REDACTED]")
            .finish()
    }
}

impl Ed25519Keypair {
    /// Returns a reference to the raw 32-byte private seed.
    #[must_use]
    pub fn private_seed(&self) -> &[u8; 32] {
        &self.private_seed
    }

    /// Returns the hex-encoded private seed wrapped in `Zeroizing`.
    #[must_use]
    pub fn private_key_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.private_seed.as_slice()))
    }

    /// Returns a `SigningKey` derived from this keypair's private seed.
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.private_seed)
    }
}

/// Encodes bytes using Bitcoin Base58 (`base58btc`).
#[must_use]
pub fn encode_base58_btc(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    bs58::encode(bytes).into_string()
}

/// Decodes a Bitcoin Base58 (`base58btc`) string into raw bytes.
///
/// # Errors
/// Returns `CoreError::Base58` on empty input or invalid Base58 characters.
pub fn decode_base58_btc(input: &str) -> Result<Vec<u8>, CoreError> {
    if input.is_empty() {
        return Err(CoreError::Base58(
            "Base58 input must be a non-empty string.".to_owned(),
        ));
    }
    bs58::decode(input).into_vec().map_err(|err| match err {
        bs58::decode::Error::InvalidCharacter { character, index } => CoreError::Base58(format!(
            "Invalid Base58 character '{character}' at index {index}."
        )),
        other => CoreError::Base58(format!("Invalid Base58 input: {other}")),
    })
}

/// Formats a raw 32-byte Ed25519 public key as a canonical `did:key:z6Mk...` URI.
#[must_use]
pub fn public_key_bytes_to_did(public_key: &[u8; 32]) -> String {
    let mut prefixed = [0_u8; 34];
    prefixed[0..2].copy_from_slice(&ED25519_MULTICODEC_PREFIX);
    prefixed[2..34].copy_from_slice(public_key);
    format!("did:key:z{}", encode_base58_btc(&prefixed))
}

/// Formats a hex-encoded 32-byte Ed25519 public key as a canonical `did:key:z6Mk...` URI.
///
/// # Errors
/// Returns `CoreError::Key` if `public_key_hex` is not 64 valid hex characters.
pub fn public_key_hex_to_did(public_key_hex: &str) -> Result<String, CoreError> {
    let raw = hex::decode(public_key_hex).map_err(|e| {
        CoreError::Key(format!("Invalid hex Ed25519 public key: {e}"))
    })?;
    let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        CoreError::Key(format!(
            "Invalid Ed25519 public key length: expected 32 bytes, got {}.",
            v.len()
        ))
    })?;
    Ok(public_key_bytes_to_did(&bytes))
}

/// Extracts and verifies the raw 32-byte Ed25519 public key from a `did:key:z6Mk...` URI.
///
/// # Errors
/// Returns `CoreError::Did` or `CoreError::Base58` if the DID is malformed or lacks the `0xed01` header.
pub fn did_to_public_key(did: &str) -> Result<[u8; 32], CoreError> {
    let Some(multibase_payload) = did.strip_prefix("did:key:z") else {
        return Err(CoreError::Did(format!(
            "Invalid did:key URI '{did}': must start with 'did:key:z'."
        )));
    };
    let decoded = decode_base58_btc(multibase_payload)?;
    if decoded.len() != 34
        || decoded[0] != ED25519_MULTICODEC_PREFIX[0]
        || decoded[1] != ED25519_MULTICODEC_PREFIX[1]
    {
        return Err(CoreError::Did(format!(
            "Invalid Ed25519 did:key payload in '{did}': expected 0xed01 multicodec header and 32-byte key."
        )));
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(&decoded[2..34]);
    Ok(out)
}

/// Generates a fresh Ed25519 keypair using OS randomness.
#[must_use]
pub fn generate_keypair() -> Ed25519Keypair {
    let signing_key = SigningKey::generate(&mut OsRng);
    let seed = Zeroizing::new(signing_key.to_bytes());
    let verifying_key = signing_key.verifying_key();
    let public_key_bytes = verifying_key.to_bytes();
    let public_key_hex = hex::encode(public_key_bytes);
    let did = public_key_bytes_to_did(&public_key_bytes);
    Ed25519Keypair {
        did,
        public_key_hex,
        public_key_bytes,
        private_seed: seed,
    }
}

/// Derives a deterministic Ed25519 keypair from a raw 32-byte seed.
///
/// # Errors
/// Returns `CoreError::Key` if `seed.len() != 32`.
pub fn keypair_from_seed(seed: &[u8]) -> Result<Ed25519Keypair, CoreError> {
    if seed.len() != 32 {
        return Err(CoreError::Key(format!(
            "Ed25519 seed must be exactly 32 bytes (received {}).",
            seed.len()
        )));
    }
    let mut arr = Zeroizing::new([0_u8; 32]);
    arr.copy_from_slice(seed);
    let signing_key = SigningKey::from_bytes(&arr);
    let verifying_key = signing_key.verifying_key();
    let public_key_bytes = verifying_key.to_bytes();
    let public_key_hex = hex::encode(public_key_bytes);
    let did = public_key_bytes_to_did(&public_key_bytes);
    Ok(Ed25519Keypair {
        did,
        public_key_hex,
        public_key_bytes,
        private_seed: arr,
    })
}

/// Derives a deterministic Ed25519 keypair from a 64-character hex seed string.
///
/// # Errors
/// Returns `CoreError::Key` if the hex string is invalid or not 32 bytes.
pub fn keypair_from_seed_hex(seed_hex: &str) -> Result<Ed25519Keypair, CoreError> {
    let bytes = Zeroizing::new(
        hex::decode(seed_hex)
            .map_err(|e| CoreError::Key(format!("Invalid hex Ed25519 seed: {e}")))?,
    );
    keypair_from_seed(&bytes)
}

/// Resolves a public key from either a `did:key:z...` URI or a 64-hex string into a `VerifyingKey`.
///
/// # Errors
/// Returns `CoreError::Key` or `CoreError::Did` if the input is not a valid Ed25519 public key.
pub fn parse_verifying_key(key_or_did: &str) -> Result<VerifyingKey, CoreError> {
    let raw_bytes: [u8; 32] = if key_or_did.starts_with("did:key:") {
        did_to_public_key(key_or_did)?
    } else {
        let raw = hex::decode(key_or_did)
            .map_err(|e| CoreError::Key(format!("Invalid hex Ed25519 public key: {e}")))?;
        raw.try_into().map_err(|v: Vec<u8>| {
            CoreError::Key(format!(
                "Ed25519 public key must be exactly 32 bytes (received {}).",
                v.len()
            ))
        })?
    };
    VerifyingKey::from_bytes(&raw_bytes)
        .map_err(|e| CoreError::Key(format!("Invalid Ed25519 public key: {e}")))
}

/// Resolves a 32-byte Ed25519 private seed (raw bytes or hex string) into a `SigningKey`.
///
/// # Errors
/// Returns `CoreError::Key` if the input is not a valid 32-byte seed.
pub fn parse_signing_key_hex(seed_hex: &str) -> Result<SigningKey, CoreError> {
    let raw = Zeroizing::new(
        hex::decode(seed_hex)
            .map_err(|e| CoreError::Key(format!("Invalid hex Ed25519 private key: {e}")))?,
    );
    if raw.len() != 32 {
        return Err(CoreError::Key(format!(
            "Ed25519 private key seed must be exactly 32 bytes (received {}).",
            raw.len()
        )));
    }
    let mut arr = Zeroizing::new([0_u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&arr))
}

/// Returns `true` iff `key_or_did` (a `did:key:z...` URI or 64-hex Ed25519 public key)
/// cryptographically corresponds to `expected_did`.
#[must_use]
pub fn key_matches_did(key_or_did: &str, expected_did: &str) -> bool {
    let Ok(expected_pk) = did_to_public_key(expected_did) else {
        return false;
    };
    if key_or_did.starts_with("did:key:") {
        key_or_did == expected_did
    } else {
        hex::decode(key_or_did).is_ok_and(|raw| raw.as_slice() == expected_pk.as_slice())
    }
}
