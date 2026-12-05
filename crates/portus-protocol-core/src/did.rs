//! Post-quantum ML-DSA-65 (FIPS 204) keypair generation, strict-policy crypto agility,
//! `Zeroizing` seed hygiene, and Multiformats `did:key:z...` (`0x1211`) encoding/decoding.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::errors::CoreError;

/// ML-DSA-65 (FIPS 204) public key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// ML-DSA-65 (FIPS 204) public key length as lowercase hex characters.
pub const ML_DSA_65_PUBLIC_KEY_HEX_LEN: usize = ML_DSA_65_PUBLIC_KEY_LEN * 2;

/// ML-DSA-65 (FIPS 204) signature length in bytes (`3,309` bytes).
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Canonical unpadded base64url length of a 3,309-byte ML-DSA-65 signature (`4,412` chars).
pub const ML_DSA_65_SIGNATURE_B64URL_LEN: usize = (ML_DSA_65_SIGNATURE_LEN * 4) / 3;

/// Multiformats unsigned LEB128 varint prefix for `mldsa-65-pub` (`0x1211` -> `[0x91, 0x24]`).
pub const ML_DSA_65_MULTICODEC_PREFIX: [u8; 2] = [0x91, 0x24];

/// Strict-policy approved signature algorithm suite (zero legacy downgrade paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

impl SignatureAlgorithm {
    /// Wire identifier for this signature algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
        }
    }

    /// Parses an approved signature algorithm wire identifier (fails closed on legacy algorithms).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" => Some(Self::MlDsa65),
            _ => None,
        }
    }
}

/// Post-quantum signing key backed by a `Zeroizing` 32-byte FIPS 204 seed.
#[derive(Clone)]
pub struct SigningKey {
    algorithm: SignatureAlgorithm,
    seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl SigningKey {
    /// Generates a fresh ML-DSA-65 `SigningKey` from OS entropy.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        Self {
            algorithm: SignatureAlgorithm::MlDsa65,
            seed,
        }
    }

    /// Derives a deterministic ML-DSA-65 `SigningKey` from a 32-byte seed (`xi`).
    #[must_use]
    pub fn from_seed_bytes(seed: &[u8; 32]) -> Self {
        Self {
            algorithm: SignatureAlgorithm::MlDsa65,
            seed: Zeroizing::new(*seed),
        }
    }

    /// Returns the active signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Returns the raw 32-byte seed wrapped in `Zeroizing`.
    #[must_use]
    pub fn to_seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.seed.clone()
    }

    /// Derives the corresponding ML-DSA-65 `VerifyingKey`.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&self.seed);
        VerifyingKey {
            algorithm: self.algorithm,
            inner: Box::new(pk),
        }
    }

    /// Signs `message` deterministically per FIPS 204 ML-DSA-65 (empty context `b""`).
    ///
    /// # Errors
    /// Returns `CoreError::Key` if FIPS 204 signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<Box<[u8; ML_DSA_65_SIGNATURE_LEN]>, CoreError> {
        let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.seed);
        let sig = sk
            .try_sign_with_seed(&[0_u8; 32], message, b"")
            .map_err(|e| CoreError::Key(format!("ML-DSA-65 signing failed: {e}")))?;
        Ok(Box::new(sig))
    }
}

/// Post-quantum ML-DSA-65 verifying key.
#[derive(Clone)]
pub struct VerifyingKey {
    algorithm: SignatureAlgorithm,
    inner: Box<ml_dsa_65::PublicKey>,
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("algorithm", &self.algorithm)
            .field("len", &ML_DSA_65_PUBLIC_KEY_LEN)
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// Parses a raw 1,952-byte ML-DSA-65 public key.
    ///
    /// # Errors
    /// Returns `CoreError::Key` if the bytes do not represent a valid FIPS 204 public key.
    pub fn from_bytes(bytes: &[u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Result<Self, CoreError> {
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*bytes)
            .map_err(|e| CoreError::Key(format!("Invalid ML-DSA-65 public key: {e}")))?;
        Ok(Self {
            algorithm: SignatureAlgorithm::MlDsa65,
            inner: Box::new(pk),
        })
    }

    /// Returns the active signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Serializes this verifying key into its 1,952-byte canonical representation.
    #[must_use]
    pub fn to_bytes(&self) -> Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]> {
        Box::new(self.inner.clone().into_bytes())
    }

    /// Verifies a 3,309-byte ML-DSA-65 signature over `message` (empty context `b""`).
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; ML_DSA_65_SIGNATURE_LEN]) -> bool {
        self.inner.verify(message, signature, b"")
    }
}

/// An ML-DSA-65 keypair with `Zeroizing` 32-byte private seed storage.
#[derive(Clone)]
pub struct PortusKeypair {
    pub algorithm: SignatureAlgorithm,
    pub did: String,
    pub public_key_hex: String,
    pub public_key_bytes: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
    private_seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for PortusKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortusKeypair")
            .field("algorithm", &self.algorithm)
            .field("did", &self.did)
            .field("public_key_hex_len", &self.public_key_hex.len())
            .field("private_seed", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl PortusKeypair {
    /// Returns a reference to the raw 32-byte private seed.
    #[must_use]
    pub fn private_seed(&self) -> &[u8; 32] {
        &self.private_seed
    }

    /// Returns the hex-encoded 32-byte private seed wrapped in `Zeroizing`.
    #[must_use]
    pub fn private_key_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.private_seed.as_slice()))
    }

    /// Returns a `SigningKey` derived from this keypair's private seed.
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_seed_bytes(&self.private_seed)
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

/// Formats a raw 1,952-byte ML-DSA-65 public key as a canonical Multiformats `did:key:z...` URI.
#[must_use]
pub fn public_key_bytes_to_did(public_key: &[u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> String {
    let mut prefixed = Vec::with_capacity(2 + ML_DSA_65_PUBLIC_KEY_LEN);
    prefixed.extend_from_slice(&ML_DSA_65_MULTICODEC_PREFIX);
    prefixed.extend_from_slice(public_key);
    format!("did:key:z{}", encode_base58_btc(&prefixed))
}

/// Formats a hex-encoded 1,952-byte ML-DSA-65 public key as a canonical `did:key:z...` URI.
///
/// # Errors
/// Returns `CoreError::Key` if `public_key_hex` is not 3,904 valid hex characters.
pub fn public_key_hex_to_did(public_key_hex: &str) -> Result<String, CoreError> {
    let raw = hex::decode(public_key_hex)
        .map_err(|e| CoreError::Key(format!("Invalid hex ML-DSA-65 public key: {e}")))?;
    let bytes: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]> = raw
        .into_boxed_slice()
        .try_into()
        .map_err(|v: Box<[u8]>| {
            CoreError::Key(format!(
                "Invalid ML-DSA-65 public key length: expected {ML_DSA_65_PUBLIC_KEY_LEN} bytes, got {}.",
                v.len()
            ))
        })?;
    Ok(public_key_bytes_to_did(&bytes))
}

/// Extracts and verifies the raw 1,952-byte ML-DSA-65 public key from a `did:key:z...` URI.
///
/// # Errors
/// Returns `CoreError::Did` or `CoreError::Base58` if the DID is malformed or lacks the `0x1211` header.
pub fn did_to_public_key(did: &str) -> Result<Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>, CoreError> {
    let Some(multibase_payload) = did.strip_prefix("did:key:z") else {
        return Err(CoreError::Did(format!(
            "Invalid did:key URI '{did}': must start with 'did:key:z'."
        )));
    };
    let decoded = decode_base58_btc(multibase_payload)?;
    if decoded.len() != 2 + ML_DSA_65_PUBLIC_KEY_LEN
        || decoded[0] != ML_DSA_65_MULTICODEC_PREFIX[0]
        || decoded[1] != ML_DSA_65_MULTICODEC_PREFIX[1]
    {
        return Err(CoreError::Did(format!(
            "Invalid ML-DSA-65 did:key payload: expected 0x1211 multicodec header and {ML_DSA_65_PUBLIC_KEY_LEN}-byte key."
        )));
    }
    let mut out = Box::new([0_u8; ML_DSA_65_PUBLIC_KEY_LEN]);
    out.copy_from_slice(&decoded[2..]);
    Ok(out)
}

/// Generates a fresh ML-DSA-65 keypair using OS randomness.
#[must_use]
pub fn generate_keypair() -> PortusKeypair {
    let signing_key = SigningKey::generate();
    let seed = signing_key.to_seed_bytes();
    let public_key_bytes = signing_key.verifying_key().to_bytes();
    let public_key_hex = hex::encode(public_key_bytes.as_slice());
    let did = public_key_bytes_to_did(&public_key_bytes);
    PortusKeypair {
        algorithm: SignatureAlgorithm::MlDsa65,
        did,
        public_key_hex,
        public_key_bytes,
        private_seed: seed,
    }
}

/// Derives a deterministic ML-DSA-65 keypair from a raw 32-byte seed.
///
/// # Errors
/// Returns `CoreError::Key` if `seed.len() != 32`.
pub fn keypair_from_seed(seed: &[u8]) -> Result<PortusKeypair, CoreError> {
    if seed.len() != 32 {
        return Err(CoreError::Key(format!(
            "ML-DSA-65 seed must be exactly 32 bytes (received {}).",
            seed.len()
        )));
    }
    let mut arr = Zeroizing::new([0_u8; 32]);
    arr.copy_from_slice(seed);
    let signing_key = SigningKey::from_seed_bytes(&arr);
    let public_key_bytes = signing_key.verifying_key().to_bytes();
    let public_key_hex = hex::encode(public_key_bytes.as_slice());
    let did = public_key_bytes_to_did(&public_key_bytes);
    Ok(PortusKeypair {
        algorithm: SignatureAlgorithm::MlDsa65,
        did,
        public_key_hex,
        public_key_bytes,
        private_seed: arr,
    })
}

/// Derives a deterministic ML-DSA-65 keypair from a 64-character hex seed string.
///
/// # Errors
/// Returns `CoreError::Key` if the hex string is invalid or not 32 bytes.
pub fn keypair_from_seed_hex(seed_hex: &str) -> Result<PortusKeypair, CoreError> {
    let bytes = Zeroizing::new(
        hex::decode(seed_hex)
            .map_err(|e| CoreError::Key(format!("Invalid hex ML-DSA-65 seed: {e}")))?,
    );
    keypair_from_seed(&bytes)
}

/// Resolves a public key from either a `did:key:z...` URI or a 3,904-hex string into a `VerifyingKey`.
///
/// # Errors
/// Returns `CoreError::Key` or `CoreError::Did` if the input is not a valid ML-DSA-65 public key.
pub fn parse_verifying_key(key_or_did: &str) -> Result<VerifyingKey, CoreError> {
    let raw_bytes: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]> = if key_or_did.starts_with("did:key:") {
        did_to_public_key(key_or_did)?
    } else {
        let raw = hex::decode(key_or_did)
            .map_err(|e| CoreError::Key(format!("Invalid hex ML-DSA-65 public key: {e}")))?;
        raw.into_boxed_slice()
            .try_into()
            .map_err(|v: Box<[u8]>| {
                CoreError::Key(format!(
                    "ML-DSA-65 public key must be exactly {ML_DSA_65_PUBLIC_KEY_LEN} bytes (received {}).",
                    v.len()
                ))
            })?
    };
    VerifyingKey::from_bytes(&raw_bytes)
}

/// Resolves a 32-byte hex private seed into an ML-DSA-65 `SigningKey`.
///
/// # Errors
/// Returns `CoreError::Key` if the input is not a valid 32-byte hex seed.
pub fn parse_signing_key_hex(seed_hex: &str) -> Result<SigningKey, CoreError> {
    let raw = Zeroizing::new(
        hex::decode(seed_hex)
            .map_err(|e| CoreError::Key(format!("Invalid hex ML-DSA-65 private key: {e}")))?,
    );
    if raw.len() != 32 {
        return Err(CoreError::Key(format!(
            "ML-DSA-65 private key seed must be exactly 32 bytes (received {}).",
            raw.len()
        )));
    }
    let mut arr = Zeroizing::new([0_u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(SigningKey::from_seed_bytes(&arr))
}

/// Returns `true` iff `key_or_did` (a `did:key:z...` URI or 3,904-hex ML-DSA-65 public key)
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
