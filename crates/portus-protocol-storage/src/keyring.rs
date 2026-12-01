//! Scrypt + AES-256-GCM encrypted `FileKeyring` with `Zeroizing` key/passphrase buffers.

use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead as _, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use portus_protocol_core::did::parse_signing_key_hex;
use portus_protocol_core::signer::sign_canonical_payload;
use rand_core::{OsRng, RngCore as _};
use scrypt::{Params as ScryptParams, scrypt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::db::StorageError;

const SCRYPT_LOG_N: u8 = 14; // N = 16384
const SCRYPT_N: u32 = 16_384;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const KEY_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const SALT_BYTES: usize = 16;
const TAG_BYTES: usize = 16;

/// Key classification stored in the keyring and `key_history`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum KeyKind {
    Root,
    Human,
    Agent,
    Bridge,
}

impl KeyKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "ROOT",
            Self::Human => "HUMAN",
            Self::Agent => "AGENT",
            Self::Bridge => "BRIDGE",
        }
    }
}

mod zeroizing_string_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(val: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

/// A single Ed25519 key record stored inside the encrypted keyring.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyRecord {
    pub key_id: String,
    pub kind: KeyKind,
    pub did: String,
    pub public_key_hex: String,
    #[serde(with = "zeroizing_string_serde")]
    pub private_key_hex: Zeroizing<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotated_from: Option<String>,
}

impl std::fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRecord")
            .field("key_id", &self.key_id)
            .field("kind", &self.kind)
            .field("did", &self.did)
            .field("public_key_hex", &self.public_key_hex)
            .field("private_key_hex", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("rotated_from", &self.rotated_from)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct KeyringPlaintext {
    version: u32,
    keys: Vec<KeyRecord>,
}

#[derive(Serialize, Deserialize)]
struct KdfSection {
    name: String,
    #[serde(rename = "N")]
    n: u32,
    r: u32,
    p: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct CipherSection {
    name: String,
    iv: String,
    tag: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
struct EncryptedKeyringFile {
    version: u32,
    kdf: KdfSection,
    cipher: CipherSection,
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
) -> Result<Zeroizing<[u8; KEY_BYTES]>, StorageError> {
    if salt.len() < SALT_BYTES {
        return Err(StorageError::Keyring(
            "Invalid scrypt salt length.".to_owned(),
        ));
    }
    if n == 0 || !n.is_power_of_two() {
        return Err(StorageError::Keyring("Invalid scrypt N parameter.".to_owned()));
    }
    #[allow(clippy::cast_possible_truncation)]
    let log_n = n.trailing_zeros() as u8;
    if !(14..=20).contains(&log_n) || !(1..=16).contains(&r) || !(1..=16).contains(&p) {
        return Err(StorageError::Keyring(
            "Scrypt parameters outside safe bounds.".to_owned(),
        ));
    }
    let params = ScryptParams::new(log_n, r, p, KEY_BYTES)
        .map_err(|e| StorageError::Keyring(format!("Invalid scrypt parameters: {e}")))?;
    let mut out = Zeroizing::new([0_u8; KEY_BYTES]);
    scrypt(passphrase.as_bytes(), salt, &params, out.as_mut())
        .map_err(|e| StorageError::Keyring(format!("Scrypt derivation failed: {e}")))?;
    Ok(out)
}

fn encrypt_plaintext(
    plaintext: &KeyringPlaintext,
    passphrase: &str,
) -> Result<EncryptedKeyringFile, StorageError> {
    let mut salt = [0_u8; SALT_BYTES];
    let mut iv = [0_u8; IV_BYTES];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);

    let key = derive_key(passphrase, &salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|e| StorageError::Keyring(format!("AES-256-GCM init failed: {e}")))?;

    let json_bytes = Zeroizing::new(serde_json::to_vec(plaintext)?);
    let combined = cipher
        .encrypt(Nonce::from_slice(&iv), json_bytes.as_slice())
        .map_err(|e| StorageError::Keyring(format!("Keyring encryption failed: {e}")))?;

    if combined.len() < TAG_BYTES {
        return Err(StorageError::Keyring(
            "Invalid AES-GCM ciphertext output.".to_owned(),
        ));
    }
    let split = combined.len() - TAG_BYTES;
    let (ciphertext, tag) = combined.split_at(split);

    Ok(EncryptedKeyringFile {
        version: 1,
        kdf: KdfSection {
            name: "scrypt".to_owned(),
            n: 1_u32 << SCRYPT_LOG_N,
            r: SCRYPT_R,
            p: SCRYPT_P,
            salt: BASE64_STD.encode(salt),
        },
        cipher: CipherSection {
            name: "aes-256-gcm".to_owned(),
            iv: BASE64_STD.encode(iv),
            tag: BASE64_STD.encode(tag),
            ciphertext: BASE64_STD.encode(ciphertext),
        },
    })
}

fn decrypt_file(
    file: &EncryptedKeyringFile,
    passphrase: &str,
) -> Result<KeyringPlaintext, StorageError> {
    if file.version != 1 || file.kdf.name != "scrypt" || file.cipher.name != "aes-256-gcm" {
        return Err(StorageError::Keyring(
            "Unsupported keyring file format.".to_owned(),
        ));
    }
    let salt = BASE64_STD
        .decode(&file.kdf.salt)
        .map_err(|e| StorageError::Keyring(format!("Invalid keyring salt: {e}")))?;
    let iv = BASE64_STD
        .decode(&file.cipher.iv)
        .map_err(|e| StorageError::Keyring(format!("Invalid keyring IV: {e}")))?;
    let tag = BASE64_STD
        .decode(&file.cipher.tag)
        .map_err(|e| StorageError::Keyring(format!("Invalid keyring tag: {e}")))?;
    let ciphertext = BASE64_STD
        .decode(&file.cipher.ciphertext)
        .map_err(|e| StorageError::Keyring(format!("Invalid keyring ciphertext: {e}")))?;

    if iv.len() != IV_BYTES || tag.len() != TAG_BYTES {
        return Err(StorageError::Keyring(
            "Invalid AES-GCM IV or authentication tag length.".to_owned(),
        ));
    }

    let key = derive_key(passphrase, &salt, file.kdf.n, file.kdf.r, file.kdf.p)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|e| StorageError::Keyring(format!("AES-256-GCM init failed: {e}")))?;

    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(&ciphertext);
    combined.extend_from_slice(&tag);

    let plaintext_bytes = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&iv), combined.as_slice())
            .map_err(|_| {
                StorageError::Keyring(
                    "Unable to decrypt keyring: incorrect passphrase or corrupted file.".to_owned(),
                )
            })?,
    );

    let parsed: KeyringPlaintext = serde_json::from_slice(&plaintext_bytes)?;
    if parsed.version != 1 {
        return Err(StorageError::Keyring(
            "Invalid keyring plaintext structure.".to_owned(),
        ));
    }
    Ok(parsed)
}

/// Encrypted on-disk Ed25519 keyring (Scrypt + AES-256-GCM, wire-compatible with TypeScript `FileKeyring`).
pub struct FileKeyring {
    path: PathBuf,
    passphrase: Zeroizing<String>,
    keys: Vec<KeyRecord>,
}

impl std::fmt::Debug for FileKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeyring")
            .field("path", &self.path)
            .field("key_count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl FileKeyring {
    /// Creates a new encrypted keyring file on disk.
    ///
    /// # Errors
    /// Returns `StorageError` if encryption or atomic persistence fails.
    pub fn create(
        path: impl AsRef<Path>,
        passphrase: impl Into<String>,
        keys: Vec<KeyRecord>,
    ) -> Result<Self, StorageError> {
        let keyring = Self {
            path: path.as_ref().to_path_buf(),
            passphrase: Zeroizing::new(passphrase.into()),
            keys,
        };
        keyring.persist()?;
        Ok(keyring)
    }

    /// Loads and decrypts an existing keyring file from disk.
    ///
    /// # Errors
    /// Returns `StorageError` if the file is missing, unreadable, or fails decryption.
    pub fn load(
        path: impl AsRef<Path>,
        passphrase: impl Into<String>,
    ) -> Result<Self, StorageError> {
        let path_buf = path.as_ref().to_path_buf();
        if !path_buf.exists() {
            return Err(StorageError::Keyring(format!(
                "Keyring file not found: '{}'. Run 'portus init' first.",
                path_buf.display()
            )));
        }
        let pass = Zeroizing::new(passphrase.into());
        let raw = fs::read_to_string(&path_buf)?;
        let file: EncryptedKeyringFile = serde_json::from_str(&raw)?;
        let plaintext = decrypt_file(&file, &pass)?;
        Ok(Self {
            path: path_buf,
            passphrase: pass,
            keys: plaintext.keys,
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn list_keys(&self) -> &[KeyRecord] {
        &self.keys
    }

    #[must_use]
    pub fn get_key(&self, key_id: &str) -> Option<&KeyRecord> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }

    #[must_use]
    pub fn get_key_by_did(&self, did: &str) -> Option<&KeyRecord> {
        self.keys.iter().find(|k| k.did == did)
    }

    /// Signs a canonical JSON value using the key identified by `key_id`.
    ///
    /// # Errors
    /// Returns `StorageError::Keyring` if the key is missing or signing fails.
    pub fn sign(&self, key_id: &str, payload: &Value) -> Result<String, StorageError> {
        let key = self.get_key(key_id).ok_or_else(|| {
            StorageError::Keyring(format!("Key '{key_id}' is not present in the keyring."))
        })?;
        let signing_key = parse_signing_key_hex(&key.private_key_hex)
            .map_err(|e| StorageError::Keyring(e.to_string()))?;
        sign_canonical_payload(payload, &signing_key)
            .map_err(|e| StorageError::Keyring(e.to_string()))
    }

    /// Adds a key record and persists the keyring atomically.
    ///
    /// # Errors
    /// Returns `StorageError` if `key_id` already exists or persistence fails.
    pub fn add_key(&mut self, record: KeyRecord) -> Result<(), StorageError> {
        if self.keys.iter().any(|k| k.key_id == record.key_id) {
            return Err(StorageError::Keyring(format!(
                "Key '{}' already exists in the keyring.",
                record.key_id
            )));
        }
        self.keys.push(record);
        if let Err(err) = self.persist() {
            self.keys.pop();
            return Err(err);
        }
        Ok(())
    }

    /// Replaces an existing key record (used during rotation) and persists atomically.
    ///
    /// # Errors
    /// Returns `StorageError` if `key_id` is missing or persistence fails.
    pub fn replace_key(&mut self, key_id: &str, record: KeyRecord) -> Result<(), StorageError> {
        let idx = self
            .keys
            .iter()
            .position(|k| k.key_id == key_id)
            .ok_or_else(|| {
                StorageError::Keyring(format!("Key '{key_id}' is not present in the keyring."))
            })?;
        let previous = std::mem::replace(&mut self.keys[idx], record);
        if let Err(err) = self.persist() {
            self.keys[idx] = previous;
            return Err(err);
        }
        Ok(())
    }

    /// Computes a deterministic SHA-256 fingerprint over public key identifiers.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut items: Vec<String> = self
            .keys
            .iter()
            .map(|k| format!("{}:{}:{}", k.key_id, k.did, k.public_key_hex))
            .collect();
        items.sort();
        hex::encode(Sha256::digest(items.join("\n").as_bytes()))
    }

    /// Encrypts and atomically writes the keyring to disk via temp file + rename.
    ///
    /// # Errors
    /// Returns `StorageError` if parent directory is missing or write/rename fails.
    pub fn persist(&self) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        let encrypted = encrypt_plaintext(
            &KeyringPlaintext {
                version: 1,
                keys: self.keys.clone(),
            },
            &self.passphrase,
        )?;
        let mut suffix = [0_u8; 6];
        OsRng.fill_bytes(&mut suffix);
        let temp_path = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let json = serde_json::to_string_pretty(&encrypted)?;
        write_restricted_file(&temp_path, json.as_bytes())?;
        if let Err(err) = fs::rename(&temp_path, &self.path) {
            let _ = fs::remove_file(&temp_path);
            return Err(StorageError::Io(err));
        }
        Ok(())
    }
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    use std::io::Write as _;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
