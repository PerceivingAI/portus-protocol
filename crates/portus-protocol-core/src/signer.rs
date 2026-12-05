//! Post-quantum ML-DSA-65 (FIPS 204) signing and verification over RFC 8785 (JCS) canonical JSON
//! for all Portus envelopes.

use chrono::Utc;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::canonical::{canonicalize_json, decode_base64url_signature, encode_base64url};
use crate::contracts::{
    ActorRotationRecord, AdminAction, IntentPacket, IntentVerb, IntroductionToken,
    NodeIdentityDocument, ResolutionEnvelope, RevocationRecord, RoleContract, RootRotationRecord,
};
use crate::did::{
    ML_DSA_65_PUBLIC_KEY_HEX_LEN, SigningKey, did_to_public_key, parse_verifying_key,
};
use crate::errors::CoreError;
use crate::validation::{
    is_non_empty_string, is_valid_did, is_valid_iso_timestamp, is_valid_org_uri,
    is_valid_role_uri, is_valid_schema_uri, is_valid_state_pattern,
    validate_admin_action_value, validate_intent_packet_value, validate_introduction_token_value,
    validate_resolution_envelope_value, validate_role_contract_value,
};

/// Signs an arbitrary JSON value by canonicalizing it per RFC 8785 (JCS) and returning a
/// 4,412-character unpadded base64url ML-DSA-65 signature.
///
/// # Errors
/// Returns `CoreError::Canonicalization` or `CoreError::Key` if canonicalization or signing fails.
pub fn sign_canonical_payload(
    payload: &Value,
    signing_key: &SigningKey,
) -> Result<String, CoreError> {
    let canonical = canonicalize_json(payload)?;
    let sig = signing_key.sign(canonical.as_bytes())?;
    Ok(encode_base64url(sig.as_slice()))
}

/// Verifies a canonical unpadded base64url ML-DSA-65 signature over the RFC 8785 (JCS) canonical JSON
/// of `payload` against a `did:key:z...` URI or 3,904-hex ML-DSA-65 public key.
#[must_use]
pub fn verify_canonical_payload(
    payload: &Value,
    signature_b64url: &str,
    public_key_or_did: &str,
) -> bool {
    let Ok(sig_bytes) = decode_base64url_signature(signature_b64url) else {
        return false;
    };
    let Ok(verifying_key) = parse_verifying_key(public_key_or_did) else {
        return false;
    };
    let Ok(canonical) = canonicalize_json(payload) else {
        return false;
    };
    verifying_key.verify(canonical.as_bytes(), &sig_bytes)
}

fn strip_field(value: &Value, field: &str) -> Option<(Value, String)> {
    let obj = value.as_object()?;
    let sig = obj.get(field)?.as_str()?.to_owned();
    let mut unsigned = obj.clone();
    unsigned.remove(field);
    Some((Value::Object(unsigned), sig))
}

/// Signs a `RoleContract` with the Organization Root `SigningKey` and validates the result.
///
/// # Errors
/// Returns `CoreError` if serialization, signing, or contract validation fails.
pub fn sign_role_contract(
    role: &RoleContract,
    org_root_key: &SigningKey,
) -> Result<RoleContract, CoreError> {
    let mut val = serde_json::to_value(role).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("org_root_signature");
    }
    let sig = sign_canonical_payload(&val, org_root_key)?;
    let mut signed = role.clone();
    signed.org_root_signature = sig;
    let signed_val =
        serde_json::to_value(&signed).map_err(|e| CoreError::Validation(e.to_string()))?;
    let check = validate_role_contract_value(&signed_val);
    if !check.valid {
        return Err(CoreError::Validation(format!(
            "Cannot sign invalid RoleContract: {}",
            check.summary()
        )));
    }
    Ok(signed)
}

/// Verifies a `RoleContract` JSON value (structure + ML-DSA-65 `org_root_signature`).
#[must_use]
pub fn verify_role_contract_value(role: &Value, org_root_public_key: &str) -> bool {
    if !validate_role_contract_value(role).valid {
        return false;
    }
    let Some((unsigned, sig)) = strip_field(role, "org_root_signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, org_root_public_key)
}

/// Verifies a typed `RoleContract` against the organization root public key or DID.
#[must_use]
pub fn verify_role_contract(role: &RoleContract, org_root_public_key: &str) -> bool {
    serde_json::to_value(role)
        .is_ok_and(|v| verify_role_contract_value(&v, org_root_public_key))
}

/// Signs an `IntentPacket` with the sender's ML-DSA-65 `SigningKey` and validates the result.
///
/// # Errors
/// Returns `CoreError` if serialization, signing, or packet validation fails.
pub fn sign_intent_packet(
    packet: &IntentPacket,
    sender_key: &SigningKey,
) -> Result<IntentPacket, CoreError> {
    let mut val =
        serde_json::to_value(packet).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let sig = sign_canonical_payload(&val, sender_key)?;
    let mut signed = packet.clone();
    signed.signature = sig;
    let signed_val =
        serde_json::to_value(&signed).map_err(|e| CoreError::Validation(e.to_string()))?;
    let check = validate_intent_packet_value(&signed_val);
    if !check.valid {
        return Err(CoreError::Validation(format!(
            "Cannot sign invalid IntentPacket: {}",
            check.summary()
        )));
    }
    Ok(signed)
}

/// Verifies an `IntentPacket` JSON value (structure + ML-DSA-65 `signature`).
/// If `sender_public_key` is `None`, extracts the public key from `packet.sender.actor_did`.
#[must_use]
pub fn verify_intent_packet_value(packet: &Value, sender_public_key: Option<&str>) -> bool {
    if !validate_intent_packet_value(packet).valid {
        return false;
    }
    let Some(actor_did) = packet
        .get("sender")
        .and_then(|s| s.get("actor_did"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    if let Some(explicit) = sender_public_key
        && !crate::did::key_matches_did(explicit, actor_did)
    {
        return false;
    }
    let resolved_key = sender_public_key.unwrap_or(actor_did);
    let Some((unsigned, sig)) = strip_field(packet, "signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, resolved_key)
}

/// Verifies a typed `IntentPacket`.
#[must_use]
pub fn verify_intent_packet(packet: &IntentPacket, sender_public_key: Option<&str>) -> bool {
    serde_json::to_value(packet).is_ok_and(|v| verify_intent_packet_value(&v, sender_public_key))
}

/// Signs a `ResolutionEnvelope` with the human's ML-DSA-65 key.
///
/// # Errors
/// Returns `CoreError` if signing or validation fails.
pub fn sign_resolution_envelope(
    envelope: &ResolutionEnvelope,
    human_key: &SigningKey,
) -> Result<ResolutionEnvelope, CoreError> {
    let mut val =
        serde_json::to_value(envelope).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let sig = sign_canonical_payload(&val, human_key)?;
    let mut signed = envelope.clone();
    signed.signature = sig;
    let signed_val =
        serde_json::to_value(&signed).map_err(|e| CoreError::Validation(e.to_string()))?;
    let check = validate_resolution_envelope_value(&signed_val);
    if !check.valid {
        return Err(CoreError::Validation(format!(
            "Cannot sign invalid ResolutionEnvelope: {}",
            check.summary()
        )));
    }
    Ok(signed)
}

/// Verifies a `ResolutionEnvelope` JSON value.
#[must_use]
pub fn verify_resolution_envelope_value(envelope: &Value, public_key_or_did: &str) -> bool {
    if !validate_resolution_envelope_value(envelope).valid {
        return false;
    }
    let Some(human_did) = envelope.get("human_did").and_then(Value::as_str) else {
        return false;
    };
    if !crate::did::key_matches_did(public_key_or_did, human_did) {
        return false;
    }
    let Some((unsigned, sig)) = strip_field(envelope, "signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, public_key_or_did)
}

/// Signs a `RootRotationRecord` with the old root key.
///
/// # Errors
/// Returns `CoreError` if serialization or signing fails.
pub fn sign_root_rotation(
    record: &RootRotationRecord,
    old_root_key: &SigningKey,
) -> Result<RootRotationRecord, CoreError> {
    let mut val =
        serde_json::to_value(record).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let mut signed = record.clone();
    signed.signature = sign_canonical_payload(&val, old_root_key)?;
    Ok(signed)
}

/// Verifies a `RootRotationRecord` JSON value.
#[must_use]
pub fn verify_root_rotation_value(record: &Value, old_root_public_key: &str) -> bool {
    let Some((unsigned, sig)) = strip_field(record, "signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, old_root_public_key)
}

/// Signs an `ActorRotationRecord` with the organization root key.
///
/// # Errors
/// Returns `CoreError` if serialization or signing fails.
pub fn sign_actor_rotation(
    record: &ActorRotationRecord,
    org_root_key: &SigningKey,
) -> Result<ActorRotationRecord, CoreError> {
    let mut val =
        serde_json::to_value(record).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let mut signed = record.clone();
    signed.signature = sign_canonical_payload(&val, org_root_key)?;
    Ok(signed)
}

/// Verifies an `ActorRotationRecord` JSON value.
#[must_use]
pub fn verify_actor_rotation_value(record: &Value, org_root_public_key: &str) -> bool {
    let Some((unsigned, sig)) = strip_field(record, "signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, org_root_public_key)
}

/// Signs an `AdminAction` with the actor's ML-DSA-65 key.
///
/// # Errors
/// Returns `CoreError` if signing or validation fails.
pub fn sign_admin_action(
    action: &AdminAction,
    actor_key: &SigningKey,
) -> Result<AdminAction, CoreError> {
    let mut val =
        serde_json::to_value(action).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let mut signed = action.clone();
    signed.signature = sign_canonical_payload(&val, actor_key)?;
    let signed_val =
        serde_json::to_value(&signed).map_err(|e| CoreError::Validation(e.to_string()))?;
    let check = validate_admin_action_value(&signed_val);
    if !check.valid {
        return Err(CoreError::Validation(format!(
            "Cannot sign invalid AdminAction: {}",
            check.summary()
        )));
    }
    Ok(signed)
}

/// Verifies an `AdminAction` JSON value.
#[must_use]
pub fn verify_admin_action_value(action: &Value, actor_public_key: &str) -> bool {
    if !validate_admin_action_value(action).valid {
        return false;
    }
    let Some(actor_did) = action.get("actor_did").and_then(Value::as_str) else {
        return false;
    };
    if !crate::did::key_matches_did(actor_public_key, actor_did) {
        return false;
    }
    let Some((unsigned, sig)) = strip_field(action, "signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, actor_public_key)
}

/// Signs a `RevocationRecord` with the issuer's ML-DSA-65 key.
///
/// # Errors
/// Returns `CoreError` if serialization or signing fails.
pub fn sign_revocation_record(
    record: &RevocationRecord,
    issuer_key: &SigningKey,
) -> Result<RevocationRecord, CoreError> {
    let mut val =
        serde_json::to_value(record).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let mut signed = record.clone();
    signed.signature = sign_canonical_payload(&val, issuer_key)?;
    Ok(signed)
}

/// Verifies a `RevocationRecord` JSON value against `issuer_public_key`.
#[must_use]
pub fn verify_revocation_record_value(record: &Value, issuer_public_key: &str) -> bool {
    if let Some(issuer_did) = record.get("issuer_did").and_then(Value::as_str)
        && !crate::did::key_matches_did(issuer_public_key, issuer_did)
    {
        return false;
    }
    let Some((unsigned, sig)) = strip_field(record, "signature") else {
        return false;
    };
    verify_canonical_payload(&unsigned, &sig, issuer_public_key)
}

/// Options for verifying an `IntroductionToken`.
#[derive(Debug, Clone)]
pub struct IntroductionVerificationOptions<'a> {
    pub pinned_root_did_or_key: &'a str,
    pub expected_audience_did: Option<&'a str>,
    pub now_epoch_seconds: Option<i64>,
    pub parent_tokens: &'a [Value],
}

/// Detailed verification outcome for `IntroductionToken` or `NodeIdentityDocument`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub valid: bool,
    pub reason: Option<String>,
}

impl VerificationOutcome {
    #[must_use]
    pub const fn ok() -> Self {
        Self {
            valid: true,
            reason: None,
        }
    }

    #[must_use]
    pub fn err(reason: impl Into<String>) -> Self {
        Self {
            valid: false,
            reason: Some(reason.into()),
        }
    }
}

/// Computes the canonical SHA-256 hex digest of an unsigned `IntroductionToken`.
///
/// # Errors
/// Returns `CoreError::Canonicalization` if canonicalization fails.
pub fn hash_introduction_token_value(token: &Value) -> Result<String, CoreError> {
    let mut unsigned = token.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("sig");
    }
    let canon = canonicalize_json(&unsigned)?;
    Ok(hex::encode(Sha256::digest(canon.as_bytes())))
}

/// Signs an `IntroductionToken`.
///
/// # Errors
/// Returns `CoreError` if signing or validation fails.
pub fn sign_introduction_token(
    token: &IntroductionToken,
    issuer_key: &SigningKey,
) -> Result<IntroductionToken, CoreError> {
    let mut val =
        serde_json::to_value(token).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("sig");
    }
    let mut signed = token.clone();
    signed.sig = sign_canonical_payload(&val, issuer_key)?;
    let signed_val =
        serde_json::to_value(&signed).map_err(|e| CoreError::Validation(e.to_string()))?;
    let check = validate_introduction_token_value(&signed_val);
    if !check.valid {
        return Err(CoreError::Validation(format!(
            "Cannot sign invalid IntroductionToken: {}",
            check.summary()
        )));
    }
    Ok(signed)
}

/// Verifies an `IntroductionToken` JSON value against pinned root, audience, clock, `prf`, and ML-DSA-65 signature.
#[must_use]
pub fn verify_introduction_token_value(
    token: &Value,
    options: &IntroductionVerificationOptions<'_>,
) -> VerificationOutcome {
    let validation = validate_introduction_token_value(token);
    if !validation.valid {
        let msg = validation
            .errors
            .first()
            .map_or_else(|| "Invalid IntroductionToken.".to_owned(), |e| e.message.clone());
        return VerificationOutcome::err(msg);
    }

    let Some(obj) = token.as_object() else {
        return VerificationOutcome::err("IntroductionToken must be an object.");
    };
    let iss = obj.get("iss").and_then(Value::as_str).unwrap_or("");
    let aud = obj.get("aud").and_then(Value::as_str).unwrap_or("");
    let exp = obj.get("exp").and_then(Value::as_i64).unwrap_or(0);
    let nbf = obj.get("nbf").and_then(Value::as_i64);

    let pinned = options.pinned_root_did_or_key;
    if pinned.starts_with("did:key:") {
        if pinned != iss {
            return VerificationOutcome::err(format!(
                "Introduction issuer ({iss}) does not match pinned root ({pinned})."
            ));
        }
    } else {
        match did_to_public_key(iss) {
            Ok(pk) => {
                if hex::encode(pk.as_slice()) != pinned {
                    return VerificationOutcome::err(
                        "Introduction issuer public key does not match pinned root.",
                    );
                }
            }
            Err(e) => return VerificationOutcome::err(e.to_string()),
        }
    }

    if let Some(expected_aud) = options.expected_audience_did
        && aud != expected_aud
    {
        return VerificationOutcome::err(format!(
            "Introduction audience ({aud}) does not match local node ({expected_aud})."
        ));
    }

    let now = options
        .now_epoch_seconds
        .unwrap_or_else(|| Utc::now().timestamp());
    if exp <= now {
        return VerificationOutcome::err(format!("Introduction expired at {exp} (now: {now})."));
    }
    if let Some(nbf_ts) = nbf
        && nbf_ts > now
    {
        return VerificationOutcome::err(format!(
            "Introduction is not valid before {nbf_ts} (now: {now})."
        ));
    }

    if let Some(prf_arr) = obj.get("prf").and_then(Value::as_array)
        && !prf_arr.is_empty()
    {
        let prf_hashes: Vec<&str> = prf_arr.iter().filter_map(Value::as_str).collect();
        let parent = options.parent_tokens.iter().find(|cand| {
            hash_introduction_token_value(cand).is_ok_and(|h| prf_hashes.contains(&h.as_str()))
        });
        let Some(parent_tok) = parent else {
            return VerificationOutcome::err(
                "Introduction prf chain requires a matching parent token.",
            );
        };
        let parent_opts = IntroductionVerificationOptions {
            pinned_root_did_or_key: options.pinned_root_did_or_key,
            expected_audience_did: options.expected_audience_did,
            now_epoch_seconds: options.now_epoch_seconds,
            parent_tokens: &[],
        };
        let parent_res = verify_introduction_token_value(parent_tok, &parent_opts);
        if !parent_res.valid {
            return VerificationOutcome::err(format!(
                "Parent introduction rejected: {}.",
                parent_res.reason.unwrap_or_else(|| "invalid".to_owned())
            ));
        }
    }

    let Some((unsigned, sig)) = strip_field(token, "sig") else {
        return VerificationOutcome::err("Introduction signature verification failed.");
    };
    if !verify_canonical_payload(&unsigned, &sig, iss) {
        return VerificationOutcome::err("Introduction signature verification failed.");
    }
    VerificationOutcome::ok()
}

/// Options for verifying a `NodeIdentityDocument`.
#[derive(Debug, Default, Clone)]
pub struct NodeIdentityVerificationOptions<'a> {
    pub expected_root_public_key: Option<&'a str>,
    pub expected_node_did: Option<&'a str>,
}

/// Signs a `NodeIdentityDocument` with the node's root key.
///
/// # Errors
/// Returns `CoreError` if serialization or signing fails.
pub fn sign_node_identity(
    doc: &NodeIdentityDocument,
    root_key: &SigningKey,
) -> Result<NodeIdentityDocument, CoreError> {
    let mut val = serde_json::to_value(doc).map_err(|e| CoreError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let mut signed = doc.clone();
    signed.signature = sign_canonical_payload(&val, root_key)?;
    Ok(signed)
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verifies a `NodeIdentityDocument` JSON value (preserving any forward/legacy extra fields in signature check).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn verify_node_identity_value(
    document: &Value,
    options: &NodeIdentityVerificationOptions<'_>,
) -> VerificationOutcome {
    let Some(obj) = document.as_object() else {
        return VerificationOutcome::err("Node identity must be an object.");
    };
    let Some(node_did) = obj.get("node_did").and_then(Value::as_str).filter(|s| is_valid_did(s)) else {
        return VerificationOutcome::err("node_did must be a valid did:key.");
    };
    if obj.get("protocol_version").and_then(Value::as_str) != Some("0.1.0") {
        return VerificationOutcome::err("protocol_version must be '0.1.0'.");
    }
    if !obj
        .get("org_namespace")
        .and_then(Value::as_str)
        .is_some_and(is_valid_org_uri)
    {
        return VerificationOutcome::err("org_namespace must be a valid org:// URI.");
    }
    let Some(root_pk) = obj
        .get("root_public_key")
        .and_then(Value::as_str)
        .filter(|s| {
            s.len() == ML_DSA_65_PUBLIC_KEY_HEX_LEN
                && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    else {
        return VerificationOutcome::err(format!(
            "root_public_key must be {ML_DSA_65_PUBLIC_KEY_HEX_LEN} lowercase hex characters."
        ));
    };

    match did_to_public_key(node_did) {
        Ok(pk) => {
            if hex::encode(pk.as_slice()) != root_pk {
                return VerificationOutcome::err("root_public_key does not match node_did.");
            }
        }
        Err(_) => return VerificationOutcome::err("node_did could not be decoded."),
    }

    if let Some(exp_did) = options.expected_node_did
        && node_did != exp_did
    {
        return VerificationOutcome::err(format!(
            "node_did ({node_did}) does not match expected DID ({exp_did})."
        ));
    }
    if let Some(exp_pk) = options.expected_root_public_key
        && root_pk != exp_pk
    {
        return VerificationOutcome::err(
            "root_public_key does not match pinned root public key.",
        );
    }

    let valid_history = obj
        .get("key_history")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().all(|entry| {
                entry.as_object().is_some_and(|m| {
                    m.get("did").and_then(Value::as_str).is_some_and(is_valid_did)
                        && m.get("public_key_hex").and_then(Value::as_str).is_some()
                        && m.get("valid_from")
                            .and_then(Value::as_str)
                            .is_some_and(is_valid_iso_timestamp)
                })
            })
        });
    if !valid_history {
        return VerificationOutcome::err("key_history is malformed.");
    }

    if let Some(features) = obj.get("protocol_features") {
        let ok = features.as_array().is_some_and(|arr| {
            arr.iter()
                .all(|f| f.as_str().is_some_and(is_non_empty_string))
        });
        if !ok {
            return VerificationOutcome::err(
                "protocol_features must be an array of non-empty strings.",
            );
        }
    }

    if let Some(roles) = obj.get("advertised_roles") {
        let Some(arr) = roles.as_array() else {
            return VerificationOutcome::err("advertised_roles must be an array.");
        };
        for role in arr {
            let ok = role.as_object().is_some_and(|m| {
                m.get("role_uri")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_role_uri)
                    && m.get("primary_agent_did")
                        .and_then(Value::as_str)
                        .is_some_and(is_valid_did)
                    && m.get("allowed_intents")
                        .and_then(Value::as_array)
                        .is_some_and(|a| {
                            a.iter()
                                .all(|v| v.as_str().and_then(IntentVerb::from_wire).is_some())
                        })
                    && m.get("allowed_namespaces")
                        .and_then(Value::as_array)
                        .is_some_and(|a| {
                            a.iter()
                                .all(|v| v.as_str().is_some_and(is_valid_state_pattern))
                        })
                    && m.get("accepted_schemas").is_none_or(|s| {
                        s.as_array().is_some_and(|a| {
                            a.iter()
                                .all(|v| v.as_str().is_some_and(is_valid_schema_uri))
                        })
                    })
            });
            if !ok {
                return VerificationOutcome::err("advertised_roles contains an invalid entry.");
            }
        }
    }

    if let Some(schemas) = obj.get("schemas") {
        let Some(arr) = schemas.as_array() else {
            return VerificationOutcome::err("schemas must be an array.");
        };
        for schema in arr {
            let ok = schema.as_object().is_some_and(|m| {
                m.get("schema_uri")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_schema_uri)
                    && m.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(is_non_empty_string)
                    && m.get("sha256")
                        .and_then(Value::as_str)
                        .is_some_and(is_lower_hex_64)
                    && m.get("declarative").is_some_and(Value::is_boolean)
            });
            if !ok {
                return VerificationOutcome::err("schemas contains an invalid entry.");
            }
        }
    }

    let Some((unsigned, sig)) = strip_field(document, "signature") else {
        return VerificationOutcome::err("Node identity signature verification failed.");
    };
    if !verify_canonical_payload(&unsigned, &sig, node_did) {
        return VerificationOutcome::err("Node identity signature verification failed.");
    }
    VerificationOutcome::ok()
}
