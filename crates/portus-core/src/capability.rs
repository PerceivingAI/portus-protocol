//! UCAN capability token issuance, bounded monotonic `prf` sub-delegation, and verification.

use std::collections::HashSet;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};

use crate::canonical::{canonicalize_json, decode_base64url_strict, encode_base64url};
use crate::contracts::{CapabilityAttenuation, CapabilityClaim, IntentVerb};
use crate::did::did_to_public_key;
use crate::errors::CoreError;
use crate::signer::{sign_canonical_payload, verify_canonical_payload};
use crate::validation::validate_capability_claim_value;

/// Maximum bounded UCAN `prf` sub-delegation depth.
pub const MAX_CAPABILITY_DELEGATION_DEPTH: usize = 4;

/// Options controlling UCAN capability verification.
#[derive(Debug, Default, Clone)]
pub struct CapabilityVerificationOptions<'a> {
    pub expected_subject_did: Option<&'a str>,
    pub expected_audience_did: Option<&'a str>,
    pub now_epoch_seconds: Option<i64>,
}

/// Detailed result of verifying a UCAN capability token and its bounded `prf` chain.
#[derive(Debug, Clone)]
pub struct CapabilityVerificationResult {
    pub valid: bool,
    pub reason: Option<String>,
    pub claim: Option<CapabilityClaim>,
    pub matched_attenuation: Option<CapabilityAttenuation>,
    pub chain_claims: Vec<CapabilityClaim>,
    pub chain_tokens: Vec<String>,
    pub delegation_depth: usize,
}

impl CapabilityVerificationResult {
    fn fail(reason: impl Into<String>) -> Self {
        Self {
            valid: false,
            reason: Some(reason.into()),
            claim: None,
            matched_attenuation: None,
            chain_claims: Vec::new(),
            chain_tokens: Vec::new(),
            delegation_depth: 0,
        }
    }
}

/// Parameters for attenuating and sub-delegating a parent UCAN capability token.
#[derive(Debug, Clone)]
pub struct DelegateCapabilityParams<'a> {
    pub parent_token: &'a str,
    pub delegator_key: &'a SigningKey,
    pub subject_did: &'a str,
    pub attenuations: Vec<CapabilityAttenuation>,
    pub ttl_seconds: Option<i64>,
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
    pub audience: Option<&'a str>,
    pub now_epoch_seconds: Option<i64>,
}

/// Linear-time, zero-regex `*` glob matcher for a single URI segment.
fn match_segment_glob(text: &str, pattern: &str) -> bool {
    let t = text.as_bytes();
    let p = pattern.as_bytes();
    let (mut ti, mut pi) = (0_usize, 0_usize);
    let mut star_pat_idx: Option<usize> = None;
    let mut star_text_idx = 0_usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pat_idx = Some(pi);
            pi += 1;
            star_text_idx = ti;
        } else if let Some(sp) = star_pat_idx {
            pi = sp + 1;
            star_text_idx += 1;
            ti = star_text_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Checks whether a concrete `state://` URI matches a capability resource pattern (`with`).
///
/// Uses a zero-regex, segment-aware glob matcher that enforces `/` segment boundaries while
/// supporting the 2-segment org-wide wildcard `state://<org>/*` over 2- or 3-segment URIs.
#[must_use]
pub fn matches_resource_pattern(state_uri: &str, pattern: &str) -> bool {
    if pattern == state_uri {
        return true;
    }
    if !pattern.contains('*') {
        return false;
    }
    let (Some(state_rest), Some(pattern_rest)) = (
        state_uri.strip_prefix("state://"),
        pattern.strip_prefix("state://"),
    ) else {
        return false;
    };
    let state_parts: Vec<&str> = state_rest.split('/').collect();
    let pattern_parts: Vec<&str> = pattern_rest.split('/').collect();

    if state_parts.iter().any(|s| s.is_empty()) || pattern_parts.iter().any(|s| s.is_empty()) {
        return false;
    }

    // 2-segment org-wide wildcard `state://<org>/*` covers 2- or 3-segment URIs in that org.
    if pattern_parts.len() == 2 && pattern_parts[1] == "*" {
        return (state_parts.len() == 2 || state_parts.len() == 3)
            && match_segment_glob(state_parts[0], pattern_parts[0]);
    }

    if state_parts.len() != pattern_parts.len() {
        return false;
    }
    state_parts
        .iter()
        .zip(pattern_parts.iter())
        .all(|(seg, pat)| match_segment_glob(seg, pat))
}

fn is_segment_subset(child_seg: &str, parent_seg: &str) -> bool {
    if parent_seg == "*" || child_seg == parent_seg {
        return true;
    }
    if child_seg == "*" || !parent_seg.contains('*') {
        return false;
    }
    if !child_seg.contains('*') {
        return match_segment_glob(child_seg, parent_seg);
    }
    let parent_parts: Vec<&str> = parent_seg.split('*').collect();
    let child_parts: Vec<&str> = child_seg.split('*').collect();
    if parent_parts.len() != 2 || child_parts.len() != 2 {
        return false;
    }
    child_parts[0].starts_with(parent_parts[0]) && child_parts[1].ends_with(parent_parts[1])
}

/// Returns true iff every concrete `state://` URI matched by `child_pattern` is also
/// matched by `parent_pattern` (monotonic namespace attenuation, including 2-segment org wildcard).
#[must_use]
pub fn is_resource_pattern_subset(child_pattern: &str, parent_pattern: &str) -> bool {
    if child_pattern == parent_pattern {
        return true;
    }
    let (Some(child_rest), Some(parent_rest)) = (
        child_pattern.strip_prefix("state://"),
        parent_pattern.strip_prefix("state://"),
    ) else {
        return false;
    };
    let child_parts: Vec<&str> = child_rest.split('/').collect();
    let parent_parts: Vec<&str> = parent_rest.split('/').collect();

    // 2-segment org-wide wildcard parent `state://<org>/*` covers 2- or 3-segment children in that org.
    if parent_parts.len() == 2 && parent_parts[1] == "*" {
        if child_parts.len() != 2 && child_parts.len() != 3 {
            return false;
        }
        return is_segment_subset(child_parts[0], parent_parts[0]);
    }

    if child_parts.len() != 3 || parent_parts.len() != 3 {
        return false;
    }
    is_segment_subset(child_parts[0], parent_parts[0])
        && is_segment_subset(child_parts[1], parent_parts[1])
        && is_segment_subset(child_parts[2], parent_parts[2])
}

fn are_bounds_attenuated(
    child_nb: Option<&Map<String, Value>>,
    parent_nb: Option<&Map<String, Value>>,
) -> bool {
    if let Some(cnb) = child_nb {
        for key in ["max_amount_usd", "max_shift_minutes"] {
            if let Some(val) = cnb.get(key)
                && !val.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
            {
                return false;
            }
        }
    }
    let Some(pnb) = parent_nb else {
        return true;
    };
    for (key, parent_val) in pnb {
        let Some(child_val) = child_nb.and_then(|c| c.get(key)) else {
            continue;
        };
        if let Some(pf) = parent_val.as_f64().filter(|f| f.is_finite()) {
            let Some(cf) = child_val.as_f64().filter(|f| f.is_finite()) else {
                return false;
            };
            if cf < 0.0 || cf > pf {
                return false;
            }
            continue;
        }
        // Non-numeric parent caveats cannot be mutated/overwritten by a delegated child.
        match (canonicalize_json(child_val), canonicalize_json(parent_val)) {
            (Ok(c), Ok(p)) if c == p => {}
            _ => return false,
        }
    }
    true
}

/// Intersects two narrow-bound maps by clamping all finite numeric keys with `min()`.
#[must_use]
pub fn intersect_narrow_bounds(
    a: Option<&Map<String, Value>>,
    b: Option<&Map<String, Value>>,
) -> Option<Map<String, Value>> {
    if a.is_none() && b.is_none() {
        return None;
    }
    let mut merged = Map::new();
    let mut all_keys: HashSet<&str> = HashSet::new();
    if let Some(ma) = a {
        for k in ma.keys() {
            all_keys.insert(k.as_str());
        }
    }
    if let Some(mb) = b {
        for k in mb.keys() {
            all_keys.insert(k.as_str());
        }
    }
    for key in all_keys {
        let va = a.and_then(|m| m.get(key));
        let vb = b.and_then(|m| m.get(key));
        match (va, vb) {
            (Some(x), Some(y)) => {
                if let (Some(fx), Some(fy)) = (
                    x.as_f64().filter(|f| f.is_finite()),
                    y.as_f64().filter(|f| f.is_finite()),
                ) {
                    if let Some(num) = Number::from_f64(fx.min(fy)) {
                        merged.insert(key.to_owned(), Value::Number(num));
                    }
                } else {
                    merged.insert(key.to_owned(), x.clone());
                }
            }
            (Some(x), None) => {
                merged.insert(key.to_owned(), x.clone());
            }
            (None, Some(y)) => {
                merged.insert(key.to_owned(), y.clone());
            }
            (None, None) => {}
        }
    }
    if merged.is_empty() {
        None
    } else {
        Some(merged)
    }
}

fn find_covering_parent_attenuation<'a>(
    child_att: &CapabilityAttenuation,
    parent_atts: &'a [CapabilityAttenuation],
) -> Option<&'a CapabilityAttenuation> {
    parent_atts.iter().find(|parent_att| {
        let resource_covered = is_resource_pattern_subset(&child_att.with, &parent_att.with);
        let intent_covered = parent_att.can == "*" || parent_att.can == child_att.can;
        let bounds_covered =
            are_bounds_attenuated(child_att.nb.as_ref(), parent_att.nb.as_ref());
        resource_covered && intent_covered && bounds_covered
    })
}

fn claim_fingerprint(claim_val: &Value) -> Result<String, CoreError> {
    let canon = canonicalize_json(claim_val)?;
    Ok(hex::encode(Sha256::digest(canon.as_bytes())))
}

/// Signs a `CapabilityClaim` with `issuer_key` and validates the resulting claim.
///
/// # Errors
/// Returns `CoreError` if signing or validation fails.
pub fn sign_capability_claim(
    claim: &CapabilityClaim,
    issuer_key: &SigningKey,
) -> Result<CapabilityClaim, CoreError> {
    let mut val = serde_json::to_value(claim).map_err(|e| CoreError::Capability(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("sig");
    }
    let sig = sign_canonical_payload(&val, issuer_key)?;
    let mut signed = claim.clone();
    signed.sig = sig;
    let signed_val =
        serde_json::to_value(&signed).map_err(|e| CoreError::Capability(e.to_string()))?;
    let check = validate_capability_claim_value(&signed_val);
    if !check.valid {
        return Err(CoreError::Capability(format!(
            "Cannot issue invalid CapabilityClaim: {}",
            check.summary()
        )));
    }
    Ok(signed)
}

/// Signs a `CapabilityClaim` and returns its compact base64url-encoded token.
///
/// # Errors
/// Returns `CoreError` if signing, validation, or canonicalization fails.
pub fn issue_capability_token(
    claim: &CapabilityClaim,
    issuer_key: &SigningKey,
) -> Result<String, CoreError> {
    let signed = sign_capability_claim(claim, issuer_key)?;
    let val = serde_json::to_value(&signed).map_err(|e| CoreError::Capability(e.to_string()))?;
    let canon = canonicalize_json(&val)?;
    Ok(encode_base64url(canon.as_bytes()))
}

/// Decodes a compact base64url capability token into a validated `CapabilityClaim` and raw `Value`.
///
/// # Errors
/// Returns `CoreError::Capability` if the token is malformed or fails `CapabilityClaim` validation.
pub fn decode_capability_token_with_value(
    token: &str,
) -> Result<(CapabilityClaim, Value), CoreError> {
    if token.trim().is_empty() {
        return Err(CoreError::Capability(
            "Capability token must be a non-empty base64url string.".to_owned(),
        ));
    }
    let bytes = decode_base64url_strict(token).map_err(|_| {
        CoreError::Capability("Malformed capability token: invalid base64url or JSON.".to_owned())
    })?;
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| {
        CoreError::Capability("Malformed capability token: invalid base64url or JSON.".to_owned())
    })?;
    let check = validate_capability_claim_value(&parsed);
    if !check.valid {
        return Err(CoreError::Capability(format!(
            "Invalid CapabilityClaim structure: {}",
            check.summary()
        )));
    }
    let claim: CapabilityClaim = serde_json::from_value(parsed.clone()).map_err(|e| {
        CoreError::Capability(format!("Invalid CapabilityClaim structure: {e}"))
    })?;
    Ok((claim, parsed))
}

/// Decodes a compact base64url capability token into a validated `CapabilityClaim`.
///
/// # Errors
/// Returns `CoreError::Capability` if decoding or validation fails.
pub fn decode_capability_token(token: &str) -> Result<CapabilityClaim, CoreError> {
    decode_capability_token_with_value(token).map(|(c, _)| c)
}

/// Attenuates and sub-delegates a parent capability token to a narrower sub-agent capability
/// carrying `prf: [parent_token]`.
///
/// # Errors
/// Returns `CoreError::Capability` if monotonic attenuation, TTL, audience, or key binding fails.
pub fn delegate_capability_token(params: &DelegateCapabilityParams<'_>) -> Result<String, CoreError> {
    let parent = decode_capability_token(params.parent_token)?;
    let now = params
        .now_epoch_seconds
        .unwrap_or_else(|| Utc::now().timestamp());

    if parent.exp <= now {
        return Err(CoreError::Capability(format!(
            "Cannot delegate expired parent capability (expired at {}, now {now}).",
            parent.exp
        )));
    }
    let desired_exp = params.exp.unwrap_or_else(|| {
        params
            .ttl_seconds
            .map_or(parent.exp, |ttl| parent.exp.min(now.saturating_add(ttl)))
    });
    if desired_exp > parent.exp {
        return Err(CoreError::Capability(format!(
            "Delegated capability exp ({desired_exp}) cannot exceed parent exp ({}).",
            parent.exp
        )));
    }
    if desired_exp <= now {
        return Err(CoreError::Capability(
            "Delegated capability exp must be in the future.".to_owned(),
        ));
    }

    let desired_nbf = params.nbf.or(parent.nbf);
    if let Some(pnbf) = parent.nbf
        && desired_nbf.is_none_or(|dnbf| dnbf < pnbf)
    {
        return Err(CoreError::Capability(format!(
            "Delegated capability nbf ({desired_nbf:?}) cannot precede parent nbf ({pnbf})."
        )));
    }

    let desired_audience = params.audience.unwrap_or(parent.aud.as_str()).to_owned();
    if parent.aud != "*" && desired_audience != parent.aud {
        return Err(CoreError::Capability(format!(
            "Delegated capability audience ({desired_audience}) must match parent audience ({}).",
            parent.aud
        )));
    }

    if params.attenuations.is_empty() {
        return Err(CoreError::Capability(
            "Delegated capability must include at least one attenuation.".to_owned(),
        ));
    }

    let mut normalized = Vec::with_capacity(params.attenuations.len());
    for child_att in &params.attenuations {
        let Some(covering) = find_covering_parent_attenuation(child_att, &parent.att) else {
            return Err(CoreError::Capability(format!(
                "Delegated attenuation ({} on {}) widens parent capability.",
                child_att.can, child_att.with
            )));
        };
        let nb = intersect_narrow_bounds(child_att.nb.as_ref(), covering.nb.as_ref());
        let mut att = child_att.clone();
        att.nb = nb;
        normalized.push(att);
    }

    let unsigned = CapabilityClaim {
        iss: parent.sub.clone(),
        sub: params.subject_did.to_owned(),
        aud: desired_audience,
        role_uri: parent.role_uri,
        att: normalized,
        exp: desired_exp,
        nbf: desired_nbf,
        prf: Some(vec![params.parent_token.to_owned()]),
        sig: String::new(),
    };
    let token = issue_capability_token(&unsigned, params.delegator_key)?;

    // Confirm delegator key actually matches parent.sub
    let (_, decoded_val) = decode_capability_token_with_value(&token)?;
    let mut unsigned_val = decoded_val.clone();
    let sig = unsigned_val
        .as_object_mut()
        .and_then(|m| m.remove("sig"))
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_default();
    if !verify_canonical_payload(&unsigned_val, &sig, &parent.sub) {
        return Err(CoreError::Capability(format!(
            "Delegator private key does not match parent capability subject '{}'.",
            parent.sub
        )));
    }
    Ok(token)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_capability_internal(
    token: &str,
    expected_role_uri: Option<&str>,
    expected_state_uri: Option<&str>,
    expected_intent: Option<IntentVerb>,
    root_issuer_public_key: Option<&str>,
    options: &CapabilityVerificationOptions<'_>,
    depth: usize,
    seen_hashes: &mut HashSet<String>,
) -> CapabilityVerificationResult {
    if depth > MAX_CAPABILITY_DELEGATION_DEPTH {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim.prf delegation depth exceeds maximum ({MAX_CAPABILITY_DELEGATION_DEPTH})."
        ));
    }

    let (claim, claim_val) = match decode_capability_token_with_value(token) {
        Ok(pair) => pair,
        Err(err) => return CapabilityVerificationResult::fail(err.to_string()),
    };

    let fp = match claim_fingerprint(&claim_val) {
        Ok(f) => f,
        Err(err) => return CapabilityVerificationResult::fail(err.to_string()),
    };
    if !seen_hashes.insert(fp) {
        return CapabilityVerificationResult::fail(
            "CapabilityClaim.prf delegation chain contains a cycle.",
        );
    }

    // 1. Expiration & not-before
    let now = options
        .now_epoch_seconds
        .unwrap_or_else(|| Utc::now().timestamp());
    if claim.exp <= now {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim expired at {} (now: {now}).",
            claim.exp
        ));
    }
    if let Some(nbf) = claim.nbf
        && nbf > now
    {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim is not valid before {nbf} (now: {now})."
        ));
    }

    // 2. Subject & audience bindings
    if let Some(exp_sub) = options.expected_subject_did
        && claim.sub != exp_sub
    {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim subject ({}) does not match sender ({exp_sub}).",
            claim.sub
        ));
    }
    if let Some(exp_aud) = options.expected_audience_did
        && claim.aud != "*"
        && claim.aud != exp_aud
    {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim audience ({}) does not match target ({exp_aud}).",
            claim.aud
        ));
    }

    // 3. Role URI match
    if let Some(exp_role) = expected_role_uri
        && claim.role_uri != exp_role
    {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim role_uri ({}) does not match expected role ({exp_role}).",
            claim.role_uri
        ));
    }

    // 4. Resource namespace & intent attenuation
    let matched_att = if let (Some(state_uri), Some(intent)) = (expected_state_uri, expected_intent)
    {
        let found = claim.att.iter().find(|att| {
            let res_match = matches_resource_pattern(state_uri, &att.with);
            let intent_match = att.can == "*" || att.can == intent.as_str();
            res_match && intent_match
        });
        let Some(m) = found else {
            return CapabilityVerificationResult::fail(format!(
                "CapabilityClaim attenuations do not authorize intent '{intent}' on '{state_uri}'."
            ));
        };
        m.clone()
    } else {
        let Some(first) = claim.att.first() else {
            return CapabilityVerificationResult::fail(
                "CapabilityClaim must contain at least one attenuation.",
            );
        };
        first.clone()
    };

    // Prepare unsigned body from raw Value to preserve exact wire fields
    let mut unsigned_val = claim_val;
    let sig = unsigned_val
        .as_object_mut()
        .and_then(|m| m.remove("sig"))
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_default();

    // 5A. Root-issued token (no prf)
    if claim.prf.is_none() {
        let resolved_issuer = root_issuer_public_key.unwrap_or(claim.iss.as_str());
        if let Some(root_pk) = root_issuer_public_key {
            if did_to_public_key(&claim.iss).is_err() {
                return CapabilityVerificationResult::fail(format!(
                    "Claim issuer ({}) is not a valid did:key.",
                    claim.iss
                ));
            }
            if !crate::did::key_matches_did(root_pk, &claim.iss) {
                return CapabilityVerificationResult::fail(format!(
                    "Claim issuer ({}) does not match expected issuer key ({root_pk}).",
                    claim.iss
                ));
            }
        }

        if !verify_canonical_payload(&unsigned_val, &sig, resolved_issuer) {
            return CapabilityVerificationResult::fail(
                "CapabilityClaim signature verification failed.",
            );
        }

        return CapabilityVerificationResult {
            valid: true,
            reason: None,
            claim: Some(claim.clone()),
            matched_attenuation: Some(matched_att),
            chain_claims: vec![claim],
            chain_tokens: vec![token.to_owned()],
            delegation_depth: 0,
        };
    }

    // 5B. Sub-delegated token (`prf` proof chain)
    let Some(prf) = claim.prf.as_ref().filter(|p| p.len() == 1) else {
        return CapabilityVerificationResult::fail(
            "CapabilityClaim.prf must contain exactly one parent capability token.",
        );
    };
    let parent_token = &prf[0];
    let parent_claim = match decode_capability_token(parent_token) {
        Ok(p) => p,
        Err(err) => {
            return CapabilityVerificationResult::fail(format!(
                "Invalid CapabilityClaim.prf parent token: {err}"
            ));
        }
    };

    if !verify_canonical_payload(&unsigned_val, &sig, &claim.iss) {
        return CapabilityVerificationResult::fail(
            "Delegated CapabilityClaim signature verification failed.",
        );
    }

    // Chain linkage & monotonic constraints
    if parent_claim.sub != claim.iss {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim.prf chain broken: child issuer ({}) does not match parent subject ({}).",
            claim.iss, parent_claim.sub
        ));
    }
    if claim.role_uri != parent_claim.role_uri {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim.prf role_uri ({}) does not match parent role ({}).",
            claim.role_uri, parent_claim.role_uri
        ));
    }
    if claim.exp > parent_claim.exp {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim.prf exp ({}) exceeds parent exp ({}).",
            claim.exp, parent_claim.exp
        ));
    }
    if let Some(pnbf) = parent_claim.nbf
        && claim.nbf.is_none_or(|cnbf| cnbf < pnbf)
    {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim.prf nbf ({:?}) precedes parent nbf ({pnbf}).",
            claim.nbf
        ));
    }
    if parent_claim.aud != "*" && claim.aud != parent_claim.aud {
        return CapabilityVerificationResult::fail(format!(
            "CapabilityClaim.prf audience ({}) widens parent audience ({}).",
            claim.aud, parent_claim.aud
        ));
    }

    for child_att in &claim.att {
        if find_covering_parent_attenuation(child_att, &parent_claim.att).is_none() {
            return CapabilityVerificationResult::fail(format!(
                "CapabilityClaim.prf attenuation ({} on {}) exceeds parent capability bounds.",
                child_att.can, child_att.with
            ));
        }
    }

    let parent_opts = CapabilityVerificationOptions {
        expected_subject_did: Some(claim.iss.as_str()),
        expected_audience_did: if claim.aud == "*" {
            options.expected_audience_did
        } else {
            Some(claim.aud.as_str())
        },
        now_epoch_seconds: Some(now),
    };
    let parent_res = verify_capability_internal(
        parent_token,
        expected_role_uri,
        expected_state_uri,
        expected_intent,
        root_issuer_public_key,
        &parent_opts,
        depth + 1,
        seen_hashes,
    );

    if !parent_res.valid {
        return CapabilityVerificationResult::fail(format!(
            "Parent capability in prf rejected: {}",
            parent_res
                .reason
                .unwrap_or_else(|| "invalid parent".to_owned())
        ));
    }

    let effective_nb = intersect_narrow_bounds(
        matched_att.nb.as_ref(),
        parent_res
            .matched_attenuation
            .as_ref()
            .and_then(|m| m.nb.as_ref()),
    );
    let mut effective_matched = matched_att;
    effective_matched.nb = effective_nb;

    let mut chain_claims = vec![claim.clone()];
    chain_claims.extend(parent_res.chain_claims);
    let mut chain_tokens = vec![token.to_owned()];
    chain_tokens.extend(parent_res.chain_tokens);

    CapabilityVerificationResult {
        valid: true,
        reason: None,
        claim: Some(claim),
        matched_attenuation: Some(effective_matched),
        chain_claims,
        chain_tokens,
        delegation_depth: parent_res.delegation_depth + 1,
    }
}

/// Verifies a compact base64url UCAN capability token (including bounded `prf` chains)
/// scoped to a role, state URI, and intent verb.
#[must_use]
pub fn verify_capability_token_detailed(
    token: &str,
    expected_role_uri: &str,
    expected_state_uri: &str,
    expected_intent: IntentVerb,
    issuer_public_key: Option<&str>,
    options: &CapabilityVerificationOptions<'_>,
) -> CapabilityVerificationResult {
    verify_capability_internal(
        token,
        Some(expected_role_uri),
        Some(expected_state_uri),
        Some(expected_intent),
        issuer_public_key,
        options,
        0,
        &mut HashSet::new(),
    )
}

/// Verifies a compact base64url UCAN capability token and its full bounded `prf` delegation chain
/// without scoping to a single state URI or intent verb (used for HTTP/WS bearer auth).
#[must_use]
pub fn verify_capability_token_chain(
    token: &str,
    issuer_public_key: &str,
    options: &CapabilityVerificationOptions<'_>,
) -> CapabilityVerificationResult {
    verify_capability_internal(
        token,
        None,
        None,
        None,
        Some(issuer_public_key),
        options,
        0,
        &mut HashSet::new(),
    )
}

/// Convenience boolean wrapper around `verify_capability_token_detailed`.
#[must_use]
pub fn verify_capability_token(
    token: &str,
    expected_role_uri: &str,
    expected_state_uri: &str,
    expected_intent: IntentVerb,
    issuer_public_key: Option<&str>,
    options: &CapabilityVerificationOptions<'_>,
) -> bool {
    verify_capability_token_detailed(
        token,
        expected_role_uri,
        expected_state_uri,
        expected_intent,
        issuer_public_key,
        options,
    )
    .valid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_resource_pattern_enforces_segment_boundaries_and_org_wildcard() {
        // Exact match and 3-segment globs
        assert!(matches_resource_pattern(
            "state://acme/finance/inv-123",
            "state://acme/finance/inv-123"
        ));
        assert!(matches_resource_pattern(
            "state://acme/finance/inv-123",
            "state://acme/finance/inv-*"
        ));
        assert!(matches_resource_pattern(
            "state://acme/finance/inv-123",
            "state://acme/finance/*"
        ));

        // 2-segment org-wide wildcard covers 2- and 3-segment URIs in that org
        assert!(matches_resource_pattern(
            "state://acme/finance/inv-123",
            "state://acme/*"
        ));
        assert!(matches_resource_pattern("state://acme/doc-1", "state://acme/*"));
        assert!(!matches_resource_pattern(
            "state://other/finance/inv-123",
            "state://acme/*"
        ));

        // Cross-segment over-matching MUST be rejected
        assert!(!matches_resource_pattern(
            "state://acme/inv-1/secret",
            "state://acme/inv-*"
        ));
        assert!(!matches_resource_pattern(
            "state://acme/finance/inv-1/extra",
            "state://acme/finance/*"
        ));
        assert!(!matches_resource_pattern(
            "state://acme/finance/inv-1/extra",
            "state://acme/*"
        ));
    }
}
