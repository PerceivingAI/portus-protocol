//! Normative Portus `v0.1.0` wire conformance vector runner and unit tests for `portus-protocol-core`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use portus_protocol_core::canonical::{canonicalize_f64, canonicalize_json, decode_base64url_strict};
use portus_protocol_core::capability::{
    CapabilityVerificationOptions, DelegateCapabilityParams, delegate_capability_token,
    is_resource_pattern_subset, issue_capability_token, verify_capability_token_chain,
    verify_capability_token_detailed,
};
use portus_protocol_core::cel::{
    MAX_CEL_DEPTH, MAX_CEL_LENGTH, evaluate_cel_expression, validate_cel_expression,
};
use portus_protocol_core::contracts::{
    CapabilityAttenuation, CapabilityClaim, IntentVerb, SCHEMA_DELIVERABLE_HANDOFF,
    SCHEMA_FINANCIAL_COMMITMENT, SCHEMA_SCHEDULE_SLOT, SCHEMA_TASK_NEGOTIATION,
};
use portus_protocol_core::did::{did_to_public_key, keypair_from_seed_hex, public_key_hex_to_did};
use portus_protocol_core::json_schema::{
    MAX_UNIQUE_ITEMS_LENGTH, validate_against_json_schema, validate_builtin_core_payload,
    validate_declarative_json_schema_definition,
};
use portus_protocol_core::signer::{
    IntroductionVerificationOptions, NodeIdentityVerificationOptions, verify_canonical_payload,
    verify_intent_packet_value, verify_introduction_token_value, verify_node_identity_value,
    verify_role_contract_value,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

#[derive(Debug, Deserialize)]
struct KeyFixture {
    #[allow(dead_code)]
    seed_hex: String,
    public_key_hex: String,
    #[allow(dead_code)]
    did: String,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("vectors")
}

struct LoadedVectors {
    keys: BTreeMap<String, KeyFixture>,
    files: Vec<(String, Value)>,
    all_case_ids: HashSet<String>,
}

fn load_vectors() -> LoadedVectors {
    let dir = vectors_dir();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("spec/vectors directory must exist")
        .map(|e| e.expect("read dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();

    let mut keys = BTreeMap::new();
    let mut files = Vec::new();
    let mut all_case_ids = HashSet::new();

    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let raw = fs::read_to_string(&path).expect("read vector file");
        let parsed: Value = serde_json::from_str(&raw).expect("parse vector json");
        let kind = parsed
            .get("kind")
            .and_then(Value::as_str)
            .expect("vector file must have string kind");
        if kind == "keys" {
            let keys_val = parsed.get("keys").expect("keys.json must have keys object");
            keys = serde_json::from_value(keys_val.clone()).expect("deserialize keys");
            continue;
        }
        let cases = parsed
            .get("cases")
            .and_then(Value::as_array)
            .expect("vector file must have cases array");
        for c in cases {
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .expect("case must have string id")
                .to_owned();
            assert!(
                all_case_ids.insert(id.clone()),
                "Duplicate vector id '{id}' in '{name}'"
            );
        }
        files.push((name, parsed));
    }

    LoadedVectors {
        keys,
        files,
        all_case_ids,
    }
}

fn run_canonical_case(c: &Value) -> Result<(), String> {
    let expect = c.get("expect").expect("expect object");
    let res = match c.get("input_special").and_then(Value::as_str) {
        Some("NaN") => canonicalize_f64(f64::NAN),
        Some("Infinity") => canonicalize_f64(f64::INFINITY),
        Some("-Infinity") => canonicalize_f64(f64::NEG_INFINITY),
        Some("negative_zero") => canonicalize_f64(-0.0),
        _ => canonicalize_json(c.get("input").expect("input")),
    };

    match res {
        Ok(actual) => {
            let Some(expected) = expect.get("canonical").and_then(Value::as_str) else {
                return Err(format!("expected an error, got canonical '{actual}'"));
            };
            if actual != expected {
                return Err(format!("canonical: expected '{expected}', got '{actual}'"));
            }
            Ok(())
        }
        Err(err) => {
            let msg = err.to_string();
            let Some(needle) = expect.get("error_contains").and_then(Value::as_str) else {
                return Err(format!("unexpected canonicalization error: {msg}"));
            };
            if msg.contains(needle) {
                Ok(())
            } else {
                Err(format!("error '{msg}' does not contain '{needle}'"))
            }
        }
    }
}

fn run_did_case(c: &Value) -> Result<(), String> {
    let expect = c.get("expect").expect("expect object");
    let run = || -> Result<(), String> {
        if let Some(seed_hex) = c.get("seed_hex").and_then(Value::as_str) {
            let kp = keypair_from_seed_hex(seed_hex).map_err(|e| e.to_string())?;
            if let Some(exp_did) = expect.get("did").and_then(Value::as_str)
                && kp.did != exp_did
            {
                return Err(format!("did: expected '{exp_did}', got '{}'", kp.did));
            }
            if let Some(exp_pk) = expect.get("public_key_hex").and_then(Value::as_str)
                && kp.public_key_hex != exp_pk
            {
                return Err(format!(
                    "public_key_hex: expected '{exp_pk}', got '{}'",
                    kp.public_key_hex
                ));
            }
            return Ok(());
        }
        if let Some(pk_hex) = c.get("public_key_hex").and_then(Value::as_str) {
            let did = public_key_hex_to_did(pk_hex).map_err(|e| e.to_string())?;
            if let Some(exp_did) = expect.get("did").and_then(Value::as_str)
                && did != exp_did
            {
                return Err(format!("did: expected '{exp_did}', got '{did}'"));
            }
            return Ok(());
        }
        if let Some(did) = c.get("did").and_then(Value::as_str) {
            let pk = did_to_public_key(did).map_err(|e| e.to_string())?;
            let pk_hex = hex::encode(pk.as_slice());
            if let Some(exp_pk) = expect.get("public_key_hex").and_then(Value::as_str)
                && pk_hex != exp_pk
            {
                return Err(format!(
                    "public_key_hex: expected '{exp_pk}', got '{pk_hex}'"
                ));
            }
            return Ok(());
        }
        Err("DID vector has no seed_hex, public_key_hex, or did".to_owned())
    };

    match run() {
        Ok(()) => {
            if let Some(needle) = expect.get("error_contains").and_then(Value::as_str) {
                return Err(format!("expected error containing '{needle}', got Ok"));
            }
            Ok(())
        }
        Err(msg) => {
            let Some(needle) = expect.get("error_contains").and_then(Value::as_str) else {
                return Err(format!("unexpected DID error: {msg}"));
            };
            if msg.contains(needle) {
                Ok(())
            } else {
                Err(format!("error '{msg}' does not contain '{needle}'"))
            }
        }
    }
}

fn run_signature_case(c: &Value, keys: &BTreeMap<String, KeyFixture>) -> Result<(), String> {
    let artifact = c
        .get("artifact")
        .and_then(Value::as_str)
        .ok_or("missing artifact")?;
    let key_id = c
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or("missing key_id")?;
    let key = keys
        .get(key_id)
        .ok_or_else(|| format!("unknown key fixture '{key_id}'"))?;
    let body = c.get("body").ok_or("missing body")?;
    let expected_valid = c
        .get("expect")
        .and_then(|e| e.get("valid"))
        .and_then(Value::as_bool)
        .ok_or("missing expect.valid")?;

    let actual = match artifact {
        "canonical" => {
            let sig = c.get("signature").and_then(Value::as_str).unwrap_or("");
            verify_canonical_payload(body, sig, &key.public_key_hex)
        }
        "intent_packet" => verify_intent_packet_value(body, Some(&key.public_key_hex)),
        "role_contract" => verify_role_contract_value(body, &key.public_key_hex),
        other => return Err(format!("unknown signature artifact '{other}'")),
    };

    if actual == expected_valid {
        Ok(())
    } else {
        Err(format!("expected valid={expected_valid}, got {actual}"))
    }
}

fn run_capability_case(c: &Value, keys: &BTreeMap<String, KeyFixture>) -> Result<(), String> {
    let token = c.get("token").and_then(Value::as_str).ok_or("missing token")?;
    let issuer_key = c
        .get("issuer_key")
        .and_then(Value::as_str)
        .ok_or("missing issuer_key")?;
    let issuer = keys
        .get(issuer_key)
        .ok_or_else(|| format!("unknown issuer key '{issuer_key}'"))?;
    let expected = c.get("expected").ok_or("missing expected")?;
    let role_uri = expected
        .get("role_uri")
        .and_then(Value::as_str)
        .ok_or("missing role_uri")?;
    let state_uri = expected
        .get("state_uri")
        .and_then(Value::as_str)
        .ok_or("missing state_uri")?;
    let intent_str = expected
        .get("intent")
        .and_then(Value::as_str)
        .ok_or("missing intent")?;
    let intent = IntentVerb::from_wire(intent_str)
        .ok_or_else(|| format!("invalid intent '{intent_str}'"))?;
    let opts = CapabilityVerificationOptions {
        expected_subject_did: expected.get("subject_did").and_then(Value::as_str),
        expected_audience_did: expected.get("audience_did").and_then(Value::as_str),
        now_epoch_seconds: c.get("now_epoch_seconds").and_then(Value::as_i64),
    };

    let result = verify_capability_token_detailed(
        token,
        role_uri,
        state_uri,
        intent,
        Some(&issuer.public_key_hex),
        &opts,
    );

    let expect = c.get("expect").ok_or("missing expect")?;
    let exp_valid = expect
        .get("valid")
        .and_then(Value::as_bool)
        .ok_or("missing expect.valid")?;

    if result.valid != exp_valid {
        return Err(format!(
            "expected valid={exp_valid}, got {} ({:?})",
            result.valid, result.reason
        ));
    }
    if let Some(needle) = expect.get("reason_contains").and_then(Value::as_str) {
        let reason = result.reason.as_deref().unwrap_or("");
        if !reason.contains(needle) {
            return Err(format!("reason '{reason}' does not contain '{needle}'"));
        }
    }
    Ok(())
}

fn run_federation_case(c: &Value) -> Result<(), String> {
    let outcome = if let Some(token) = c.get("token") {
        let opts = IntroductionVerificationOptions {
            pinned_root_did_or_key: c
                .get("pinned_root_did_or_key")
                .and_then(Value::as_str)
                .unwrap_or(""),
            expected_audience_did: c.get("expected_audience_did").and_then(Value::as_str),
            now_epoch_seconds: c.get("now_epoch_seconds").and_then(Value::as_i64),
            parent_tokens: &[],
        };
        verify_introduction_token_value(token, &opts)
    } else if let Some(node_identity) = c.get("node_identity") {
        verify_node_identity_value(node_identity, &NodeIdentityVerificationOptions::default())
    } else {
        return Err("federation case has no token or node_identity".to_owned());
    };

    let expect = c.get("expect").ok_or("missing expect")?;
    let exp_valid = expect
        .get("valid")
        .and_then(Value::as_bool)
        .ok_or("missing expect.valid")?;

    if outcome.valid != exp_valid {
        return Err(format!(
            "expected valid={exp_valid}, got {} ({:?})",
            outcome.valid, outcome.reason
        ));
    }
    if let Some(needle) = expect.get("reason_contains").and_then(Value::as_str) {
        let reason = outcome.reason.as_deref().unwrap_or("");
        if !reason.contains(needle) {
            return Err(format!("reason '{reason}' does not contain '{needle}'"));
        }
    }
    Ok(())
}

fn run_security_case(c: &Value, all_case_ids: &HashSet<String>) -> Result<(), String> {
    let vector_ids: Vec<&str> = c
        .get("vector_ids")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let tests: Vec<&str> = c
        .get("tests")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    if vector_ids.is_empty() && tests.is_empty() {
        return Err("security case must reference a vector or a test".to_owned());
    }
    let missing: Vec<&str> = vector_ids
        .into_iter()
        .filter(|id| !all_case_ids.contains(*id))
        .collect();
    if !missing.is_empty() {
        return Err(format!("missing referenced vectors: {}", missing.join(", ")));
    }
    Ok(())
}

#[test]
fn portus_core_wire_conformance_vectors() {
    let LoadedVectors {
        keys,
        files,
        all_case_ids,
    } = load_vectors();
    assert_eq!(
        all_case_ids.len(),
        121,
        "Expected 121 total normative wire conformance vectors in spec/vectors/"
    );

    let mut passed = 0_usize;
    let mut failures = Vec::new();

    for (name, vector) in &files {
        let kind = vector.get("kind").and_then(Value::as_str).unwrap();
        // Phase 2 (`policy`) and Phase 3 (`state`, `auth`, `quorum`) vectors are executed
        // in their respective crates; `portus-protocol-core` executes all 75 core wire vectors.
        if !matches!(
            kind,
            "canonicalization" | "did" | "signature" | "capability" | "federation" | "security"
        ) {
            continue;
        }
        let cases = vector.get("cases").and_then(Value::as_array).unwrap();
        for c in cases {
            let id = c.get("id").and_then(Value::as_str).unwrap();
            let res = match kind {
                "canonicalization" => run_canonical_case(c),
                "did" => run_did_case(c),
                "signature" => run_signature_case(c, &keys),
                "capability" => run_capability_case(c, &keys),
                "federation" => run_federation_case(c),
                "security" => run_security_case(c, &all_case_ids),
                _ => unreachable!(),
            };
            match res {
                Ok(()) => passed += 1,
                Err(msg) => failures.push(format!("[{name}::{id}] {msg}")),
            }
        }
    }

    assert!(
        failures.is_empty(),
        "Core conformance failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(passed, 75, "Expected all 75 portus-protocol-core vectors to pass");
}

#[test]
fn canonical_base64url_rejects_non_canonical_inputs() {
    assert!(decode_base64url_strict("AAAA").is_ok());
    assert!(decode_base64url_strict("AA==").is_err());
    assert!(decode_base64url_strict("AA+B").is_err());
    assert!(decode_base64url_strict("AA/B").is_err());
    assert!(decode_base64url_strict("AA B").is_err());
    // Non-zero trailing bits: 'AB' -> 0x00, 0x01 has trailing 4 bits non-zero
    assert!(decode_base64url_strict("AB").is_err());
}

#[test]
fn ucan_prf_delegation_bounds_and_depth_invariants() {
    let root = keypair_from_seed_hex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )
    .unwrap();
    let agent1 = keypair_from_seed_hex(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    )
    .unwrap();
    let agent2 = keypair_from_seed_hex(
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    )
    .unwrap();

    // 2-segment org-wildcard parent subset check
    assert!(is_resource_pattern_subset(
        "state://acme-studio/invoices/inv_1",
        "state://acme-studio/*"
    ));
    assert!(!is_resource_pattern_subset(
        "state://other-org/invoices/inv_1",
        "state://acme-studio/*"
    ));

    let mut parent_nb = Map::new();
    parent_nb.insert("max_amount_usd".to_owned(), json!(1000));
    parent_nb.insert("custom_limit".to_owned(), json!(50));
    parent_nb.insert("region".to_owned(), json!("US"));

    let parent_claim = CapabilityClaim {
        iss: root.did.clone(),
        sub: agent1.did.clone(),
        aud: "*".to_owned(),
        role_uri: "role://acme-studio/accounts-payable".to_owned(),
        att: vec![CapabilityAttenuation {
            with: "state://acme-studio/*".to_owned(),
            can: "*".to_owned(),
            nb: Some(parent_nb),
        }],
        exp: 2_000_000_000,
        nbf: Some(1_700_000_000),
        prf: None,
        sig: String::new(),
    };
    let parent_tok = issue_capability_token(&parent_claim, &root.signing_key()).unwrap();

    // Mutating non-numeric caveat MUST fail
    let mut bad_nb = Map::new();
    bad_nb.insert("region".to_owned(), json!("EU"));
    let bad_delegate = delegate_capability_token(&DelegateCapabilityParams {
        parent_token: &parent_tok,
        delegator_key: &agent1.signing_key(),
        subject_did: &agent2.did,
        attenuations: vec![CapabilityAttenuation {
            with: "state://acme-studio/invoices/*".to_owned(),
            can: "PROPOSE".to_owned(),
            nb: Some(bad_nb),
        }],
        ttl_seconds: Some(3600),
        exp: None,
        nbf: None,
        audience: None,
        now_epoch_seconds: Some(1_800_000_000),
    });
    assert!(bad_delegate.is_err());

    // Valid monotonic delegation clamps numeric bounds via min()
    let mut child_nb = Map::new();
    child_nb.insert("max_amount_usd".to_owned(), json!(250));
    child_nb.insert("custom_limit".to_owned(), json!(10));
    let child_tok = delegate_capability_token(&DelegateCapabilityParams {
        parent_token: &parent_tok,
        delegator_key: &agent1.signing_key(),
        subject_did: &agent2.did,
        attenuations: vec![CapabilityAttenuation {
            with: "state://acme-studio/invoices/*".to_owned(),
            can: "PROPOSE".to_owned(),
            nb: Some(child_nb),
        }],
        ttl_seconds: Some(3600),
        exp: None,
        nbf: None,
        audience: None,
        now_epoch_seconds: Some(1_800_000_000),
    })
    .unwrap();

    let opts = CapabilityVerificationOptions {
        expected_subject_did: Some(&agent2.did),
        expected_audience_did: None,
        now_epoch_seconds: Some(1_800_000_000),
    };
    let verified = verify_capability_token_detailed(
        &child_tok,
        "role://acme-studio/accounts-payable",
        "state://acme-studio/invoices/inv_42",
        IntentVerb::Propose,
        Some(&root.public_key_hex),
        &opts,
    );
    assert!(verified.valid, "Expected valid delegated token: {:?}", verified.reason);
    assert_eq!(verified.delegation_depth, 1);
    let nb = verified.matched_attenuation.unwrap().nb.unwrap();
    assert_eq!(nb.get("max_amount_usd").and_then(Value::as_f64), Some(250.0));
    assert_eq!(nb.get("custom_limit").and_then(Value::as_f64), Some(10.0));
    assert_eq!(nb.get("region").and_then(Value::as_str), Some("US"));

    // Bearer auth chain check works without scoping to a single state URI
    let bearer = verify_capability_token_chain(&child_tok, &root.public_key_hex, &opts);
    assert!(bearer.valid);
}

#[test]
fn json_schema_and_core_payloads_enforce_bounds() {
    // Rejects forbidden prototype keys and nested quantifiers
    let bad_schema = json!({
        "type": "object",
        "properties": {
            "__proto__": { "type": "string" },
            "evil": { "type": "string", "pattern": "(a+)+" }
        }
    });
    let check = validate_declarative_json_schema_definition(&bad_schema, "json_schema");
    assert!(!check.valid);
    assert!(check.errors.len() >= 2);

    // Enforces MAX_UNIQUE_ITEMS_LENGTH = 512
    let uniq_schema = json!({ "type": "array", "uniqueItems": true });
    let big_arr: Vec<Value> = (0..=MAX_UNIQUE_ITEMS_LENGTH).map(|i| json!(i)).collect();
    let res = validate_against_json_schema(&Value::Array(big_arr), &uniq_schema, "data");
    assert!(!res.valid);

    // Validates all 4 built-in core schemas
    assert!(
        validate_builtin_core_payload(
            SCHEMA_FINANCIAL_COMMITMENT,
            &json!({
                "currency": "USD",
                "amount_usd_equivalent": 420.5,
                "vendor_or_counterparty": "Acme Corp",
                "line_items": [{ "description": "Consulting", "amount": 420.5 }],
                "due_date": "2026-12-01T00:00:00Z"
            })
        )
        .unwrap()
        .valid
    );
    assert!(
        validate_builtin_core_payload(
            SCHEMA_SCHEDULE_SLOT,
            &json!({
                "event_title": "Design Sync",
                "proposed_start": "2026-12-01T10:00:00Z",
                "proposed_end": "2026-12-01T11:00:00Z",
                "shift_from_previous_minutes": 15,
                "participants_roles": ["role://acme/design"]
            })
        )
        .unwrap()
        .valid
    );
    assert!(
        validate_builtin_core_payload(
            SCHEMA_DELIVERABLE_HANDOFF,
            &json!({
                "milestone_id": "m1",
                "title": "Alpha",
                "artifact_uris": ["https://example.com/a.zip"],
                "acceptance_status": "PENDING"
            })
        )
        .unwrap()
        .valid
    );
    assert!(
        validate_builtin_core_payload(
            SCHEMA_TASK_NEGOTIATION,
            &json!({
                "task_id": "t1",
                "action": "run_audit",
                "summary": "Audit workspace",
                "status": "PROPOSED",
                "estimated_cost_usd": 12.5
            })
        )
        .unwrap()
        .valid
    );
}

#[test]
fn cel_enforces_sec_009_bounds_and_evaluates_deterministically() {
    let oversized = "a".repeat(MAX_CEL_LENGTH + 1);
    assert!(!validate_cel_expression(&oversized).valid);

    let too_deep = format!("{}true{}", "(".repeat(MAX_CEL_DEPTH + 2), ")".repeat(MAX_CEL_DEPTH + 2));
    assert!(!validate_cel_expression(&too_deep).valid);

    assert!(!validate_cel_expression("data.__proto__ == null").valid);
    assert!(!validate_cel_expression("eval('1+1')").valid);

    let mut ctx = Map::new();
    ctx.insert(
        "data".to_owned(),
        json!({
            "vendor": "Acme Studio",
            "amount": 500,
            "tags": ["approved", "q4"]
        }),
    );

    let ok = evaluate_cel_expression(
        "has(data.vendor) && data.vendor.startsWith('Acme') && data.amount <= 500 && 'approved' in data.tags && size(data.tags) == 2",
        &ctx,
    );
    assert!(ok.passed, "Expected CEL to pass: {:?}", ok.error);

    // Fail-closed on non-boolean result
    let non_bool = evaluate_cel_expression("data.amount + 1", &ctx);
    assert!(!non_bool.passed);
}
