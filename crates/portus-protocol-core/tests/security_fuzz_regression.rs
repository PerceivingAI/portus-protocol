//! Phase 6 Security & Bounded Fuzzing Regression Suite (`PORTUS-SEC-001..014`, `FINDING-01..06`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use portus_protocol_core::canonical::{canonicalize_json, decode_base64url_strict, encode_base64url};
use portus_protocol_core::capability::{
    CapabilityVerificationOptions, DelegateCapabilityParams, MAX_CAPABILITY_DELEGATION_DEPTH,
    delegate_capability_token, issue_capability_token, verify_capability_token_detailed,
};
use portus_protocol_core::cel::{
    MAX_CEL_DEPTH, MAX_CEL_LENGTH, MAX_CEL_STRING_RESULT_LENGTH, evaluate_cel_expression,
    validate_cel_expression,
};
use portus_protocol_core::contracts::{CapabilityAttenuation, CapabilityClaim, IntentVerb};
use portus_protocol_core::did::keypair_from_seed_hex;
use portus_protocol_core::json_schema::{
    MAX_JSON_SCHEMA_DEPTH, MAX_JSON_SCHEMA_PATTERN_LENGTH, MAX_JSON_SCHEMA_REGEX_INPUT_LENGTH,
    MAX_UNIQUE_ITEMS_LENGTH, is_safe_regex_pattern, validate_against_json_schema,
    validate_declarative_json_schema_definition,
};
use portus_protocol_core::validation::{
    is_valid_peer_endpoint_url, validate_intent_packet_value, validate_relay_enqueue_request_value,
    validate_relay_pull_request_value,
};
use serde_json::{Map, Value, json};

#[test]
fn fuzz_cel_parser_and_evaluator_never_panic_and_enforce_sec009() {
    let adversarial_inputs = vec![
        String::new(),
        "   ".to_owned(),
        "(".repeat(MAX_CEL_DEPTH + 10) + "true" + &")".repeat(MAX_CEL_DEPTH + 10),
        "a".repeat(MAX_CEL_LENGTH + 1),
        "data.__proto__ == 1".to_owned(),
        "data.constructor == 1".to_owned(),
        "data.prototype == 1".to_owned(),
        "\"unterminated".to_owned(),
        "'unterminated\\".to_owned(),
        "1 / 0 == 0".to_owned(),
        "1 % 0 == 0".to_owned(),
        "null.foo == 1".to_owned(),
        "[1, 2][99] == 1".to_owned(),
        "[1, 2][-1] == 1".to_owned(),
        "has(123)".to_owned(),
        "unknownFn(1)".to_owned(),
        "\"x\".evilMethod()".to_owned(),
        "!123".to_owned(),
        "-\"abc\"".to_owned(),
        "true && 123".to_owned(),
        "false || 123".to_owned(),
        "1 ? true : false".to_owned(),
    ];

    let mut ctx = Map::new();
    ctx.insert("big".to_owned(), Value::String("x".repeat(MAX_CEL_STRING_RESULT_LENGTH / 2 + 10)));
    ctx.insert("data".to_owned(), json!({ "a": 1 }));

    for expr in &adversarial_inputs {
        let outcome = evaluate_cel_expression(expr, &ctx);
        assert!(
            !outcome.passed,
            "Adversarial CEL expression unexpectedly passed: '{expr}'"
        );
    }

    // Normal multi-level grouped policies MUST succeed (FINDING-RS-04)
    let nested_ok = evaluate_cel_expression("((((((data.a == 1))))))", &ctx);
    assert!(nested_ok.passed, "6-level grouped CEL expression should pass: {:?}", nested_ok.error);

    // >32 nested parens and long left-associative chains MUST fail cleanly without stack overflow
    let too_deep = format!("{}true{}", "(".repeat(40), ")".repeat(40));
    assert!(portus_protocol_core::cel::parse_cel_expression(&too_deep).is_err());
    let long_add_chain = format!("({} == 0)", vec!["1"; 200].join("+"));
    assert!(portus_protocol_core::cel::parse_cel_expression(&long_add_chain).is_err());
    let long_member_chain = format!("data{}.x == 1", ".a".repeat(200));
    assert!(portus_protocol_core::cel::parse_cel_expression(&long_member_chain).is_err());

    // String concatenation overflow guard (`MAX_CEL_STRING_RESULT_LENGTH`)
    let concat_overflow = evaluate_cel_expression("(big + big) == ''", &ctx);
    assert!(!concat_overflow.passed);
    assert!(
        concat_overflow
            .error
            .as_deref()
            .is_some_and(|e| e.contains("exceeds maximum length"))
    );

    // Ensure valid nested expression within depth succeeds
    assert!(validate_cel_expression("((1 + 2) * 3) == 9").valid);
}

#[test]
fn fuzz_json_schema_validator_enforces_depth_redos_and_prototype_guards() {
    // 1. ReDoS pattern rejection
    assert!(!is_safe_regex_pattern("(a+)+"));
    assert!(!is_safe_regex_pattern("(a|ab)+"));
    assert!(!is_safe_regex_pattern(".*.*.*"));
    assert!(!is_safe_regex_pattern(r"(a)\1"));
    assert!(!is_safe_regex_pattern(&"a".repeat(MAX_JSON_SCHEMA_PATTERN_LENGTH + 1)));
    assert!(is_safe_regex_pattern("^[a-z0-9_-]{1,64}$"));

    // 2. Recursion depth cap on schema definition
    let mut nested_schema = json!({ "type": "string" });
    for _ in 0..=(MAX_JSON_SCHEMA_DEPTH + 2) {
        nested_schema = json!({
            "type": "object",
            "properties": { "next": nested_schema }
        });
    }
    assert!(!validate_declarative_json_schema_definition(&nested_schema, "root").valid);

    // 3. Oversized regex input rejection
    let re_schema = json!({ "type": "string", "pattern": "^a+$" });
    let huge = Value::String("a".repeat(MAX_JSON_SCHEMA_REGEX_INPUT_LENGTH + 1));
    assert!(!validate_against_json_schema(&huge, &re_schema, "val").valid);

    // 4. Prototype keys rejected in payload
    let obj_schema = json!({ "type": "object" });
    let bad_payload = json!({ "__proto__": {}, "constructor": 1, "prototype": true });
    let res = validate_against_json_schema(&bad_payload, &obj_schema, "payload");
    assert!(!res.valid);
    assert_eq!(res.errors.len(), 3);

    // 5. uniqueItems cap
    let uniq = json!({ "type": "array", "uniqueItems": true });
    let arr: Vec<Value> = (0..=MAX_UNIQUE_ITEMS_LENGTH).map(|i| json!(i)).collect();
    assert!(!validate_against_json_schema(&Value::Array(arr), &uniq, "arr").valid);
}

#[test]
fn fuzz_ucan_prf_max_depth_and_ssrf_and_wire_validators() {
    // 1. UCAN prf depth > MAX_CAPABILITY_DELEGATION_DEPTH (4) rejected
    let seeds = [
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    ];
    let kps: Vec<_> = seeds
        .iter()
        .map(|s| keypair_from_seed_hex(s).unwrap())
        .collect();

    let now = 1_800_000_000_i64;
    let mut tok = issue_capability_token(
        &CapabilityClaim {
            iss: kps[0].did.clone(),
            sub: kps[1].did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://acme/ap".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://acme/*".to_owned(),
                can: "*".to_owned(),
                nb: None,
            }],
            exp: now + 3600,
            nbf: Some(now - 60),
            prf: None,
            sig: String::new(),
        },
        &kps[0].signing_key(),
    )
    .unwrap();

    // Delegate 5 times (depth 5 > MAX_CAPABILITY_DELEGATION_DEPTH=4)
    for i in 1..=(MAX_CAPABILITY_DELEGATION_DEPTH + 1) {
        tok = delegate_capability_token(&DelegateCapabilityParams {
            parent_token: &tok,
            delegator_key: &kps[i].signing_key(),
            subject_did: &kps[i + 1].did,
            attenuations: vec![CapabilityAttenuation {
                with: "state://acme/invoices/*".to_owned(),
                can: "PROPOSE".to_owned(),
                nb: None,
            }],
            ttl_seconds: Some(1800),
            exp: None,
            nbf: None,
            audience: None,
            now_epoch_seconds: Some(now),
        })
        .unwrap();
    }

    let deep_res = verify_capability_token_detailed(
        &tok,
        "role://acme/ap",
        "state://acme/invoices/inv_1",
        IntentVerb::Propose,
        Some(&kps[0].public_key_hex),
        &CapabilityVerificationOptions {
            expected_subject_did: Some(&kps[MAX_CAPABILITY_DELEGATION_DEPTH + 2].did),
            expected_audience_did: None,
            now_epoch_seconds: Some(now),
        },
    );
    assert!(!deep_res.valid);
    assert!(
        deep_res
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("depth exceeds maximum"))
    );

    // 2. PORTUS-SEC-003 SSRF vectors
    for bad_url in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://user:pass@example.com",
        "https://example.com#fragment",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "http://[fe80::1]/",
        "http://[::ffff:a9fe:a9fe]/",
        "http://[::ffff:169.254.169.254]/",
    ] {
        assert!(!is_valid_peer_endpoint_url(bad_url), "SSRF URL should be blocked: {bad_url}");
    }

    // 3. Adversarial wire payloads never panic
    for junk in [json!(null), json!(42), json!([]), json!({}), json!({"packet_id": ""})] {
        assert!(!validate_intent_packet_value(&junk).valid);
        assert!(!validate_relay_enqueue_request_value(&junk).valid);
        assert!(!validate_relay_pull_request_value(&junk).valid);
    }

    // 4. Base64url round-trip & JCS determinism
    for len in 1..=64 {
        let bytes: Vec<u8> = (0..len).map(|i| u8::try_from((i * 37) % 256).unwrap()).collect();
        let enc = encode_base64url(&bytes);
        assert_eq!(decode_base64url_strict(&enc).unwrap(), bytes);
    }
    assert_eq!(canonicalize_json(&json!({"b": 1, "a": 2})).unwrap(), r#"{"a":2,"b":1}"#);
}
