//! Full `121/121` normative wire conformance runner for `portus conformance`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use portus_protocol_core::canonical::{canonicalize_f64, canonicalize_json};
use portus_protocol_core::capability::{CapabilityVerificationOptions, verify_capability_token_detailed};
use portus_protocol_core::contracts::{ActorNode, ActorType, IntentPacket, IntentVerb, RoleContract};
use portus_protocol_core::did::{
    did_to_public_key, keypair_from_seed_hex, parse_signing_key_hex, public_key_hex_to_did,
};
use portus_protocol_core::signer::{
    IntroductionVerificationOptions, NodeIdentityVerificationOptions, verify_canonical_payload,
    verify_intent_packet_value, verify_introduction_token_value, verify_node_identity_value,
    verify_role_contract_value,
};
use portus_protocol_daemon::{
    PacketProcessingOptions, ResolveEscalationParams, StateDaemon, StateDaemonOptions,
};
use portus_protocol_policy::{PolicyEvaluationContext, evaluate_packet_against_role_policy};
use portus_protocol_storage::{ActorRepository, DatabaseManager, RoleRepository};
use serde_json::{Map, Value, json};

use crate::CliFailure;

struct KeyEntry {
    seed_hex: String,
    public_key_hex: String,
    did: String,
}

fn seed_actors(
    db: &DatabaseManager,
    role: &RoleContract,
    extra_dids: &[String],
) -> Result<(), String> {
    let actors = ActorRepository::new(db.clone());
    let mut dids = HashSet::new();
    dids.insert(role.primary_agent_did.clone());
    for h in &role.escalation_human_dids {
        dids.insert(h.clone());
    }
    for e in extra_dids {
        dids.insert(e.clone());
    }
    for did in dids {
        let pk = did_to_public_key(&did).map_err(|e| e.to_string())?;
        let display = did
            .chars()
            .rev()
            .take(8)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        actors
            .upsert_actor(&ActorNode {
                did: did.clone(),
                actor_type: if did == role.primary_agent_did {
                    ActorType::Agent
                } else {
                    ActorType::Human
                },
                display_name: display,
                public_key: hex::encode(pk.as_slice()),
                routing_endpoint: "local://conformance".to_owned(),
                is_local: true,
                active: true,
                created_at: "2026-10-18T09:00:00.000Z".to_owned(),
            })
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn create_state_daemon(role: &RoleContract) -> Result<StateDaemon, String> {
    let db = DatabaseManager::open_in_memory().map_err(|e| e.to_string())?;
    seed_actors(&db, role, &[])?;
    RoleRepository::new(db.clone())
        .upsert_role(role)
        .map_err(|e| e.to_string())?;
    Ok(StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: false,
            ..StateDaemonOptions::default()
        },
    ))
}

fn run_canonicalization_case(c: &Value) -> bool {
    let expect = c.get("expect").and_then(Value::as_object);
    let res = match c.get("input_special").and_then(Value::as_str) {
        Some("NaN") => canonicalize_f64(f64::NAN),
        Some("Infinity") => canonicalize_f64(f64::INFINITY),
        Some("-Infinity") => canonicalize_f64(f64::NEG_INFINITY),
        Some("negative_zero") => canonicalize_f64(-0.0),
        _ => c.get("input").map_or_else(
            || Err(portus_protocol_core::errors::CoreError::Canonicalization("missing".to_owned())),
            canonicalize_json,
        ),
    };
    match res {
        Ok(s) => {
            expect
                .and_then(|e| e.get("canonical"))
                .and_then(Value::as_str)
                == Some(s.as_str())
        }
        Err(e) => expect
            .and_then(|ex| ex.get("error_contains"))
            .and_then(Value::as_str)
            .is_some_and(|n| e.to_string().contains(n)),
    }
}

fn run_did_case(c: &Value) -> bool {
    let expect = c.get("expect").and_then(Value::as_object);
    if let Some(seed) = c.get("seed_hex").and_then(Value::as_str) {
        keypair_from_seed_hex(seed).is_ok_and(|kp| {
            expect.and_then(|e| e.get("did")).and_then(Value::as_str) == Some(kp.did.as_str())
        })
    } else if let Some(pk) = c.get("public_key_hex").and_then(Value::as_str) {
        public_key_hex_to_did(pk).is_ok_and(|did| {
            expect.and_then(|e| e.get("did")).and_then(Value::as_str) == Some(did.as_str())
        })
    } else if let Some(did) = c.get("did").and_then(Value::as_str) {
        match did_to_public_key(did) {
            Ok(pk) => {
                expect
                    .and_then(|e| e.get("public_key_hex"))
                    .and_then(Value::as_str)
                    == Some(hex::encode(pk.as_slice()).as_str())
            }
            Err(e) => expect
                .and_then(|ex| ex.get("error_contains"))
                .and_then(Value::as_str)
                .is_some_and(|n| e.to_string().contains(n)),
        }
    } else {
        false
    }
}

fn run_signature_case(c: &Value, keys: &BTreeMap<String, KeyEntry>) -> bool {
    let key_id = c.get("key_id").and_then(Value::as_str).unwrap_or("");
    let pk = keys.get(key_id).map_or("", |k| k.public_key_hex.as_str());
    let exp = c
        .get("expect")
        .and_then(|e| e.get("valid"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let body = c.get("body").unwrap_or(&Value::Null);
    let actual = match c.get("artifact").and_then(Value::as_str) {
        Some("canonical") => verify_canonical_payload(
            body,
            c.get("signature").and_then(Value::as_str).unwrap_or(""),
            pk,
        ),
        Some("intent_packet") => verify_intent_packet_value(body, Some(pk)),
        Some("role_contract") => verify_role_contract_value(body, pk),
        _ => false,
    };
    actual == exp
}

fn run_capability_case(c: &Value, keys: &BTreeMap<String, KeyEntry>) -> bool {
    let key_id = c.get("issuer_key").and_then(Value::as_str).unwrap_or("");
    let pk = keys.get(key_id).map_or("", |k| k.public_key_hex.as_str());
    let tok = c.get("token").and_then(Value::as_str).unwrap_or("");
    let expected = c.get("expected");
    let role = expected
        .and_then(|e| e.get("role_uri"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let state = expected
        .and_then(|e| e.get("state_uri"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let intent = expected
        .and_then(|e| e.get("intent"))
        .and_then(Value::as_str)
        .and_then(IntentVerb::from_wire)
        .unwrap_or(IntentVerb::Propose);
    let res = verify_capability_token_detailed(
        tok,
        role,
        state,
        intent,
        Some(pk),
        &CapabilityVerificationOptions {
            expected_subject_did: expected
                .and_then(|e| e.get("subject_did"))
                .and_then(Value::as_str),
            expected_audience_did: expected
                .and_then(|e| e.get("audience_did"))
                .and_then(Value::as_str),
            now_epoch_seconds: c.get("now_epoch_seconds").and_then(Value::as_i64),
        },
    );
    let exp_valid = c
        .get("expect")
        .and_then(|e| e.get("valid"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    res.valid == exp_valid
}

fn run_federation_case(c: &Value) -> bool {
    let outcome = if let Some(tok) = c.get("token") {
        verify_introduction_token_value(
            tok,
            &IntroductionVerificationOptions {
                pinned_root_did_or_key: c
                    .get("pinned_root_did_or_key")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                expected_audience_did: c.get("expected_audience_did").and_then(Value::as_str),
                now_epoch_seconds: c.get("now_epoch_seconds").and_then(Value::as_i64),
                parent_tokens: &[],
            },
        )
    } else if let Some(ni) = c.get("node_identity") {
        verify_node_identity_value(ni, &NodeIdentityVerificationOptions::default())
    } else {
        portus_protocol_core::signer::VerificationOutcome::err("missing")
    };
    let exp_valid = c
        .get("expect")
        .and_then(|e| e.get("valid"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    outcome.valid == exp_valid
}

fn run_policy_case(c: &Value) -> bool {
    let Ok(packet) = serde_json::from_value::<IntentPacket>(c.get("packet").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let Ok(role) = serde_json::from_value::<RoleContract>(c.get("role").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let context: PolicyEvaluationContext = c
        .get("context")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let Some(expect) = c.get("expect") else {
        return false;
    };

    let result = evaluate_packet_against_role_policy(&packet, &role, &context);
    if expect.get("within_bounds").and_then(Value::as_bool) != Some(result.within_bounds) {
        return false;
    }
    if expect
        .get("enforced_intent")
        .and_then(Value::as_str)
        .and_then(IntentVerb::from_wire)
        != Some(result.enforced_intent)
    {
        return false;
    }
    let Ok(exp_reasons) = serde_json::from_value::<Vec<String>>(
        expect.get("breach_reasons").cloned().unwrap_or(Value::Null),
    ) else {
        return false;
    };
    if result.breach_reasons != exp_reasons {
        return false;
    }
    if let Some(needle) = expect.get("a2h_headline_contains").and_then(Value::as_str) {
        let headline = result
            .a2h_presentation
            .as_ref()
            .map_or("", |p| p.headline.as_str());
        if !headline.contains(needle) {
            return false;
        }
    }
    true
}

fn run_state_case(c: &Value) -> bool {
    let Ok(role) = serde_json::from_value::<RoleContract>(c.get("role").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let Ok(packets) =
        serde_json::from_value::<Vec<IntentPacket>>(c.get("packets").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let Some(expect) = c.get("expect") else {
        return false;
    };
    let Ok(daemon) = create_state_daemon(&role) else {
        return false;
    };

    let mut errored = false;
    for (i, pkt) in packets.iter().enumerate() {
        let expected_step = expect
            .get("steps")
            .and_then(Value::as_array)
            .and_then(|s| s.get(i));
        match daemon.process_packet(pkt, &PacketProcessingOptions::default()) {
            Ok(res) => {
                if let Some(step) = expected_step {
                    if let Some(exp_st) = step.get("status").and_then(Value::as_str)
                        && res.state_object.status.as_str() != exp_st
                    {
                        return false;
                    }
                    if let Some(exp_v) = step.get("version").and_then(Value::as_u64)
                        && res.state_object.current_version != exp_v
                    {
                        return false;
                    }
                    if let Some(exp_mat) = step.get("materialized_state")
                        && &Value::Object(res.state_object.materialized_state.clone()) != exp_mat
                    {
                        return false;
                    }
                }
            }
            Err(err) => {
                errored = true;
                let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) else {
                    return false;
                };
                if err.code().as_str() != exp_code {
                    return false;
                }
                if let Some(exp_http) = expect.get("http_status").and_then(Value::as_u64)
                    && u64::from(err.http_status()) != exp_http
                {
                    return false;
                }
                break;
            }
        }
    }

    if !errored {
        if expect.get("error_code").and_then(Value::as_str).is_some() {
            return false;
        }
        if let Some(exp_final) = expect.get("final_status").and_then(Value::as_str) {
            let Some(first) = packets.first() else {
                return false;
            };
            let Ok(st) = daemon
                .ledger
                .get_state_object(&first.state_context.state_uri)
            else {
                return false;
            };
            if st.as_ref().map(|s| s.status.as_str()) != Some(exp_final) {
                return false;
            }
        }
    }
    true
}

fn run_auth_case(c: &Value, keys: &BTreeMap<String, KeyEntry>) -> bool {
    let Some(root) = keys.get("root") else {
        return false;
    };
    let Ok(role) = serde_json::from_value::<RoleContract>(c.get("role").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let Ok(packet) = serde_json::from_value::<IntentPacket>(c.get("packet").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let Some(expect) = c.get("expect") else {
        return false;
    };
    let trusted_bridge_dids: HashSet<String> = c
        .get("trusted_bridge_dids")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
        .unwrap_or_default();
    let trusted_peer_dids: HashSet<String> = c
        .get("trusted_peer_dids")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
        .unwrap_or_default();

    let Ok(db) = DatabaseManager::open_in_memory() else {
        return false;
    };
    if seed_actors(&db, &role, std::slice::from_ref(&packet.sender.actor_did)).is_err() {
        return false;
    }
    if RoleRepository::new(db.clone()).upsert_role(&role).is_err() {
        return false;
    }
    let daemon = StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: true,
            org_root_public_key: Some(root.public_key_hex.clone()),
            trusted_bridge_dids,
            trusted_peer_dids,
            ..StateDaemonOptions::default()
        },
    );

    match daemon.process_packet(&packet, &PacketProcessingOptions::default()) {
        Ok(res) => {
            if expect.get("error_code").and_then(Value::as_str).is_some() {
                return false;
            }
            if let Some(exp_st) = expect.get("status").and_then(Value::as_str)
                && res.state_object.status.as_str() != exp_st
            {
                return false;
            }
            if let Some(exp_int) = expect.get("enforced_intent").and_then(Value::as_str)
                && res.policy_result.enforced_intent.as_str() != exp_int
            {
                return false;
            }
            true
        }
        Err(err) => {
            let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) else {
                return false;
            };
            if err.code().as_str() != exp_code {
                return false;
            }
            if let Some(exp_http) = expect.get("http_status").and_then(Value::as_u64)
                && u64::from(err.http_status()) != exp_http
            {
                return false;
            }
            true
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_quorum_case(c: &Value, keys: &BTreeMap<String, KeyEntry>) -> bool {
    let Ok(role) = serde_json::from_value::<RoleContract>(c.get("role").cloned().unwrap_or(Value::Null))
    else {
        return false;
    };
    let Ok(esc_pkt) = serde_json::from_value::<IntentPacket>(
        c.get("escalation_packet").cloned().unwrap_or(Value::Null),
    ) else {
        return false;
    };
    let Some(actions) = c.get("actions").and_then(Value::as_array) else {
        return false;
    };
    let Ok(daemon) = create_state_daemon(&role) else {
        return false;
    };
    if daemon
        .process_packet(&esc_pkt, &PacketProcessingOptions::default())
        .is_err()
    {
        return false;
    }

    for action in actions {
        let Some(key) = action
            .get("key_id")
            .and_then(Value::as_str)
            .and_then(|k| keys.get(k))
        else {
            return false;
        };
        let Ok(signing_key) = parse_signing_key_hex(&key.seed_hex) else {
            return false;
        };
        let Some(action_id) = action.get("action_id").and_then(Value::as_str) else {
            return false;
        };
        let Some(now_iso) = action.get("now_iso").and_then(Value::as_str) else {
            return false;
        };
        let Some(expect) = action.get("expect") else {
            return false;
        };
        let payload_override: Option<Map<String, Value>> = action
            .get("payload_override")
            .and_then(Value::as_object)
            .cloned();

        let res = daemon.resolve_escalation(&ResolveEscalationParams {
            state_uri: esc_pkt.state_context.state_uri.clone(),
            human_did: key.did.clone(),
            human_private_key: Some(signing_key),
            resolution_envelope: None,
            relayer_did: None,
            relayer_private_key: None,
            action_id: action_id.to_owned(),
            resolves_to_intent: None,
            payload_override,
            patch_op: None,
            now_iso: Some(now_iso.to_owned()),
        });

        match res {
            Ok(out) => {
                if expect.get("error_code").and_then(Value::as_str).is_some() {
                    return false;
                }
                if let Some(exp_st) = expect.get("status").and_then(Value::as_str)
                    && out.state_object.status.as_str() != exp_st
                {
                    return false;
                }
                if let Some(exp_app) = expect.get("approvals_collected").and_then(Value::as_u64)
                    && out.approvals_collected.unwrap_or(0) as u64 != exp_app
                {
                    return false;
                }
                if let Some(exp_met) = expect.get("quorum_met").and_then(Value::as_bool)
                    && out.quorum_met.unwrap_or(false) != exp_met
                {
                    return false;
                }
            }
            Err(err) => {
                let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) else {
                    return false;
                };
                if err.code().as_str() != exp_code {
                    return false;
                }
                if let Some(exp_http) = expect.get("http_status").and_then(Value::as_u64)
                    && u64::from(err.http_status()) != exp_http
                {
                    return false;
                }
                if let Some(exp_final) = expect.get("final_status").and_then(Value::as_str) {
                    let Ok(st) = daemon
                        .ledger
                        .get_state_object(&esc_pkt.state_context.state_uri)
                    else {
                        return false;
                    };
                    if st.as_ref().map(|s| s.status.as_str()) != Some(exp_final) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Runs all normative wire conformance vector files in `dir` (`121/121` entries).
#[allow(clippy::too_many_lines)]
pub(crate) fn run_cli_conformance(dir: &Path) -> Result<Value, CliFailure> {
    let entries = fs::read_dir(dir)
        .map_err(|e| CliFailure::validation(format!("Cannot read vectors dir: {e}")))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();

    let mut keys: BTreeMap<String, KeyEntry> = BTreeMap::new();
    let mut files: Vec<Value> = Vec::new();
    let mut security_files: Vec<Value> = Vec::new();

    for p in paths {
        let raw = fs::read_to_string(&p)
            .map_err(|e| CliFailure::runtime(format!("Failed to read {}: {e}", p.display())))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| CliFailure::validation(format!("Invalid JSON in {}: {e}", p.display())))?;
        match val.get("kind").and_then(Value::as_str) {
            Some("keys") => {
                if let Some(obj) = val.get("keys").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let (Some(seed), Some(pk), Some(did)) = (
                            v.get("seed_hex").and_then(Value::as_str),
                            v.get("public_key_hex").and_then(Value::as_str),
                            v.get("did").and_then(Value::as_str),
                        ) {
                            keys.insert(
                                k.clone(),
                                KeyEntry {
                                    seed_hex: seed.to_owned(),
                                    public_key_hex: pk.to_owned(),
                                    did: did.to_owned(),
                                },
                            );
                        }
                    }
                }
            }
            Some("security") => security_files.push(val),
            _ => files.push(val),
        }
    }

    let mut passed = 0_usize;
    let mut failed = 0_usize;
    let mut skipped = 0_usize;
    let mut skipped_kinds: BTreeSet<String> = BTreeSet::new();
    let mut passed_vector_ids: HashSet<String> = HashSet::new();
    let mut failed_vector_ids: Vec<String> = Vec::new();

    for f in &files {
        let kind = f.get("kind").and_then(Value::as_str).unwrap_or("");
        let Some(cases) = f.get("cases").and_then(Value::as_array) else {
            continue;
        };
        for c in cases {
            let ok = match kind {
                "canonicalization" => run_canonicalization_case(c),
                "did" => run_did_case(c),
                "signature" => run_signature_case(c, &keys),
                "capability" => run_capability_case(c, &keys),
                "federation" => run_federation_case(c),
                "policy" => run_policy_case(c),
                "state" => run_state_case(c),
                "auth" => run_auth_case(c, &keys),
                "quorum" => run_quorum_case(c, &keys),
                other => {
                    skipped += 1;
                    if !other.is_empty() {
                        skipped_kinds.insert(other.to_owned());
                    }
                    continue;
                }
            };
            if ok {
                passed += 1;
                if let Some(id) = c.get("id").and_then(Value::as_str) {
                    passed_vector_ids.insert(id.to_owned());
                }
            } else {
                failed += 1;
                if let Some(id) = c.get("id").and_then(Value::as_str) {
                    failed_vector_ids.push(format!("{kind}:{id}"));
                }
            }
        }
    }

    // Verify `security.json` index entries against executed vector_ids
    for sf in &security_files {
        let Some(cases) = sf.get("cases").and_then(Value::as_array) else {
            continue;
        };
        for c in cases {
            let refs_ok = c
                .get("vector_ids")
                .and_then(Value::as_array)
                .is_none_or(|ids| {
                    ids.iter()
                        .filter_map(Value::as_str)
                        .all(|vid| passed_vector_ids.contains(vid))
                });
            if refs_ok {
                passed += 1;
            } else {
                failed += 1;
                if let Some(id) = c.get("id").and_then(Value::as_str) {
                    failed_vector_ids.push(format!("security:{id}"));
                }
            }
        }
    }

    if failed > 0 {
        return Err(CliFailure::protocol(format!(
            "Conformance failed: {passed} passed, {failed} failed, {skipped} skipped (failed: {}).",
            failed_vector_ids.join(", ")
        )));
    }
    Ok(json!({
        "ok": true,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "skipped_kinds": skipped_kinds,
    }))
}
