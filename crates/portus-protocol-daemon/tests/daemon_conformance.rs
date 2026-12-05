//! Normative `state.json` (11), `auth.json` (8), and `quorum.json` (7) conformance runner
//! plus Phase 3 integration tests (encrypted keyring, PTO hot-swap, `ResolutionEnvelope`,
//! `prf` revocation/deactivation, `AdminAction` audit, and `mirrored_ledger` collision guard).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use portus_protocol_core::capability::{
    DelegateCapabilityParams, delegate_capability_token, issue_capability_token,
};
use portus_protocol_core::contracts::{
    ActorNode, ActorType, AdminAction, AdminActionKind, CapabilityAttenuation, CapabilityClaim,
    GatekeeperMetadata, IntentPacket, IntentVerb, PacketPayload, PacketSender, PacketTarget,
    PatchOperation, ResolutionEnvelope, ResolvesToIntent, RoleContract, RolePolicy,
    SCHEMA_FINANCIAL_COMMITMENT, StateContext,
};
use portus_protocol_core::did::{did_to_public_key, keypair_from_seed_hex, parse_signing_key_hex};
use portus_protocol_core::signer::{
    sign_admin_action, sign_canonical_payload, sign_intent_packet, sign_resolution_envelope,
    sign_role_contract,
};
use portus_protocol_daemon::{
    PacketProcessingOptions, ResolveEscalationParams, StateDaemon, StateDaemonOptions,
};
use portus_protocol_storage::{
    ActorRepository, DatabaseManager, FileKeyring, KeyKind, KeyRecord, MirroredStateRecord,
    RoleRepository, StateObjectStatus, StoredRevocation,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

#[derive(Debug, Deserialize)]
struct KeyFixture {
    seed_hex: String,
    public_key_hex: String,
    did: String,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("vectors")
}

fn load_keys() -> BTreeMap<String, KeyFixture> {
    let raw = fs::read_to_string(vectors_dir().join("keys.json")).expect("read keys.json");
    let parsed: Value = serde_json::from_str(&raw).expect("parse keys.json");
    serde_json::from_value(parsed.get("keys").unwrap().clone()).expect("keys map")
}

fn seed_actors(db: &DatabaseManager, role: &RoleContract, extra_dids: &[String]) {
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
        let pk = did_to_public_key(&did).expect("valid did:key");
        let display = did.chars().rev().take(8).collect::<String>().chars().rev().collect();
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
            .expect("upsert actor");
    }
}

fn create_state_daemon(role: &RoleContract) -> StateDaemon {
    let db = DatabaseManager::open_in_memory().expect("in-memory db");
    seed_actors(&db, role, &[]);
    RoleRepository::new(db.clone())
        .upsert_role(role)
        .expect("upsert role");
    StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: false,
            ..StateDaemonOptions::default()
        },
    )
}

#[test]
fn state_conformance_vectors_11_of_11() {
    let raw = fs::read_to_string(vectors_dir().join("state.json")).expect("read state.json");
    let parsed: Value = serde_json::from_str(&raw).expect("parse state.json");
    let cases = parsed.get("cases").and_then(Value::as_array).unwrap();
    assert_eq!(cases.len(), 11, "Expected 11 state vectors");

    let mut failures = Vec::new();
    for c in cases {
        let id = c.get("id").and_then(Value::as_str).unwrap();
        let role: RoleContract = serde_json::from_value(c.get("role").unwrap().clone()).unwrap();
        let packets: Vec<IntentPacket> =
            serde_json::from_value(c.get("packets").unwrap().clone()).unwrap();
        let expect = c.get("expect").unwrap();
        let daemon = create_state_daemon(&role);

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
                            failures.push(format!(
                                "[{id}] packet[{i}] status: expected {exp_st}, got {}",
                                res.state_object.status.as_str()
                            ));
                        }
                        if let Some(exp_v) = step.get("version").and_then(Value::as_u64)
                            && res.state_object.current_version != exp_v
                        {
                            failures.push(format!(
                                "[{id}] packet[{i}] version: expected {exp_v}, got {}",
                                res.state_object.current_version
                            ));
                        }
                        if let Some(exp_mat) = step.get("materialized_state") {
                            let actual_mat = Value::Object(res.state_object.materialized_state.clone());
                            if &actual_mat != exp_mat {
                                failures.push(format!(
                                    "[{id}] packet[{i}] materialized_state mismatch: expected {exp_mat}, got {actual_mat}"
                                ));
                            }
                        }
                    }
                }
                Err(err) => {
                    errored = true;
                    let code = err.code().as_str();
                    let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) else {
                        failures.push(format!("[{id}] packet[{i}] unexpected error {code}: {err}"));
                        break;
                    };
                    if code != exp_code {
                        failures.push(format!(
                            "[{id}] packet[{i}] error_code: expected {exp_code}, got {code} ({err})"
                        ));
                    }
                    if let Some(exp_http) = expect.get("http_status").and_then(Value::as_u64)
                        && u64::from(err.http_status()) != exp_http
                    {
                        failures.push(format!(
                            "[{id}] packet[{i}] http_status: expected {exp_http}, got {}",
                            err.http_status()
                        ));
                    }
                    break;
                }
            }
        }
        if !errored {
            if let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) {
                failures.push(format!("[{id}] expected error {exp_code}, but all packets succeeded"));
            }
            if let Some(exp_final) = expect.get("final_status").and_then(Value::as_str) {
                let st = daemon
                    .ledger
                    .get_state_object(&packets[0].state_context.state_uri)
                    .unwrap();
                let got = st.as_ref().map(|s| s.status.as_str());
                if got != Some(exp_final) {
                    failures.push(format!(
                        "[{id}] final_status: expected {exp_final}, got {got:?}"
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "State conformance failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn auth_conformance_vectors_8_of_8() {
    let keys = load_keys();
    let root = keys.get("root").expect("root key fixture");
    let raw = fs::read_to_string(vectors_dir().join("auth.json")).expect("read auth.json");
    let parsed: Value = serde_json::from_str(&raw).expect("parse auth.json");
    let cases = parsed.get("cases").and_then(Value::as_array).unwrap();
    assert_eq!(cases.len(), 8, "Expected 8 auth vectors");

    let mut failures = Vec::new();
    for c in cases {
        let id = c.get("id").and_then(Value::as_str).unwrap();
        let role: RoleContract = serde_json::from_value(c.get("role").unwrap().clone()).unwrap();
        let packet: IntentPacket =
            serde_json::from_value(c.get("packet").unwrap().clone()).unwrap();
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
        let expect = c.get("expect").unwrap();

        let db = DatabaseManager::open_in_memory().unwrap();
        seed_actors(&db, &role, std::slice::from_ref(&packet.sender.actor_did));
        RoleRepository::new(db.clone()).upsert_role(&role).unwrap();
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
                if let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) {
                    failures.push(format!("[{id}] expected error {exp_code}, got success"));
                    continue;
                }
                if let Some(exp_st) = expect.get("status").and_then(Value::as_str)
                    && res.state_object.status.as_str() != exp_st
                {
                    failures.push(format!(
                        "[{id}] status: expected {exp_st}, got {}",
                        res.state_object.status.as_str()
                    ));
                }
                if let Some(exp_int) = expect.get("enforced_intent").and_then(Value::as_str)
                    && res.policy_result.enforced_intent.as_str() != exp_int
                {
                    failures.push(format!(
                        "[{id}] enforced_intent: expected {exp_int}, got {}",
                        res.policy_result.enforced_intent.as_str()
                    ));
                }
            }
            Err(err) => {
                let code = err.code().as_str();
                let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) else {
                    failures.push(format!("[{id}] unexpected error {code}: {err}"));
                    continue;
                };
                if code != exp_code {
                    failures.push(format!(
                        "[{id}] error_code: expected {exp_code}, got {code} ({err})"
                    ));
                }
                if let Some(exp_http) = expect.get("http_status").and_then(Value::as_u64)
                    && u64::from(err.http_status()) != exp_http
                {
                    failures.push(format!(
                        "[{id}] http_status: expected {exp_http}, got {}",
                        err.http_status()
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "Auth conformance failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn quorum_conformance_vectors_7_of_7() {
    let keys = load_keys();
    let raw = fs::read_to_string(vectors_dir().join("quorum.json")).expect("read quorum.json");
    let parsed: Value = serde_json::from_str(&raw).expect("parse quorum.json");
    let cases = parsed.get("cases").and_then(Value::as_array).unwrap();
    assert_eq!(cases.len(), 7, "Expected 7 quorum vectors");

    let mut failures = Vec::new();
    for c in cases {
        let id = c.get("id").and_then(Value::as_str).unwrap();
        let role: RoleContract = serde_json::from_value(c.get("role").unwrap().clone()).unwrap();
        let esc_pkt: IntentPacket =
            serde_json::from_value(c.get("escalation_packet").unwrap().clone()).unwrap();
        let actions = c.get("actions").and_then(Value::as_array).unwrap();
        let daemon = create_state_daemon(&role);
        daemon
            .process_packet(&esc_pkt, &PacketProcessingOptions::default())
            .expect("escalation packet accepted");

        for (i, action) in actions.iter().enumerate() {
            let key_id = action.get("key_id").and_then(Value::as_str).unwrap();
            let key = keys.get(key_id).expect("key fixture");
            let signing_key = parse_signing_key_hex(&key.seed_hex).unwrap();
            let action_id = action.get("action_id").and_then(Value::as_str).unwrap();
            let now_iso = action.get("now_iso").and_then(Value::as_str).unwrap();
            let payload_override: Option<Map<String, Value>> = action
                .get("payload_override")
                .and_then(Value::as_object)
                .cloned();
            let expect = action.get("expect").unwrap();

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
                    if let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) {
                        failures.push(format!(
                            "[{id}] action[{i}] expected error {exp_code}, got success"
                        ));
                        continue;
                    }
                    if let Some(exp_st) = expect.get("status").and_then(Value::as_str)
                        && out.state_object.status.as_str() != exp_st
                    {
                        failures.push(format!(
                            "[{id}] action[{i}] status: expected {exp_st}, got {}",
                            out.state_object.status.as_str()
                        ));
                    }
                    if let Some(exp_app) = expect.get("approvals_collected").and_then(Value::as_u64)
                        && out.approvals_collected.unwrap_or(0) as u64 != exp_app
                    {
                        failures.push(format!(
                            "[{id}] action[{i}] approvals_collected: expected {exp_app}, got {:?}",
                            out.approvals_collected
                        ));
                    }
                    if let Some(exp_met) = expect.get("quorum_met").and_then(Value::as_bool)
                        && out.quorum_met.unwrap_or(false) != exp_met
                    {
                        failures.push(format!(
                            "[{id}] action[{i}] quorum_met: expected {exp_met}, got {:?}",
                            out.quorum_met
                        ));
                    }
                }
                Err(err) => {
                    let code = err.code().as_str();
                    let Some(exp_code) = expect.get("error_code").and_then(Value::as_str) else {
                        failures.push(format!("[{id}] action[{i}] unexpected error {code}: {err}"));
                        continue;
                    };
                    if code != exp_code {
                        failures.push(format!(
                            "[{id}] action[{i}] error_code: expected {exp_code}, got {code} ({err})"
                        ));
                    }
                    if let Some(exp_http) = expect.get("http_status").and_then(Value::as_u64)
                        && u64::from(err.http_status()) != exp_http
                    {
                        failures.push(format!(
                            "[{id}] action[{i}] http_status: expected {exp_http}, got {}",
                            err.http_status()
                        ));
                    }
                    if let Some(exp_final) = expect.get("final_status").and_then(Value::as_str) {
                        let st = daemon
                            .ledger
                            .get_state_object(&esc_pkt.state_context.state_uri)
                            .unwrap();
                        if st.as_ref().map(|s| s.status.as_str()) != Some(exp_final) {
                            failures.push(format!(
                                "[{id}] action[{i}] final_status: expected {exp_final}, got {:?}",
                                st.map(|s| s.status)
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "Quorum conformance failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn encrypted_keyring_pto_hotswap_envelope_relay_and_prf_revocation() {
    // 1. Encrypted FileKeyring round-trip & wrong-passphrase rejection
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
    let human1 = keypair_from_seed_hex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    )
    .unwrap();
    let human2 = keypair_from_seed_hex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    )
    .unwrap();

    let tmp_kr = std::env::temp_dir().join(format!("portus_test_kr_{}.json", uuid::Uuid::new_v4()));
    let kr = FileKeyring::create(
        &tmp_kr,
        "correct-horse-battery-staple",
        vec![KeyRecord {
            key_id: "root".to_owned(),
            kind: KeyKind::Root,
            did: root.did.clone(),
            public_key_hex: root.public_key_hex.clone(),
            private_key_hex: root.private_key_hex(),
            created_at: "2026-10-18T09:00:00Z".to_owned(),
            rotated_from: None,
        }],
    )
    .expect("create encrypted keyring");
    assert!(FileKeyring::load(&tmp_kr, "wrong-pass").is_err());
    let loaded = FileKeyring::load(&tmp_kr, "correct-horse-battery-staple").expect("load keyring");
    assert_eq!(loaded.fingerprint(), kr.fingerprint());
    let _ = fs::remove_file(&tmp_kr);

    // 2. Setup daemon with signed role & actors
    let db = DatabaseManager::open_in_memory().unwrap();
    let daemon = StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: true,
            org_root_public_key: Some(root.public_key_hex.clone()),
            org_root_private_key: Some(root.signing_key()),
            ..StateDaemonOptions::default()
        },
    );
    for (kp, ty, name) in [
        (&agent1, ActorType::Agent, "Primary Agent"),
        (&agent2, ActorType::Agent, "Sub Agent"),
        (&human1, ActorType::Human, "Alice"),
        (&human2, ActorType::Human, "Bob"),
    ] {
        daemon
            .actors
            .upsert_actor(&ActorNode {
                did: kp.did.clone(),
                actor_type: ty,
                display_name: name.to_owned(),
                public_key: kp.public_key_hex.clone(),
                routing_endpoint: "local://test".to_owned(),
                is_local: true,
                active: true,
                created_at: "2026-10-18T09:00:00Z".to_owned(),
            })
            .unwrap();
    }

    let role = sign_role_contract(
        &RoleContract {
            role_uri: "role://acme-studio/accounts-payable".to_owned(),
            org_namespace: "org://acme-studio".to_owned(),
            primary_agent_did: agent1.did.clone(),
            escalation_human_dids: vec![human1.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec!["state://acme-studio/invoices/*".to_owned()],
                allowed_intents: vec![IntentVerb::Propose, IntentVerb::Commit, IntentVerb::Query],
                max_autonomous_spend_usd: Some(500.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: true,
                custom_cel_expression: None,
                escalation_ttl: None,
                escalation_ttl_seconds: None,
                intermediary_agent_did: None,
                advertise: Some(false),
            },
            updated_at: "2026-10-18T09:00:00Z".to_owned(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    daemon.roles.upsert_role(&role).unwrap();

    // 3. Issue parent capability to agent1, delegate to agent2, verify bearer & deactivated delegator rejection
    let now_epoch = Utc::now().timestamp();
    let parent_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent1.did.clone(),
            aud: "*".to_owned(),
            role_uri: role.role_uri.clone(),
            att: vec![CapabilityAttenuation {
                with: "state://acme-studio/invoices/*".to_owned(),
                can: "*".to_owned(),
                nb: None,
            }],
            exp: now_epoch + 3600,
            nbf: Some(now_epoch - 60),
            prf: None,
            sig: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();

    let sub_tok = delegate_capability_token(&DelegateCapabilityParams {
        parent_token: &parent_tok,
        delegator_key: &agent1.signing_key(),
        subject_did: &agent2.did,
        attenuations: vec![CapabilityAttenuation {
            with: "state://acme-studio/invoices/*".to_owned(),
            can: "PROPOSE".to_owned(),
            nb: None,
        }],
        ttl_seconds: Some(1800),
        exp: None,
        nbf: None,
        audience: None,
        now_epoch_seconds: Some(now_epoch),
    })
    .unwrap();

    assert!(daemon.verify_bearer_capability(&sub_tok, None).valid);

    // Deactivating intermediate delegator agent1 rejects sub_tok
    daemon.actors.set_actor_active(&agent1.did, false).unwrap();
    assert!(!daemon.verify_bearer_capability(&sub_tok, None).valid);
    daemon.actors.set_actor_active(&agent1.did, true).unwrap();
    assert!(daemon.verify_bearer_capability(&sub_tok, None).valid);

    // 4. Escalate a $900 invoice, PTO hot-swap human1 -> human2, then resolve via zero-custody ResolutionEnvelope
    let now_iso = Utc::now().to_rfc3339();
    let esc_pkt = sign_intent_packet(
        &IntentPacket {
            packet_id: "pkt_esc_900".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso.clone(),
            sender: PacketSender {
                actor_did: agent2.did.clone(),
                on_behalf_of_role: role.role_uri.clone(),
                capability_token: sub_tok.clone(),
            },
            target: PacketTarget {
                role_uri: Some(role.role_uri.clone()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: "state://acme-studio/invoices/inv_900".to_owned(),
                parent_packet_id: None,
                state_version: 1,
                hop_count: 1,
            },
            intent: IntentVerb::Propose,
            resolves_to_intent: None,
            payload: PacketPayload {
                schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                patch_op: PatchOperation::Replace,
                data: json!({
                    "currency": "USD",
                    "amount_usd_equivalent": 900,
                    "vendor_or_counterparty": "DesignCo",
                    "line_items": [{ "description": "Branding", "amount": 900 }],
                    "due_date": "2026-12-15T00:00:00Z"
                })
                .as_object()
                .unwrap()
                .clone(),
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: true,
                breach_reasons: None,
                trust_proof: None,
            },
            a2h_presentation: None,
            signature: String::new(),
        },
        &agent2.signing_key(),
    )
    .unwrap();

    let esc_res = daemon
        .process_packet(&esc_pkt, &PacketProcessingOptions::default())
        .unwrap();
    assert_eq!(esc_res.state_object.status, StateObjectStatus::Escalated);

    // PTO hot-swap to human2 (Bob)
    daemon
        .hot_swap_role_humans(&role.role_uri, vec![human2.did.clone()], Some(1), Some(&now_iso))
        .unwrap();

    let env = sign_resolution_envelope(
        &ResolutionEnvelope {
            state_uri: "state://acme-studio/invoices/inv_900".to_owned(),
            human_did: human2.did.clone(),
            action_id: "APPROVE_ONCE".to_owned(),
            resolves_to_intent: Some(ResolvesToIntent::Commit),
            payload_override: None,
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &human2.signing_key(),
    )
    .unwrap();

    let resolved = daemon
        .resolve_escalation(&ResolveEscalationParams {
            state_uri: "state://acme-studio/invoices/inv_900".to_owned(),
            human_did: human2.did.clone(),
            human_private_key: None,
            resolution_envelope: Some(env.clone()),
            relayer_did: None,
            relayer_private_key: None,
            action_id: "APPROVE_ONCE".to_owned(),
            resolves_to_intent: Some(ResolvesToIntent::Commit),
            payload_override: None,
            patch_op: None,
            now_iso: Some(now_iso.clone()),
        })
        .unwrap();
    assert_eq!(resolved.state_object.status, StateObjectStatus::Committed);

    // 5. Revoke agent1 via signed revocation -> sub_tok bearer auth is immediately rejected
    let rev_body = json!({
        "type": "REVOCATION",
        "subject_did": agent1.did,
        "scope": "ALL",
        "scope_ref": null,
        "effective_at": "2026-01-01T00:00:00Z",
        "reason": "key compromise"
    });
    let rev_sig = sign_canonical_payload(&rev_body, &root.signing_key()).unwrap();
    daemon
        .identity
        .record_revocation(&StoredRevocation {
            subject_did: agent1.did.clone(),
            scope: "ALL".to_owned(),
            scope_ref: None,
            effective_at: "2026-01-01T00:00:00Z".to_owned(),
            reason: "key compromise".to_owned(),
            signature: rev_sig,
        })
        .unwrap();
    assert!(!daemon.verify_bearer_capability(&sub_tok, Some(&now_iso)).valid);

    // 6. Signed AdminAction audit + replay protection
    let admin_action = sign_admin_action(
        &AdminAction {
            actor_did: human2.did.clone(),
            action: AdminActionKind::RoleUpdate,
            target: role.role_uri.clone(),
            payload: json!({ "note": "PTO rotation" }).as_object().unwrap().clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &human2.signing_key(),
    )
    .unwrap();
    daemon
        .verify_and_record_admin_action(&admin_action, "req-1", Some(&now_iso))
        .unwrap();
    let replay_err = daemon
        .verify_and_record_admin_action(&admin_action, "req-2", Some(&now_iso))
        .unwrap_err();
    assert_eq!(replay_err.code().as_str(), "PORTUS-E-REPLAY");
    let audits = daemon.admin_audit.list_audit(10).unwrap();
    assert_eq!(audits.len(), 2);
    assert!(audits.iter().any(|a| a.result == "ALLOWED"));
    assert!(audits.iter().any(|a| a.result == "DENIED"));

    // 7. Cross-state packet_id collision guard on mirrored_ledger
    let mirror1 = MirroredStateRecord {
        state_uri: "state://peer-org/invoices/m1".to_owned(),
        org_namespace: "org://peer-org".to_owned(),
        schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
        owner_role_uri: "role://peer-org/ap".to_owned(),
        peer_did: agent1.did.clone(),
        current_version: 1,
        status: StateObjectStatus::Committed,
        materialized_state: Map::new(),
        last_packet_id: esc_pkt.packet_id.clone(),
        state_digest: "deadbeef".to_owned(),
        mirrored_at: now_iso.clone(),
    };
    daemon
        .ledger
        .upsert_mirrored_state_and_ledger(&mirror1, std::slice::from_ref(&esc_pkt))
        .unwrap();
    let mut mirror2 = mirror1;
    mirror2.state_uri = "state://peer-org/invoices/m2".to_owned();
    assert!(
        daemon
            .ledger
            .upsert_mirrored_state_and_ledger(&mirror2, std::slice::from_ref(&esc_pkt))
            .is_err()
    );
}

#[test]
fn rotated_key_grace_window_fails_closed_by_default_and_honors_opt_in() {
    let db = DatabaseManager::open_in_memory().unwrap();
    let root = portus_protocol_core::did::generate_keypair();
    let old_key = portus_protocol_core::did::generate_keypair();
    let new_key = portus_protocol_core::did::generate_keypair();
    let human = portus_protocol_core::did::generate_keypair();

    let daemon_default = StateDaemon::new(
        db.clone(),
        StateDaemonOptions {
            enforce_signatures: true,
            org_root_public_key: Some(root.public_key_hex.clone()),
            org_root_private_key: Some(root.signing_key()),
            ..StateDaemonOptions::default()
        },
    );

    // Register actor with `old_key.did` whose active public key was rotated to `new_key.public_key_hex`,
    // and record `old_key` in `key_history` with `valid_to = 2026-11-30T12:00:00Z`.
    daemon_default
        .actors
        .upsert_actor(&ActorNode {
            did: old_key.did.clone(),
            actor_type: ActorType::Agent,
            display_name: "Rotated Agent".to_owned(),
            public_key: new_key.public_key_hex.clone(),
            routing_endpoint: "local://agent".to_owned(),
            is_local: true,
            active: true,
            created_at: "2026-11-30T08:00:00Z".to_owned(),
        })
        .unwrap();
    daemon_default
        .actors
        .upsert_actor(&ActorNode {
            did: human.did.clone(),
            actor_type: ActorType::Human,
            display_name: "Owner".to_owned(),
            public_key: human.public_key_hex.clone(),
            routing_endpoint: "local://human".to_owned(),
            is_local: true,
            active: true,
            created_at: "2026-11-30T08:00:00Z".to_owned(),
        })
        .unwrap();
    daemon_default
        .identity
        .record_key_history(&portus_protocol_storage::KeyHistoryRecord {
            key_id: "agent_old".to_owned(),
            did: old_key.did.clone(),
            kind: KeyKind::Agent,
            public_key_hex: old_key.public_key_hex.clone(),
            valid_from: "2026-11-30T08:00:00Z".to_owned(),
            valid_to: Some("2026-11-30T12:00:00Z".to_owned()),
            rotation_signature: None,
        })
        .unwrap();

    let role = sign_role_contract(
        &RoleContract {
            role_uri: "role://acme/ops".to_owned(),
            org_namespace: "org://acme".to_owned(),
            primary_agent_did: old_key.did.clone(),
            escalation_human_dids: vec![human.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec!["state://acme/ops/*".to_owned()],
                allowed_intents: vec![IntentVerb::Propose, IntentVerb::Commit],
                max_autonomous_spend_usd: Some(500.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(4),
                require_human_on_external_commit: false,
                custom_cel_expression: None,
                escalation_ttl: None,
                escalation_ttl_seconds: None,
                intermediary_agent_did: None,
                advertise: None,
            },
            updated_at: "2026-11-30T08:00:00Z".to_owned(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    daemon_default.roles.upsert_role(&role).unwrap();

    let now_epoch = Utc::now().timestamp();
    let cap = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: old_key.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://acme/ops".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://acme/ops/*".to_owned(),
                can: "PROPOSE".to_owned(),
                nb: None,
            }],
            exp: now_epoch + 3600,
            nbf: None,
            prf: None,
            sig: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();

    let make_pkt = |id: &str, state_uri: &str| {
        sign_intent_packet(
            &IntentPacket {
                packet_id: id.to_owned(),
                protocol_version: "0.1.0".to_owned(),
                timestamp: "2026-11-30T11:30:00Z".to_owned(),
                sender: PacketSender {
                    actor_did: old_key.did.clone(),
                    on_behalf_of_role: "role://acme/ops".to_owned(),
                    capability_token: cap.clone(),
                },
                target: PacketTarget {
                    role_uri: Some("role://acme/ops".to_owned()),
                    actor_did: None,
                },
                state_context: StateContext {
                    state_uri: state_uri.to_owned(),
                    parent_packet_id: None,
                    state_version: 1,
                    hop_count: 0,
                },
                intent: IntentVerb::Propose,
                resolves_to_intent: None,
                payload: PacketPayload {
                    schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                    patch_op: PatchOperation::Replace,
                    data: json!({
                        "currency": "USD",
                        "amount_usd_equivalent": 50,
                        "vendor_or_counterparty": "Acme",
                        "line_items": [{ "description": "Item", "amount": 50 }],
                        "due_date": "2026-12-01T00:00:00Z"
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                },
                gatekeeper: GatekeeperMetadata {
                    within_role_policy: true,
                    breach_reasons: None,
                    trust_proof: None,
                },
                a2h_presentation: None,
                signature: String::new(),
            },
            &old_key.signing_key(),
        )
        .unwrap()
    };

    // 1. Default (rotated_key_grace_seconds = 0): rotated-out key MUST be rejected at 12:01:00Z
    let pkt1 = make_pkt("pkt_rot_1", "state://acme/ops/r1");
    let err = daemon_default
        .process_packet(
            &pkt1,
            &PacketProcessingOptions {
                now_iso: Some("2026-11-30T12:01:00Z".to_owned()),
                ..PacketProcessingOptions::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code().as_str(), "PORTUS-E-SIGNATURE");

    // 2. Opt-in grace (300s): accepted at 12:01:00Z (< 12:05:00Z), rejected at 12:06:00Z (>= 12:05:00Z)
    let daemon_grace = StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: true,
            org_root_public_key: Some(root.public_key_hex.clone()),
            org_root_private_key: Some(root.signing_key()),
            rotated_key_grace_seconds: 300,
            ..StateDaemonOptions::default()
        },
    );
    let ok = daemon_grace
        .process_packet(
            &pkt1,
            &PacketProcessingOptions {
                now_iso: Some("2026-11-30T12:01:00Z".to_owned()),
                ..PacketProcessingOptions::default()
            },
        )
        .unwrap();
    assert!(ok.accepted);

    let pkt2 = make_pkt("pkt_rot_2", "state://acme/ops/r2");
    let expired_err = daemon_grace
        .process_packet(
            &pkt2,
            &PacketProcessingOptions {
                now_iso: Some("2026-11-30T12:06:00Z".to_owned()),
                ..PacketProcessingOptions::default()
            },
        )
        .unwrap_err();
    assert_eq!(expired_err.code().as_str(), "PORTUS-E-SIGNATURE");
}

#[test]
fn bootstrap_agent_mesh_persists_schemas_peers_and_intermediary_agent() {
    let config_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("config")
        .join("agent-mesh.example.yaml");
    let cfg = portus_protocol_daemon::load_node_config(&config_path).unwrap();
    let db = DatabaseManager::open_in_memory().unwrap();
    let tmp_kr = std::env::temp_dir().join(format!(
        "portus_agent_mesh_kr_{}.json",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_kr);

    let boot = portus_protocol_daemon::bootstrap_node(&cfg, &db, &tmp_kr, "mesh-pass").unwrap();
    let _ = fs::remove_file(&tmp_kr);

    let daemon = StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: false,
            org_root_public_key: Some(boot.root_public_key_hex),
            ..StateDaemonOptions::default()
        },
    );

    // 1. Intermediary agent DID populated on coordinator role
    let inter_did = boot.actor_dids.get("intermediary_agent").unwrap();
    let coord_role = daemon
        .roles
        .get_role_by_uri("role://agent-mesh/coordinator")
        .unwrap()
        .unwrap();
    assert_eq!(
        coord_role.policy.intermediary_agent_did.as_deref(),
        Some(inter_did.as_str())
    );

    // 2. Pinned federation peer persisted in peer_trust with mirror_grant == true
    let expected_peer_did = &cfg.federation.as_ref().unwrap().peers[0].peer_did;
    let peer = daemon
        .peer_trust
        .get_peer(expected_peer_did)
        .unwrap()
        .unwrap();
    assert_eq!(peer.status, portus_protocol_core::contracts::PeerTrustStatus::Trusted);
    assert!(peer.mirror_grant);

    // 3. Custom schema persisted and enforced in StateDaemon::process_packet
    let custom = daemon
        .schemas
        .get_schema("schema://agent-mesh/work-order/v1")
        .unwrap()
        .unwrap();
    assert_eq!(custom.name, "agent-mesh-work-order");

    let coord_did = boot.actor_dids.get("coordinator_agent").unwrap();
    let valid_pkt = IntentPacket {
        packet_id: "pkt_mesh_ok_1".to_owned(),
        protocol_version: "0.1.0".to_owned(),
        timestamp: Utc::now().to_rfc3339(),
        sender: PacketSender {
            actor_did: coord_did.clone(),
            on_behalf_of_role: "role://agent-mesh/coordinator".to_owned(),
            capability_token: "UNSIGNED_TEST".to_owned(),
        },
        target: PacketTarget {
            role_uri: Some("role://agent-mesh/coordinator".to_owned()),
            actor_did: None,
        },
        state_context: StateContext {
            state_uri: "state://agent-mesh/orders/wo-1".to_owned(),
            parent_packet_id: None,
            state_version: 1,
            hop_count: 0,
        },
        intent: IntentVerb::Propose,
        resolves_to_intent: None,
        payload: PacketPayload {
            schema_uri: "schema://agent-mesh/work-order/v1".to_owned(),
            patch_op: PatchOperation::Replace,
            data: json!({
                "order_id": "WO-100",
                "task_type": "fulfillment",
                "budget_usd": 250,
                "status": "OPEN"
            })
            .as_object()
            .unwrap()
            .clone(),
        },
        gatekeeper: GatekeeperMetadata {
            within_role_policy: true,
            breach_reasons: None,
            trust_proof: None,
        },
        a2h_presentation: None,
        signature: "unsigned".to_owned(),
    };
    let ok = daemon
        .process_packet(&valid_pkt, &PacketProcessingOptions::default())
        .unwrap();
    assert!(ok.accepted);

    // Invalid payload (missing required order_id + negative budget_usd) MUST fail Stage 1 validation
    let mut bad_pkt = valid_pkt;
    bad_pkt.packet_id = "pkt_mesh_bad_1".to_owned();
    bad_pkt.state_context.state_uri = "state://agent-mesh/orders/wo-2".to_owned();
    bad_pkt.payload.data = json!({
        "task_type": "fulfillment",
        "budget_usd": -10,
        "status": "OPEN"
    })
    .as_object()
    .unwrap()
    .clone();
    let bad_err = daemon
        .process_packet(&bad_pkt, &PacketProcessingOptions::default())
        .unwrap_err();
    assert_eq!(bad_err.code().as_str(), "PORTUS-E-VALIDATION");
}

#[test]
fn p0_pre_signature_envelope_guard_and_hardened_admin_rbac_and_hydrated_deck() {
    let db = DatabaseManager::open_in_memory().unwrap();
    let root = portus_protocol_core::did::generate_keypair();
    let human_ap = portus_protocol_core::did::generate_keypair();
    let human_founder = portus_protocol_core::did::generate_keypair();
    let human_backup = portus_protocol_core::did::generate_keypair();
    let agent = portus_protocol_core::did::generate_keypair();
    let new_agent = portus_protocol_core::did::generate_keypair();
    let peer = portus_protocol_core::did::generate_keypair();

    let daemon = StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: true,
            org_root_public_key: Some(root.public_key_hex.clone()),
            org_root_private_key: Some(root.signing_key()),
            ..StateDaemonOptions::default()
        },
    );

    let now_iso = Utc::now().to_rfc3339();
    for (kp, t, name) in [
        (&human_ap, ActorType::Human, "AP Human"),
        (&human_founder, ActorType::Human, "Founder Human"),
        (&human_backup, ActorType::Human, "Backup Human"),
        (&agent, ActorType::Agent, "AP Agent"),
    ] {
        daemon
            .actors
            .upsert_actor(&ActorNode {
                did: kp.did.clone(),
                actor_type: t,
                display_name: name.to_owned(),
                public_key: kp.public_key_hex.clone(),
                routing_endpoint: format!("local://{name}"),
                is_local: true,
                active: true,
                created_at: now_iso.clone(),
            })
            .unwrap();
    }

    let role_ap = sign_role_contract(
        &RoleContract {
            role_uri: "role://acme/ap".to_owned(),
            org_namespace: "org://acme".to_owned(),
            primary_agent_did: agent.did.clone(),
            escalation_human_dids: vec![human_ap.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec!["state://acme/invoices/*".to_owned()],
                allowed_intents: vec![IntentVerb::Propose, IntentVerb::Commit, IntentVerb::Query],
                max_autonomous_spend_usd: Some(500.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: false,
                custom_cel_expression: None,
                escalation_ttl: Some("1h".to_owned()),
                escalation_ttl_seconds: Some(3600),
                intermediary_agent_did: None,
                advertise: Some(false),
            },
            updated_at: now_iso.clone(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    let role_founder = sign_role_contract(
        &RoleContract {
            role_uri: "role://acme/founder".to_owned(),
            org_namespace: "org://acme".to_owned(),
            primary_agent_did: agent.did.clone(),
            escalation_human_dids: vec![human_founder.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec!["state://acme/*/*".to_owned()],
                allowed_intents: vec![IntentVerb::Propose, IntentVerb::Commit, IntentVerb::Query],
                max_autonomous_spend_usd: Some(5000.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: true,
                custom_cel_expression: None,
                escalation_ttl: None,
                escalation_ttl_seconds: None,
                intermediary_agent_did: None,
                advertise: Some(false),
            },
            updated_at: now_iso.clone(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    daemon.roles.upsert_role(&role_ap).unwrap();
    daemon.roles.upsert_role(&role_founder).unwrap();

    // 1. Forged ResolutionEnvelope MUST fail signature verification BEFORE state lookup (no 404 oracle)
    let forged_env = ResolutionEnvelope {
        state_uri: "state://acme/invoices/does_not_exist".to_owned(),
        human_did: human_ap.did.clone(),
        action_id: "APPROVE_ONCE".to_owned(),
        resolves_to_intent: Some(ResolvesToIntent::Commit),
        payload_override: None,
        timestamp: now_iso.clone(),
        signature: "A".repeat(86),
    };
    let forged_err = daemon
        .resolve_escalation(&ResolveEscalationParams {
            state_uri: forged_env.state_uri.clone(),
            human_did: forged_env.human_did.clone(),
            human_private_key: None,
            resolution_envelope: Some(forged_env),
            relayer_did: Some(root.did.clone()),
            relayer_private_key: Some(root.signing_key()),
            action_id: "APPROVE_ONCE".to_owned(),
            resolves_to_intent: Some(ResolvesToIntent::Commit),
            payload_override: None,
            patch_op: None,
            now_iso: Some(now_iso.clone()),
        })
        .unwrap_err();
    assert_eq!(forged_err.code().as_str(), "PORTUS-E-SIGNATURE");

    // 2. Escalate an invoice over spend cap -> verify hydrated deck card & filters
    let now_epoch = Utc::now().timestamp();
    let cap_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: role_ap.role_uri.clone(),
            att: vec![CapabilityAttenuation {
                with: "state://acme/invoices/*".to_owned(),
                can: "*".to_owned(),
                nb: None,
            }],
            exp: now_epoch + 3600,
            nbf: Some(now_epoch - 60),
            prf: None,
            sig: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    let esc_pkt = sign_intent_packet(
        &IntentPacket {
            packet_id: "pkt_p0_esc_1".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso.clone(),
            sender: PacketSender {
                actor_did: agent.did.clone(),
                on_behalf_of_role: role_ap.role_uri.clone(),
                capability_token: cap_tok,
            },
            target: PacketTarget {
                role_uri: Some(role_ap.role_uri.clone()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: "state://acme/invoices/inv_p0_1".to_owned(),
                parent_packet_id: None,
                state_version: 1,
                hop_count: 1,
            },
            intent: IntentVerb::Commit,
            resolves_to_intent: None,
            payload: PacketPayload {
                schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                patch_op: PatchOperation::Replace,
                data: json!({
                    "currency": "USD",
                    "amount_usd_equivalent": 1500,
                    "vendor_or_counterparty": "CloudCorp",
                    "line_items": [{ "description": "GPU", "amount": 1500 }],
                    "due_date": "2026-12-31T00:00:00Z"
                })
                .as_object()
                .unwrap()
                .clone(),
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: true,
                breach_reasons: None,
                trust_proof: None,
            },
            a2h_presentation: None,
            signature: String::new(),
        },
        &agent.signing_key(),
    )
    .unwrap();
    let res = daemon
        .process_packet(&esc_pkt, &PacketProcessingOptions::default())
        .unwrap();
    assert_eq!(res.state_object.status, StateObjectStatus::Escalated);

    let cards = daemon
        .list_hydrated_deck(
            &portus_protocol_daemon::DeckFilter {
                human_did: Some(human_ap.did.clone()),
                role_uri: Some(role_ap.role_uri.clone()),
                urgency: Some(portus_protocol_core::contracts::A2HUrgency::CriticalInterrupt),
                intermediary_agent_did: None,
            },
            Some(&now_iso),
        )
        .unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].state.state_uri, "state://acme/invoices/inv_p0_1");
    assert!(cards[0].a2h_presentation.is_some());
    assert_ne!(cards[0].breach_reasons, Vec::<String>::new());
    assert_eq!(cards[0].quorum.required, 1);
    assert!(cards[0].ttl.expires_at.is_some());

    // Filtering by founder DID returns 0 cards
    let empty = daemon
        .list_hydrated_deck(
            &portus_protocol_daemon::DeckFilter {
                human_did: Some(human_founder.did.clone()),
                ..portus_protocol_daemon::DeckFilter::default()
            },
            Some(&now_iso),
        )
        .unwrap();
    assert_eq!(empty, Vec::new());

    // 3. Hardened AdminAction RBAC:
    // 3a. AP human CANNOT ROLE_UPDATE founder's role (cross-role escalation blocked)
    let cross_role = sign_admin_action(
        &AdminAction {
            actor_did: human_ap.did.clone(),
            action: AdminActionKind::RoleUpdate,
            target: role_founder.role_uri.clone(),
            payload: json!({
                "escalation_human_dids": [human_ap.did.clone()],
                "quorum_required": 1
            })
            .as_object()
            .unwrap()
            .clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &human_ap.signing_key(),
    )
    .unwrap();
    let err = daemon
        .execute_admin_action(&cross_role, "req-cross", Some(&now_iso))
        .unwrap_err();
    assert_eq!(err.code().as_str(), "PORTUS-E-AUTH");

    // 3b. Non-root human CANNOT execute PEER_TRUST or KEY_ROTATE
    let non_root_peer = sign_admin_action(
        &AdminAction {
            actor_did: human_ap.did.clone(),
            action: AdminActionKind::PeerTrust,
            target: peer.did.clone(),
            payload: json!({
                "operation": "UPSERT",
                "org_namespace": "org://partner"
            })
            .as_object()
            .unwrap()
            .clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &human_ap.signing_key(),
    )
    .unwrap();
    assert_eq!(
        daemon
            .execute_admin_action(&non_root_peer, "req-peer-deny", Some(&now_iso))
            .unwrap_err()
            .code()
            .as_str(),
        "PORTUS-E-AUTH"
    );

    // 3c. AP human CAN ROLE_UPDATE own role including escalation_ttl
    let own_role_update = sign_admin_action(
        &AdminAction {
            actor_did: human_ap.did.clone(),
            action: AdminActionKind::RoleUpdate,
            target: role_ap.role_uri.clone(),
            payload: json!({
                "escalation_human_dids": [human_ap.did.clone(), human_backup.did.clone()],
                "quorum_required": 2,
                "escalation_ttl": "4h"
            })
            .as_object()
            .unwrap()
            .clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &human_ap.signing_key(),
    )
    .unwrap();
    daemon
        .execute_admin_action(&own_role_update, "req-role-ok", Some(&now_iso))
        .unwrap();
    let updated_ap = daemon.roles.get_role_by_uri(&role_ap.role_uri).unwrap().unwrap();
    assert_eq!(updated_ap.quorum_required, 2);
    assert_eq!(updated_ap.policy.escalation_ttl.as_deref(), Some("4h"));
    assert_eq!(updated_ap.policy.escalation_ttl_seconds, Some(14_400));

    // 3d. Root CAN execute PEER_TRUST and KEY_ROTATE
    let root_peer = sign_admin_action(
        &AdminAction {
            actor_did: root.did.clone(),
            action: AdminActionKind::PeerTrust,
            target: peer.did.clone(),
            payload: json!({
                "operation": "UPSERT",
                "org_namespace": "org://partner",
                "mirror_grant": true
            })
            .as_object()
            .unwrap()
            .clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    daemon
        .execute_admin_action(&root_peer, "req-peer-ok", Some(&now_iso))
        .unwrap();
    assert!(daemon.peer_trust.is_trusted_peer(&peer.did, &now_iso).unwrap());

    let root_rotate = sign_admin_action(
        &AdminAction {
            actor_did: root.did.clone(),
            action: AdminActionKind::KeyRotate,
            target: agent.did.clone(),
            payload: json!({
                "new_did": new_agent.did.clone(),
                "new_public_key_hex": new_agent.public_key_hex.clone()
            })
            .as_object()
            .unwrap()
            .clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    let rot_res = daemon
        .execute_admin_action(&root_rotate, "req-rot-ok", Some(&now_iso))
        .unwrap();
    assert!(!daemon.actors.get_actor_by_did(&agent.did).unwrap().unwrap().active);
    assert!(daemon.actors.get_actor_by_did(&new_agent.did).unwrap().unwrap().active);
    let affected = rot_res
        .get("affected_role_uris")
        .and_then(Value::as_array)
        .unwrap();
    assert!(affected.iter().any(|v| v.as_str() == Some("role://acme/ap")));

    // Role health indicator reflects rotated primary agent (`NEEDS_ROTATION`)
    let roles_health = daemon.list_roles_with_health().unwrap();
    let ap_health = roles_health
        .iter()
        .find(|r| r.role.role_uri == "role://acme/ap")
        .unwrap();
    assert_eq!(ap_health.health.status, portus_protocol_daemon::RoleHealthStatus::NeedsRotation);
    assert!(!ap_health.health.primary_agent_active);

    // Malformed ROLE_UPDATE payload MUST fail pre-validation without recording a false ALLOWED audit
    let audits_before = daemon.admin_audit.list_audit(100).unwrap().len();
    let bad_role_update = sign_admin_action(
        &AdminAction {
            actor_did: root.did.clone(),
            action: AdminActionKind::RoleUpdate,
            target: role_ap.role_uri.clone(),
            payload: json!({ "escalation_human_dids": [] }).as_object().unwrap().clone(),
            timestamp: now_iso.clone(),
            signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    assert_eq!(
        daemon
            .execute_admin_action(&bad_role_update, "req-bad-payload", Some(&now_iso))
            .unwrap_err()
            .code()
            .as_str(),
        "PORTUS-E-VALIDATION"
    );
    let audits_after = daemon.admin_audit.list_audit(100).unwrap().len();
    assert_eq!(audits_before, audits_after);
}

#[tokio::test]
async fn p0_background_ttl_sweeper_proactively_expires_escalated_state() {
    let db = DatabaseManager::open_in_memory().unwrap();
    let root = portus_protocol_core::did::generate_keypair();
    let human = portus_protocol_core::did::generate_keypair();
    let agent = portus_protocol_core::did::generate_keypair();
    let daemon = StateDaemon::new(
        db,
        StateDaemonOptions {
            enforce_signatures: false,
            org_root_public_key: Some(root.public_key_hex.clone()),
            org_root_private_key: Some(root.signing_key()),
            ..StateDaemonOptions::default()
        },
    );
    let old_iso = (Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
    for (kp, t, name) in [
        (&human, ActorType::Human, "Sweep Human"),
        (&agent, ActorType::Agent, "Sweep Agent"),
    ] {
        daemon
            .actors
            .upsert_actor(&ActorNode {
                did: kp.did.clone(),
                actor_type: t,
                display_name: name.to_owned(),
                public_key: kp.public_key_hex.clone(),
                routing_endpoint: format!("local://{name}"),
                is_local: true,
                active: true,
                created_at: old_iso.clone(),
            })
            .unwrap();
    }
    daemon
        .roles
        .upsert_role(&RoleContract {
            role_uri: "role://acme/sweep".to_owned(),
            org_namespace: "org://acme".to_owned(),
            primary_agent_did: agent.did.clone(),
            escalation_human_dids: vec![human.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec!["state://acme/sweep/*".to_owned()],
                allowed_intents: vec![IntentVerb::Propose, IntentVerb::Commit],
                max_autonomous_spend_usd: Some(100.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: false,
                custom_cel_expression: None,
                escalation_ttl: Some("10s".to_owned()),
                escalation_ttl_seconds: Some(10),
                intermediary_agent_did: None,
                advertise: Some(false),
            },
            updated_at: old_iso.clone(),
            org_root_signature: "unsigned".to_owned(),
        })
        .unwrap();

    let pkt = IntentPacket {
        packet_id: "pkt_sweep_1".to_owned(),
        protocol_version: "0.1.0".to_owned(),
        timestamp: old_iso.clone(),
        sender: PacketSender {
            actor_did: agent.did.clone(),
            on_behalf_of_role: "role://acme/sweep".to_owned(),
            capability_token: "test".to_owned(),
        },
        target: PacketTarget {
            role_uri: Some("role://acme/sweep".to_owned()),
            actor_did: None,
        },
        state_context: StateContext {
            state_uri: "state://acme/sweep/item_1".to_owned(),
            parent_packet_id: None,
            state_version: 1,
            hop_count: 1,
        },
        intent: IntentVerb::Commit,
        resolves_to_intent: None,
        payload: PacketPayload {
            schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
            patch_op: PatchOperation::Replace,
            data: json!({
                "currency": "USD",
                "amount_usd_equivalent": 500,
                "vendor_or_counterparty": "LateVendor",
                "line_items": [{ "description": "Item", "amount": 500 }],
                "due_date": "2026-12-31T00:00:00Z"
            })
            .as_object()
            .unwrap()
            .clone(),
        },
        gatekeeper: GatekeeperMetadata {
            within_role_policy: true,
            breach_reasons: None,
            trust_proof: None,
        },
        a2h_presentation: None,
        signature: "unsigned".to_owned(),
    };
    daemon
        .process_packet(
            &pkt,
            &PacketProcessingOptions {
                now_iso: Some(old_iso),
                ..PacketProcessingOptions::default()
            },
        )
        .unwrap();

    let mut rx = daemon.events.subscribe();
    let handle = daemon.spawn_ttl_sweeper(std::time::Duration::from_secs(1));
    let evt = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
        .await
        .expect("sweeper should emit rejection event")
        .expect("broadcast channel should stay open");
    handle.abort();

    assert!(matches!(evt, portus_protocol_daemon::DaemonEvent::PacketRejected { .. }));
    let st = daemon
        .ledger
        .get_state_object("state://acme/sweep/item_1")
        .unwrap()
        .unwrap();
    assert_eq!(st.status, StateObjectStatus::Rejected);
}
