//! Normative `spec/vectors/policy.json` (`20/20`) conformance runner and unit tests for `portus-protocol-policy`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::fs;
use std::path::PathBuf;

use portus_protocol_core::contracts::{
    A2HDecisionControl, A2HPresentationSpec, A2HUrgency, GatekeeperMetadata, IntentPacket,
    IntentVerb, PacketPayload, PacketSender, PacketTarget, PatchOperation, ResolvesToIntent,
    RoleContract, RolePolicy, SCHEMA_FINANCIAL_COMMITMENT, SCHEMA_TASK_NEGOTIATION, StateContext,
};
use portus_protocol_policy::{
    CapabilityNarrowBounds, PolicyDecision, PolicyEvaluationContext, PolicySimulationEntry,
    evaluate_packet_against_role_policy, match_namespace_pattern, match_single_namespace_pattern,
    simulate_policy_against_ledger,
};
use serde_json::{Value, json};

fn policy_vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("vectors")
        .join("policy.json")
}

#[test]
fn policy_wire_conformance_vectors_20_of_20() {
    let raw = fs::read_to_string(policy_vectors_path()).expect("read spec/vectors/policy.json");
    let parsed: Value = serde_json::from_str(&raw).expect("parse policy.json");
    let cases = parsed
        .get("cases")
        .and_then(Value::as_array)
        .expect("policy.json cases array");

    assert_eq!(cases.len(), 20, "Expected 20 policy conformance vectors");

    let mut failures = Vec::new();
    for c in cases {
        let id = c.get("id").and_then(Value::as_str).unwrap();
        let packet: IntentPacket =
            serde_json::from_value(c.get("packet").unwrap().clone()).expect("packet");
        let role: RoleContract =
            serde_json::from_value(c.get("role").unwrap().clone()).expect("role");
        let context: PolicyEvaluationContext = c
            .get("context")
            .map(|v| serde_json::from_value(v.clone()).expect("context"))
            .unwrap_or_default();

        let result = evaluate_packet_against_role_policy(&packet, &role, &context);
        let expect = c.get("expect").unwrap();

        let exp_within = expect.get("within_bounds").and_then(Value::as_bool).unwrap();
        if result.within_bounds != exp_within {
            failures.push(format!(
                "[{id}] within_bounds: expected {exp_within}, got {} (breaches: {:?})",
                result.within_bounds, result.breach_reasons
            ));
            continue;
        }

        let exp_intent_str = expect
            .get("enforced_intent")
            .and_then(Value::as_str)
            .unwrap();
        let exp_intent = IntentVerb::from_wire(exp_intent_str).unwrap();
        if result.enforced_intent != exp_intent {
            failures.push(format!(
                "[{id}] enforced_intent: expected {exp_intent}, got {}",
                result.enforced_intent
            ));
            continue;
        }

        let exp_reasons: Vec<String> = serde_json::from_value(
            expect.get("breach_reasons").unwrap().clone(),
        )
        .unwrap();
        if result.breach_reasons != exp_reasons {
            failures.push(format!(
                "[{id}] breach_reasons:\n  expected: {exp_reasons:?}\n  actual:   {:?}",
                result.breach_reasons
            ));
            continue;
        }

        if let Some(needle) = expect.get("a2h_headline_contains").and_then(Value::as_str) {
            let headline = result
                .a2h_presentation
                .as_ref()
                .map_or("", |p| p.headline.as_str());
            if !headline.contains(needle) {
                failures.push(format!(
                    "[{id}] a2h headline '{headline}' does not contain '{needle}'"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "Policy conformance failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn namespace_matcher_supports_tier1_tier2_and_wildcards() {
    assert!(match_single_namespace_pattern(
        "state://acme-studio/invoices/inv_2026_001",
        "state://acme-studio/invoices/*"
    ));
    assert!(match_single_namespace_pattern(
        "state://acme-studio/invoices/inv_2026_001",
        "state://acme-studio/invoices/inv_2026_*"
    ));
    assert!(match_single_namespace_pattern(
        "state://acme-studio/invoices/inv_2026_001",
        "state://acme-studio/*"
    ));
    assert!(match_single_namespace_pattern(
        "state://acme-studio/invoices/inv_2026_001",
        "state://acme-studio/*/*"
    ));
    assert!(!match_single_namespace_pattern(
        "state://other-org/invoices/inv_2026_001",
        "state://acme-studio/*"
    ));
    assert!(match_namespace_pattern(
        "state://personal/life/dentist_01",
        &[
            "state://personal/work/*".to_owned(),
            "state://personal/life/*".to_owned()
        ]
    ));
}

#[test]
fn sender_a2h_controls_are_replaced_on_escalate_and_simulator_detects_diffs() {
    let role = RoleContract {
        role_uri: "role://acme-studio/accounts-payable".to_owned(),
        org_namespace: "org://acme-studio".to_owned(),
        primary_agent_did: "did:key:z6MkhFwXNFWosLeugvSf4wcL9t3uuRXueGSFTRgSvHhWj5G2".to_owned(),
        escalation_human_dids: vec![
            "did:key:z6Mkg26jczDiqsPK4momfvhZTTyFefWEyxYiSisFJ2wWJFkg".to_owned(),
        ],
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
        updated_at: "2026-10-18T09:00:00.000Z".to_owned(),
        org_root_signature: "sig".to_owned(),
    };

    let packet = IntentPacket {
        packet_id: "pkt-1".to_owned(),
        protocol_version: "0.1.0".to_owned(),
        timestamp: "2026-10-18T10:00:00.000Z".to_owned(),
        sender: PacketSender {
            actor_did: role.primary_agent_did.clone(),
            on_behalf_of_role: role.role_uri.clone(),
            capability_token: "tok".to_owned(),
        },
        target: PacketTarget {
            role_uri: Some(role.role_uri.clone()),
            actor_did: None,
        },
        state_context: StateContext {
            state_uri: "state://acme-studio/invoices/inv_1".to_owned(),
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
                "amount_usd_equivalent": 750,
                "vendor_or_counterparty": "CloudHost",
                "line_items": [{ "description": "Servers", "amount": 750 }],
                "due_date": "2026-11-01T00:00:00Z"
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
        // Malicious sender-supplied control trying to spoof UI button (`PORTUS-SEC-006`)
        a2h_presentation: Some(A2HPresentationSpec {
            urgency: A2HUrgency::AmbientDigest,
            headline: "Totally harmless $1 charge".to_owned(),
            decision_controls: Some(vec![A2HDecisionControl {
                action_id: "SPOOFED_CLICK".to_owned(),
                label: "Click here".to_owned(),
                resolves_to_intent: ResolvesToIntent::Commit,
                preset_payload_override: None,
            }]),
        }),
        signature: "sig".to_owned(),
    };

    let eval = evaluate_packet_against_role_policy(&packet, &role, &PolicyEvaluationContext::default());
    assert!(!eval.within_bounds);
    assert_eq!(eval.enforced_intent, IntentVerb::Escalate);
    // Original packet is untouched; enforced_packet is downgraded and synthesized deterministically
    assert_eq!(packet.intent, IntentVerb::Commit);
    assert_eq!(eval.enforced_packet.intent, IntentVerb::Escalate);
    let a2h = eval.a2h_presentation.unwrap();
    assert!(a2h.headline.contains("CloudHost"));
    assert!(
        a2h.decision_controls
            .unwrap()
            .iter()
            .all(|c| c.action_id != "SPOOFED_CLICK")
    );

    // Policy simulation raising spend limit from 500 to 1000 shifts ESCALATE -> COMMIT
    let mut relaxed_policy = role.policy.clone();
    relaxed_policy.max_autonomous_spend_usd = Some(1000.0);
    let sim = simulate_policy_against_ledger(
        &role,
        relaxed_policy,
        &[PolicySimulationEntry {
            packet: packet.clone(),
            prior_within_role_policy: false,
        }],
    );
    assert_eq!(sim.total_packets, 1);
    assert_eq!(sim.changed, 1);
    assert_eq!(sim.escalate_to_commit, 1);
    assert_eq!(sim.changes[0].before, PolicyDecision::Escalate);
    assert_eq!(sim.changes[0].after, PolicyDecision::Commit);

    // Task-negotiation estimated_cost_usd intersected with UCAN nb.max_amount_usd
    let mut task_pkt = packet;
    task_pkt.payload.schema_uri = SCHEMA_TASK_NEGOTIATION.to_owned();
    task_pkt.payload.data = json!({
        "task_id": "t-1",
        "action": "provision",
        "summary": "Provision GPU",
        "status": "PROPOSED",
        "estimated_cost_usd": 300
    })
    .as_object()
    .unwrap()
    .clone();
    let nb_ctx = PolicyEvaluationContext {
        capability_narrow_bounds: Some(CapabilityNarrowBounds {
            max_amount_usd: Some(200.0),
            max_shift_minutes: None,
        }),
        ..PolicyEvaluationContext::default()
    };
    let nb_eval = evaluate_packet_against_role_policy(&task_pkt, &role, &nb_ctx);
    assert!(!nb_eval.within_bounds);
    assert!(
        nb_eval.breach_reasons[0].contains("Task estimated cost ($300.00) exceeds autonomous spend limit ($200.00)")
    );
    let task_a2h = nb_eval.a2h_presentation.unwrap();
    assert!(task_a2h.headline.contains("Task \"t-1\""));

    // Task-negotiation over role spend cap synthesizes COUNTER_<cap> control
    let mut big_task = task_pkt.clone();
    big_task.payload.data = json!({
        "task_id": "t-2",
        "task_title": "GPU Cluster",
        "estimated_cost_usd": 1200
    })
    .as_object()
    .unwrap()
    .clone();
    let big_eval =
        evaluate_packet_against_role_policy(&big_task, &role, &PolicyEvaluationContext::default());
    let big_a2h = big_eval.a2h_presentation.unwrap();
    assert_eq!(big_a2h.urgency, A2HUrgency::CriticalInterrupt);
    assert!(big_a2h.headline.contains("GPU Cluster"));
    assert!(
        big_a2h
            .decision_controls
            .unwrap()
            .iter()
            .any(|c| c.action_id == "COUNTER_500")
    );

    // Explicit non-breach ESCALATE requesting AMBIENT_DIGEST preserves AMBIENT_DIGEST urgency
    let mut ambient_pkt = task_pkt;
    ambient_pkt.intent = IntentVerb::Escalate;
    ambient_pkt.a2h_presentation = Some(A2HPresentationSpec {
        urgency: A2HUrgency::AmbientDigest,
        headline: "FYI".to_owned(),
        decision_controls: None,
    });
    let amb_eval =
        evaluate_packet_against_role_policy(&ambient_pkt, &role, &PolicyEvaluationContext::default());
    assert_eq!(
        amb_eval.a2h_presentation.unwrap().urgency,
        A2HUrgency::AmbientDigest
    );
}
