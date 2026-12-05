//! Phase 4 integration tests: HTTP security headers, CSRF, body cap, rate limit,
//! `GET /v1/node` (`FINDING-03`), bearer auth (`FINDING-01`/`04`), verified mirroring
//! (`FINDING-02`), and untrusted `ADR-023` relay store-and-forward + replay protection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use portus_protocol_core::capability::issue_capability_token;
use portus_protocol_core::contracts::{
    ActorNode, ActorType, CapabilityAttenuation, CapabilityClaim, GatekeeperMetadata, IntentPacket,
    IntentVerb, IntroductionToken, PacketPayload, PacketSender, PacketTarget, PatchOperation,
    PeerTrustStatus, RelayEnqueueRequest, RelayEnvelopeType, RelayPullRequest, ResolvesToIntent,
    RoleContract, RolePolicy, SCHEMA_FINANCIAL_COMMITMENT, StateContext,
};
use portus_protocol_core::did::{Ed25519Keypair, keypair_from_seed_hex};
use portus_protocol_core::signer::{
    sign_canonical_payload, sign_intent_packet, sign_introduction_token, sign_role_contract,
};
use portus_protocol_daemon::{StateDaemon, StateDaemonOptions};
use portus_protocol_storage::{
    DatabaseManager, PeerTrustRecord, StateObjectStatus, compute_state_digest,
};
use portus_protocol_transport::{
    LedgerPage, PortusRelayConfig, PortusServerConfig, build_node_router, build_relay_router,
    build_signed_node_identity, import_committed_mirror_page, sign_ledger_page,
    validate_outbound_url,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

fn setup_node(
    seed_hex: &str,
    org_ns: &str,
    allow_local_admin_unlock: bool,
    ip_rate_limit: u32,
) -> (Ed25519Keypair, Ed25519Keypair, StateDaemon, PortusServerConfig) {
    let root = keypair_from_seed_hex(seed_hex).unwrap();
    let agent = keypair_from_seed_hex(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    )
    .unwrap();
    let human = keypair_from_seed_hex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    )
    .unwrap();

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
        (&agent, ActorType::Agent, "Agent"),
        (&human, ActorType::Human, "Human"),
    ] {
        daemon
            .actors
            .upsert_actor(&ActorNode {
                did: kp.did.clone(),
                actor_type: ty,
                display_name: name.to_owned(),
                public_key_ed25519: kp.public_key_hex.clone(),
                routing_endpoint: "local://test".to_owned(),
                is_local: true,
                active: true,
                created_at: "2026-10-18T09:00:00Z".to_owned(),
            })
            .unwrap();
    }

    let org_slug = org_ns.strip_prefix("org://").unwrap();
    let public_role = sign_role_contract(
        &RoleContract {
            role_uri: format!("role://{org_slug}/public-ap"),
            org_namespace: org_ns.to_owned(),
            primary_agent_did: agent.did.clone(),
            escalation_human_dids: vec![human.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec![format!("state://{org_slug}/invoices/*")],
                allowed_intents: vec![IntentVerb::Propose, IntentVerb::Commit, IntentVerb::Query],
                max_autonomous_spend_usd: Some(500.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: true,
                custom_cel_expression: None,
                escalation_ttl: None,
                escalation_ttl_seconds: None,
                intermediary_agent_did: None,
                advertise: Some(true),
            },
            updated_at: "2026-10-18T09:00:00Z".to_owned(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    let private_role = sign_role_contract(
        &RoleContract {
            role_uri: format!("role://{org_slug}/private-hr"),
            org_namespace: org_ns.to_owned(),
            primary_agent_did: agent.did.clone(),
            escalation_human_dids: vec![human.did.clone()],
            quorum_required: 1,
            policy: RolePolicy {
                allowed_namespaces: vec![format!("state://{org_slug}/hr/*")],
                allowed_intents: vec![IntentVerb::Propose],
                max_autonomous_spend_usd: Some(0.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: true,
                custom_cel_expression: None,
                escalation_ttl: None,
                escalation_ttl_seconds: None,
                intermediary_agent_did: None,
                advertise: None, // fail-closed: MUST NOT appear on GET /v1/node
            },
            updated_at: "2026-10-18T09:00:00Z".to_owned(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    daemon.roles.upsert_role(&public_role).unwrap();
    daemon.roles.upsert_role(&private_role).unwrap();

    let cfg = PortusServerConfig {
        org_namespace: org_ns.to_owned(),
        node_did: root.did.clone(),
        root_public_key_hex: root.public_key_hex.clone(),
        root_signing_key: root.signing_key(),
        allow_local_admin_unlock,
        max_body_bytes: 16 * 1024,
        ip_rate_limit_per_minute: ip_rate_limit,
        peer_rate_limit_per_minute: 100,
        max_concurrent_requests: 32,
        ui_enabled: false,
        bridge_email_enabled: false,
        bridge_auto_upgrade_did_discovery: false,
        prometheus_enabled: false,
        metrics: None,
    };
    (root, agent, daemon, cfg)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn http_security_headers_finding03_bearer_auth_csrf_and_rate_limit() {
    let (root, agent, daemon, cfg) = setup_node(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "org://acme-studio",
        false, // require bearer auth
        2,     // tight IP rate limit for testing
    );
    let app = build_node_router(daemon, cfg);

    // 1. GET /v1/node: security headers + FINDING-03 (only advertise:true, no quorum_required)
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/v1/node").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    let node_doc = read_json(resp).await;
    let adv_roles = node_doc.get("advertised_roles").unwrap().as_array().unwrap();
    assert_eq!(adv_roles.len(), 1);
    assert_eq!(
        adv_roles[0].get("role_uri").and_then(Value::as_str),
        Some("role://acme-studio/public-ap")
    );
    assert!(adv_roles[0].get("quorum_required").is_none());

    // 2. Unauthenticated GET /v1/state -> 401 PORTUS-E-AUTH (FINDING-01)
    let unauth = app
        .clone()
        .oneshot(Request::builder().uri("/v1/state").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid UCAN Bearer token unlocks GET /v1/state
    let now_epoch = Utc::now().timestamp();
    let bearer_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://acme-studio/public-ap".to_owned(),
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

    let authed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/state")
                .header(header::AUTHORIZATION, format!("Bearer {bearer_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);

    // 4. Cross-origin CSRF rejected on POST /v1/packets -> 403 PORTUS-E-ORIGIN
    let csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/packets")
                .header(header::HOST, "node.acme.example")
                .header(header::ORIGIN, "https://evil.attacker.example")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf.status(), StatusCode::FORBIDDEN);

    // 5. Oversized body -> 413 PORTUS-E-BODY
    let big = vec![b'a'; 20 * 1024];
    let too_big = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/packets")
                .body(Body::from(big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 6. Per-IP rate limit -> 3rd POST hits 429 PORTUS-E-QUOTA with Retry-After
    for _ in 0..2 {
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/packets")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
    }
    let limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/packets")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));

    // 6b. Public read routes (GET /v1/node) have a 5x read bucket (2 * 5 = 10; 3 already used above)
    for _ in 0..7 {
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/v1/node").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let read_limited = app
        .clone()
        .oneshot(Request::builder().uri("/v1/node").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(read_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(read_limited.headers().contains_key(header::RETRY_AFTER));

    // /healthz remains exempt from rate limiting
    let health = app
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // 7. SSRF policy blocks cloud metadata endpoints (`PORTUS-SEC-003`)
    assert!(validate_outbound_url("http://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_outbound_url("http://metadata.google.internal/").is_err());
    assert!(validate_outbound_url("https://peer.acme.example").is_ok());
}

#[tokio::test]
async fn peer_introduction_verified_mirroring_and_untrusted_nat_relay() {
    let (root_a, agent_a, daemon_a, cfg_a) = setup_node(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "org://node-a",
        true,
        100,
    );
    let (root_b, _agent_b, daemon_b, cfg_b) = setup_node(
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "org://node-b",
        true,
        100,
    );

    // 1. Node B accepts self-signed introduction for Node A (mirror_grant: true)
    let app_b = build_node_router(daemon_b.clone(), cfg_b);
    let now_epoch = Utc::now().timestamp();
    let intro = sign_introduction_token(
        &IntroductionToken {
            iss: root_b.did.clone(),
            sub: root_a.did.clone(),
            aud: root_b.did.clone(),
            org_namespace: "org://node-a".to_owned(),
            role_uris: vec!["role://node-a/public-ap".to_owned()],
            exp: now_epoch + 3600,
            nbf: Some(now_epoch - 60),
            prf: None,
            sig: String::new(),
        },
        &root_b.signing_key(),
    )
    .unwrap();
    let intro_resp = app_b
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/peers/introduce")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "token": intro,
                        "mirror_grant": true,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(intro_resp.status(), StatusCode::CREATED);
    // Unauthenticated /v1/peers/introduce MUST NOT self-escalate `mirror_grant: true`
    let mut introduced_peer = daemon_b.peer_trust.get_peer(&root_a.did).unwrap().unwrap();
    assert!(!introduced_peer.mirror_grant);
    // Local admin explicitly grants mirror_grant for ledger mirroring test below
    introduced_peer.mirror_grant = true;
    daemon_b.peer_trust.upsert_peer(&introduced_peer).unwrap();

    // 2. Build a 2-packet ledger page on Node A ending in RESOLVE(resolves_to_intent: REJECT) (FINDING-02)
    let now_iso = Utc::now().to_rfc3339();
    let data = json!({
        "currency": "USD",
        "amount_usd_equivalent": 900,
        "vendor_or_counterparty": "VendorX",
        "line_items": [{ "description": "Work", "amount": 900 }],
        "due_date": "2026-12-01T00:00:00Z"
    })
    .as_object()
    .unwrap()
    .clone();
    let p1 = sign_intent_packet(
        &IntentPacket {
            packet_id: "pkt_mirror_1".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso.clone(),
            sender: PacketSender {
                actor_did: agent_a.did.clone(),
                on_behalf_of_role: "role://node-a/public-ap".to_owned(),
                capability_token: "tok".to_owned(),
            },
            target: PacketTarget {
                role_uri: Some("role://node-a/public-ap".to_owned()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: "state://node-a/invoices/inv_m1".to_owned(),
                parent_packet_id: None,
                state_version: 1,
                hop_count: 1,
            },
            intent: IntentVerb::Propose,
            resolves_to_intent: None,
            payload: PacketPayload {
                schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                patch_op: PatchOperation::Replace,
                data: data.clone(),
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: true,
                breach_reasons: None,
                trust_proof: None,
            },
            a2h_presentation: None,
            signature: String::new(),
        },
        &agent_a.signing_key(),
    )
    .unwrap();
    let p2 = sign_intent_packet(
        &IntentPacket {
            packet_id: "pkt_mirror_2".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso.clone(),
            sender: PacketSender {
                actor_did: root_a.did.clone(),
                on_behalf_of_role: "role://node-a/public-ap".to_owned(),
                capability_token: "HUMAN_DIRECT".to_owned(),
            },
            target: PacketTarget {
                role_uri: Some("role://node-a/public-ap".to_owned()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: "state://node-a/invoices/inv_m1".to_owned(),
                parent_packet_id: Some("pkt_mirror_1".to_owned()),
                state_version: 2,
                hop_count: 0,
            },
            intent: IntentVerb::Resolve,
            resolves_to_intent: Some(ResolvesToIntent::Reject),
            payload: PacketPayload {
                schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                patch_op: PatchOperation::Replace,
                data: data.clone(),
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: true,
                breach_reasons: None,
                trust_proof: None,
            },
            a2h_presentation: None,
            signature: String::new(),
        },
        &root_a.signing_key(),
    )
    .unwrap();

    let digest = compute_state_digest(&data).unwrap();
    let page = sign_ledger_page(
        &LedgerPage {
            state_uri: "state://node-a/invoices/inv_m1".to_owned(),
            peer_did: root_a.did.clone(),
            owner_role_uri: "role://node-a/public-ap".to_owned(),
            from_version: 1,
            to_version: 2,
            state_digest: digest,
            packets: vec![p1, p2],
            signature: String::new(),
        },
        &root_a.signing_key(),
    )
    .unwrap();

    // 3. Deliver signed LedgerPage via Untrusted ADR-023 Relay (Node A -> Relay -> Node B)
    let relay = build_relay_router(PortusRelayConfig::default());

    // Publish Node A identity to relay & fetch back
    let doc_a = build_signed_node_identity(&daemon_a, &cfg_a).unwrap();
    let pub_resp = relay
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/relay/node")
                .body(Body::from(serde_json::to_vec(&doc_a).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::OK);

    let fetch_resp = relay
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/relay/node/{}", root_a.did))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fetch_resp.status(), StatusCode::OK);

    // Enqueue LedgerPage for Node B
    let enq = RelayEnqueueRequest {
        recipient_did: root_b.did.clone(),
        envelope_type: RelayEnvelopeType::MirrorPage,
        sender_did: Some(root_a.did.clone()),
        payload: serde_json::to_value(&page)
            .unwrap()
            .as_object()
            .unwrap()
            .clone(),
        ttl_seconds: Some(300),
    };
    let enq_resp = relay
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/relay/enqueue")
                .body(Body::from(serde_json::to_vec(&enq).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enq_resp.status(), StatusCode::ACCEPTED);

    // Node B signs a pull request and fetches the envelope
    let mut pull = RelayPullRequest {
        recipient_did: root_b.did.clone(),
        timestamp: Utc::now().to_rfc3339(),
        nonce: "nonce_unique_12345".to_owned(),
        limit: Some(10),
        ack_ids: None,
        signature: String::new(),
    };
    let mut pull_val = serde_json::to_value(&pull).unwrap();
    pull_val.as_object_mut().unwrap().remove("signature");
    pull.signature = sign_canonical_payload(&pull_val, &root_b.signing_key()).unwrap();

    let pull_bytes = serde_json::to_vec(&pull).unwrap();
    let pull_resp = relay
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/relay/pull")
                .body(Body::from(pull_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pull_resp.status(), StatusCode::OK);
    let pulled = read_json(pull_resp).await;
    let envs = pulled.get("envelopes").unwrap().as_array().unwrap();
    assert_eq!(envs.len(), 1);

    // Replaying the exact same pull nonce MUST return 409 PORTUS-E-REPLAY
    let replay_resp = relay
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/relay/pull")
                .body(Body::from(pull_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::CONFLICT);

    // Node B imports the pulled LedgerPage and converges to REJECTED status
    let pulled_page: LedgerPage =
        serde_json::from_value(envs[0].get("payload").unwrap().clone()).unwrap();
    let mirror = import_committed_mirror_page(&daemon_b, &pulled_page, true).unwrap();
    assert_eq!(mirror.status, StateObjectStatus::Rejected);
    assert_eq!(mirror.current_version, 2);

    // Revoking peer immediately blocks future mirror imports
    daemon_b
        .peer_trust
        .upsert_peer(&PeerTrustRecord {
            peer_did: root_a.did.clone(),
            org_namespace: "org://node-a".to_owned(),
            root_public_key: root_a.public_key_hex.clone(),
            role_uris: vec![],
            endpoint: None,
            status: PeerTrustStatus::Revoked,
            trusted_at: None,
            expires_at: None,
            introduction_id: None,
            mirror_grant: true,
        })
        .unwrap();
    assert!(import_committed_mirror_page(&daemon_b, &pulled_page, true).is_err());
}

#[tokio::test]
async fn ledger_page_export_and_pull_sync_end_to_end() {
    let (root_a, agent_a, daemon_a, cfg_a) = setup_node(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "org://node-a",
        true,
        100,
    );
    let (root_b, agent_b, daemon_b, cfg_b) = setup_node(
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "org://node-b",
        false,
        100,
    );

    // 1. Commit a state object on Node A
    let now_epoch = Utc::now().timestamp();
    let cap_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root_a.did.clone(),
            sub: agent_a.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://node-a/public-ap".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://node-a/invoices/*".to_owned(),
                can: "*".to_owned(),
                nb: None,
            }],
            exp: now_epoch + 3600,
            nbf: Some(now_epoch - 60),
            prf: None,
            sig: String::new(),
        },
        &root_a.signing_key(),
    )
    .unwrap();

    let state_uri = "state://node-a/invoices/inv_sync_1";
    let data = json!({
        "currency": "USD",
        "amount_usd_equivalent": 250,
        "vendor_or_counterparty": "SyncVendor",
        "line_items": [{ "description": "Hosting", "amount": 250 }],
        "due_date": "2026-12-01T00:00:00Z"
    })
    .as_object()
    .unwrap()
    .clone();

    let pkt = sign_intent_packet(
        &IntentPacket {
            packet_id: "pkt_sync_1".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: Utc::now().to_rfc3339(),
            sender: PacketSender {
                actor_did: agent_a.did.clone(),
                on_behalf_of_role: "role://node-a/public-ap".to_owned(),
                capability_token: cap_tok,
            },
            target: PacketTarget {
                role_uri: Some("role://node-a/public-ap".to_owned()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: state_uri.to_owned(),
                parent_packet_id: None,
                state_version: 1,
                hop_count: 1,
            },
            intent: IntentVerb::Commit,
            resolves_to_intent: None,
            payload: PacketPayload {
                schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                patch_op: PatchOperation::Replace,
                data,
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: true,
                breach_reasons: None,
                trust_proof: None,
            },
            a2h_presentation: None,
            signature: String::new(),
        },
        &agent_a.signing_key(),
    )
    .unwrap();
    let res = daemon_a
        .process_packet(&pkt, &portus_protocol_daemon::PacketProcessingOptions::default())
        .unwrap();
    assert_eq!(res.state_object.status, StateObjectStatus::Committed);

    // 2. Verify GET /v1/ledger/{state_uri}?format=page returns a signed LedgerPage
    let app_a = build_node_router(daemon_a, cfg_a);
    let page_resp = app_a
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/ledger/{state_uri}?format=page"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    let exported_page: LedgerPage = serde_json::from_value(read_json(page_resp).await).unwrap();
    assert_eq!(exported_page.state_uri, state_uri);
    assert_eq!(exported_page.peer_did, root_a.did);
    assert_eq!(exported_page.packets.len(), 1);
    assert_ne!(exported_page.signature, "");

    // 3. Verify POST /v1/ledger/sync auth, validation & trust gates on Node B
    let app_b = build_node_router(daemon_b.clone(), cfg_b);
    let bearer_b = issue_capability_token(
        &CapabilityClaim {
            iss: root_b.did.clone(),
            sub: agent_b.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://node-b/public-ap".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://node-b/invoices/*".to_owned(),
                can: "*".to_owned(),
                nb: None,
            }],
            exp: now_epoch + 3600,
            nbf: Some(now_epoch - 60),
            prf: None,
            sig: String::new(),
        },
        &root_b.signing_key(),
    )
    .unwrap();
    let auth_header = format!("Bearer {bearer_b}");

    // Unauthenticated -> 401
    let unauth_sync = app_b
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/ledger/sync")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_sync.status(), StatusCode::UNAUTHORIZED);

    // Malformed body -> 400
    let bad_body = app_b
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/ledger/sync")
                .header(header::AUTHORIZATION, auth_header.as_str())
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_body.status(), StatusCode::BAD_REQUEST);

    // Untrusted peer -> 403
    let untrusted = app_b
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/ledger/sync")
                .header(header::AUTHORIZATION, auth_header.as_str())
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "peer_did": root_a.did,
                        "state_uri": state_uri,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(untrusted.status(), StatusCode::FORBIDDEN);

    // Register Node A as Trusted WITHOUT mirror_grant -> 403
    daemon_b
        .peer_trust
        .upsert_peer(&PeerTrustRecord {
            peer_did: root_a.did.clone(),
            org_namespace: "org://node-a".to_owned(),
            root_public_key: root_a.public_key_hex.clone(),
            role_uris: vec!["role://node-a/public-ap".to_owned()],
            endpoint: None,
            status: PeerTrustStatus::Trusted,
            trusted_at: Some(Utc::now().to_rfc3339()),
            expires_at: None,
            introduction_id: None,
            mirror_grant: false,
        })
        .unwrap();
    let no_grant = app_b
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/ledger/sync")
                .header(header::AUTHORIZATION, auth_header.as_str())
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "peer_did": root_a.did,
                        "state_uri": state_uri,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_grant.status(), StatusCode::FORBIDDEN);

    // Grant mirror_grant with no endpoint -> 400
    daemon_b
        .peer_trust
        .upsert_peer(&PeerTrustRecord {
            peer_did: root_a.did.clone(),
            org_namespace: "org://node-a".to_owned(),
            root_public_key: root_a.public_key_hex.clone(),
            role_uris: vec!["role://node-a/public-ap".to_owned()],
            endpoint: None,
            status: PeerTrustStatus::Trusted,
            trusted_at: Some(Utc::now().to_rfc3339()),
            expires_at: None,
            introduction_id: None,
            mirror_grant: true,
        })
        .unwrap();
    let no_endpoint = app_b
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/ledger/sync")
                .header(header::AUTHORIZATION, auth_header.as_str())
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "peer_did": root_a.did,
                        "state_uri": state_uri,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_endpoint.status(), StatusCode::BAD_REQUEST);

    // 4. Bind Node A on 127.0.0.1:0 and perform real HTTP pull-sync from Node B
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app_a).await;
    });

    // If loopback TCP connect is permitted in this environment, exercise live HTTP pull-sync;
    // otherwise (e.g., network-isolated sandbox) verify direct import of the exported page.
    if tokio::net::TcpStream::connect(addr).await.is_ok() {
        let sync_resp = app_b
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/ledger/sync")
                    .header(header::AUTHORIZATION, auth_header.as_str())
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "peer_did": root_a.did,
                            "state_uri": state_uri,
                            "endpoint": format!("http://{addr}"),
                            "allow_private_endpoints": true,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let sync_status = sync_resp.status();
        let sync_body = read_json(sync_resp).await;
        assert_eq!(sync_status, StatusCode::OK, "sync failed: {sync_body}");
        assert_eq!(sync_body.get("synced").and_then(Value::as_bool), Some(true));
        assert_eq!(
            sync_body
                .pointer("/mirror/state_uri")
                .and_then(Value::as_str),
            Some(state_uri)
        );
        assert_eq!(
            sync_body.pointer("/mirror/status").and_then(Value::as_str),
            Some("COMMITTED")
        );
    } else {
        let mirror = import_committed_mirror_page(&daemon_b, &exported_page, true).unwrap();
        assert_eq!(mirror.status, StateObjectStatus::Committed);
    }

    // Verify mirrored state is persisted in Node B's SQLite ledger
    let mirrored = daemon_b
        .ledger
        .get_mirrored_state(state_uri)
        .unwrap()
        .expect("mirrored state should be persisted after pull-sync");
    assert_eq!(mirrored.peer_did, root_a.did);
    assert_eq!(mirrored.current_version, 1);

    server_handle.abort();
}

#[tokio::test]
async fn p0_hydrated_deck_and_admin_http_routes_end_to_end() {
    let (root, agent, daemon, cfg) = setup_node(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "org://p0-http",
        true,
        100,
    );
    let human2 = keypair_from_seed_hex(
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    )
    .unwrap();
    let now_iso = Utc::now().to_rfc3339();
    daemon
        .actors
        .upsert_actor(&ActorNode {
            did: human2.did.clone(),
            actor_type: ActorType::Human,
            display_name: "Backup Approver".to_owned(),
            public_key_ed25519: human2.public_key_hex.clone(),
            routing_endpoint: "deck://p0-http/backup".to_owned(),
            is_local: true,
            active: true,
            created_at: now_iso.clone(),
        })
        .unwrap();

    // Escalate a financial commitment (> $500 spend cap on role://p0-http/public-ap)
    let now_epoch = Utc::now().timestamp();
    let cap_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://p0-http/public-ap".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://p0-http/invoices/*".to_owned(),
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
    let state_uri = "state://p0-http/invoices/inv_deck_1";
    let esc_pkt = sign_intent_packet(
        &IntentPacket {
            packet_id: "pkt_http_deck_1".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso.clone(),
            sender: PacketSender {
                actor_did: agent.did.clone(),
                on_behalf_of_role: "role://p0-http/public-ap".to_owned(),
                capability_token: cap_tok.clone(),
            },
            target: PacketTarget {
                role_uri: Some("role://p0-http/public-ap".to_owned()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: state_uri.to_owned(),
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
                    "amount_usd_equivalent": 2000,
                    "vendor_or_counterparty": "BigVendor",
                    "line_items": [{ "description": "Hardware", "amount": 2000 }],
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
    daemon
        .process_packet(&esc_pkt, &portus_protocol_daemon::PacketProcessingOptions::default())
        .unwrap();

    let app = build_node_router(daemon, cfg);

    // 1. GET /v1/deck with urgency filter returns additive hydrated card
    let deck_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/deck?urgency=CRITICAL_INTERRUPT&role_uri=role://p0-http/public-ap")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deck_resp.status(), StatusCode::OK);
    let deck_json = read_json(deck_resp).await;
    let cards = deck_json.get("cards").unwrap().as_array().unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].get("state_uri").and_then(Value::as_str), Some(state_uri));
    assert_eq!(
        cards[0].pointer("/a2h_presentation/urgency").and_then(Value::as_str),
        Some("CRITICAL_INTERRUPT")
    );
    assert_eq!(cards[0].pointer("/quorum/required").and_then(Value::as_u64), Some(1));

    // 2. GET /v1/deck/<state_uri> returns single hydrated card
    let card_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/deck/{state_uri}"))
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(card_resp.status(), StatusCode::OK);
    let card_json = read_json(card_resp).await;
    assert_eq!(card_json.get("state_uri").and_then(Value::as_str), Some(state_uri));

    // 3. PUT /v1/roles/role://p0-http/public-ap/humans with signed ROLE_UPDATE AdminAction
    let role_action = portus_protocol_core::signer::sign_admin_action(
        &portus_protocol_core::contracts::AdminAction {
            actor_did: root.did.clone(),
            action: portus_protocol_core::contracts::AdminActionKind::RoleUpdate,
            target: "role://p0-http/public-ap".to_owned(),
            payload: json!({
                "escalation_human_dids": [human2.did.clone()],
                "quorum_required": 1,
                "escalation_ttl": "12h"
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
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/roles/role://p0-http/public-ap/humans")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::from(serde_json::to_vec(&role_action).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_json = read_json(put_resp).await;
    assert_eq!(put_json.get("updated").and_then(Value::as_bool), Some(true));
    assert_eq!(
        put_json.pointer("/role/policy/escalation_ttl").and_then(Value::as_str),
        Some("12h")
    );

    // 4. GET /v1/admin/audit returns the recorded ROLE_UPDATE audit entry
    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/admin/audit?action=ROLE_UPDATE")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json = read_json(audit_resp).await;
    let entries = audit_json.get("entries").unwrap().as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].get("result").and_then(Value::as_str), Some("ALLOWED"));

    // 5. GET /v1/metrics/attention returns enriched autonomy KPIs & urgency breakdown
    let metrics_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/metrics/attention")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_json = read_json(metrics_resp).await;
    assert_eq!(metrics_json.get("escalated").and_then(Value::as_u64), Some(1));
    assert_eq!(
        metrics_json
            .pointer("/escalations_by_urgency/critical_interrupt")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        metrics_json
            .get("top_breach_reasons")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
}

#[tokio::test]
async fn outbound_webhook_dispatcher_delivers_ed25519_signed_escalation_payload() {
    let (root, agent, daemon, _cfg) = setup_node(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
        "org://wh-test",
        true,
        100,
    );

    // Local mock webhook receiver capturing headers + raw body
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String, String, String)>(4);
    let receiver_app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let tx = tx.clone();
                async move {
                    let node_did = headers
                        .get("x-portus-node-did")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let sig = headers
                        .get("x-portus-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let evt = headers
                        .get("x-portus-event")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let raw_body = String::from_utf8_lossy(&body).into_owned();
                    let _ = tx.send((node_did, sig, evt, raw_body)).await;
                    StatusCode::OK
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let receiver_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, receiver_app).await;
    });

    let wh = portus_protocol_daemon::WebhookConfig {
        url: format!("http://{addr}/hook"),
        events: vec!["packet:escalated".to_owned()],
        urgencies: vec!["CRITICAL_INTERRUPT".to_owned()],
        secret_env: None,
        allow_private_endpoints: true,
        timeout_seconds: 5,
        max_attempts: 2,
    };
    let dispatcher = portus_protocol_transport::spawn_webhook_dispatcher(
        &daemon,
        root.did.clone(),
        root.signing_key(),
        vec![wh],
    )
    .expect("dispatcher should spawn when webhooks are configured");

    // Escalate a packet over spend limit (2000 >= 2 * 500 -> CRITICAL_INTERRUPT)
    let now_epoch = Utc::now().timestamp();
    let cap_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://wh-test/public-ap".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://wh-test/invoices/*".to_owned(),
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
            packet_id: "pkt_wh_1".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: Utc::now().to_rfc3339(),
            sender: PacketSender {
                actor_did: agent.did.clone(),
                on_behalf_of_role: "role://wh-test/public-ap".to_owned(),
                capability_token: cap_tok,
            },
            target: PacketTarget {
                role_uri: Some("role://wh-test/public-ap".to_owned()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: "state://wh-test/invoices/inv_wh_1".to_owned(),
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
                    "amount_usd_equivalent": 2000,
                    "vendor_or_counterparty": "AlertVendor",
                    "line_items": [{ "description": "Server", "amount": 2000 }],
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
    daemon
        .process_packet(&esc_pkt, &portus_protocol_daemon::PacketProcessingOptions::default())
        .unwrap();

    let (node_did, sig, evt_hdr, raw_body) =
        tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("webhook receiver timed out")
            .expect("webhook channel closed");
    dispatcher.abort();
    receiver_handle.abort();

    assert_eq!(node_did, root.did);
    assert_eq!(evt_hdr, "packet:escalated");
    let body_val: Value = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(body_val.get("event_version").and_then(Value::as_u64), Some(1));
    assert_eq!(
        body_val.pointer("/data/urgency").and_then(Value::as_str),
        Some("CRITICAL_INTERRUPT")
    );
    assert!(portus_protocol_core::signer::verify_canonical_payload(
        &body_val,
        &sig,
        &root.public_key_hex,
    ));
}

#[tokio::test]
async fn opt_in_web_ui_and_bridge_status_sync_routes_enforce_defaults_and_csp() {
    let (root, agent, daemon, mut cfg) = setup_node(
        "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
        "org://ui-bridge",
        true,
        100,
    );
    let now_epoch = Utc::now().timestamp();
    let cap_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://ui-bridge/public-ap".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://ui-bridge/invoices/*".to_owned(),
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

    // 1. Default config (ui_enabled=false, bridge_email_enabled=false): UI 404, bridge sync 403
    let app_disabled = build_node_router(daemon.clone(), cfg.clone());
    let ui_404 = app_disabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/deck")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_404.status(), StatusCode::NOT_FOUND);

    let bridge_status = app_disabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/bridge/status")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bridge_status.status(), StatusCode::OK);
    let st_json = read_json(bridge_status).await;
    assert_eq!(st_json.get("enabled").and_then(Value::as_bool), Some(false));

    let sync_denied = app_disabled
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/bridge/sync")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_denied.status(), StatusCode::FORBIDDEN);

    // 2. Opt-in UI + Bridge enabled: UI serves HTML/CSS/JS with strict self-hosted CSP, bridge sync works
    cfg.ui_enabled = true;
    cfg.bridge_email_enabled = true;
    let app_enabled = build_node_router(daemon, cfg);

    let ui_ok = app_enabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/deck")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_ok.status(), StatusCode::OK);
    let csp = ui_ok
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(csp.contains("default-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    let html_bytes = axum::body::to_bytes(ui_ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let html = std::str::from_utf8(&html_bytes).unwrap();
    assert!(html.contains(r#"data-theme="obsidian""#));
    assert!(html.contains(r#"href="/ui/styles.css""#));
    assert!(html.contains(r#"src="/ui/app.js""#));
    assert!(!html.contains("<style"));
    assert!(!html.contains(" style="));

    let css_ok = app_enabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/ui/styles.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css_ok.status(), StatusCode::OK);
    let css_bytes = axum::body::to_bytes(css_ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let css = std::str::from_utf8(&css_bytes).unwrap();
    assert!(css.contains(r#"[data-theme="porcelain"]"#));

    let js_ok = app_enabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/ui/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_ok.status(), StatusCode::OK);
    let js_bytes = axum::body::to_bytes(js_ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let js = std::str::from_utf8(&js_bytes).unwrap();
    assert!(js.contains("/v1/deck/resolve"));
    assert!(js.contains("/v1/roles"));

    let sync_ok = app_enabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/bridge/sync")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::from(r#"{"packets":[],"resolutions":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_ok.status(), StatusCode::OK);
    let sync_json = read_json(sync_ok).await;
    assert_eq!(sync_json.get("synced").and_then(Value::as_bool), Some(true));

    let status_after = app_enabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/bridge/status")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_after.status(), StatusCode::OK);
    let after_json = read_json(status_after).await;
    assert_eq!(after_json.get("enabled").and_then(Value::as_bool), Some(true));
    assert!(after_json.get("last_sync_at").and_then(Value::as_str).is_some());

    // 3. GET /v1/roles includes derived read-only `health` indicator
    let roles_resp = app_enabled
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/roles")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(roles_resp.status(), StatusCode::OK);
    let roles_json = read_json(roles_resp).await;
    assert_eq!(
        roles_json
            .pointer("/roles/0/health/status")
            .and_then(Value::as_str),
        Some("HEALTHY")
    );
}

#[tokio::test]
async fn opt_in_prometheus_metrics_endpoint_enforces_default_off_and_auth() {
    let seed = "11".repeat(32);
    let (root, agent, daemon, cfg_default) =
        setup_node(&seed, "org://prom-org", false, 100);
    let now_epoch = Utc::now().timestamp();
    let cap_tok = issue_capability_token(
        &CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: "role://prom-org/public-agent".to_owned(),
            att: vec![CapabilityAttenuation {
                with: "state://prom-org/*".to_owned(),
                can: "*".to_owned(),
                nb: None,
            }],
            exp: now_epoch + 3600,
            nbf: Some(now_epoch - 5),
            prf: None,
            sig: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();

    // 1. Default (`prometheus_enabled: false`) returns 404 Not Found.
    let app_default = build_node_router(daemon.clone(), cfg_default.clone());
    let resp_off = app_default
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_off.status(), StatusCode::NOT_FOUND);

    // 2. Enabled (`prometheus_enabled: true`) requires authentication (401 without Bearer).
    let shared_metrics = std::sync::Arc::new(portus_protocol_transport::TransportMetrics::new());
    shared_metrics.inc_webhook_ok();
    let mut cfg_enabled = cfg_default;
    cfg_enabled.prometheus_enabled = true;
    cfg_enabled.metrics = Some(shared_metrics);
    let app_enabled = build_node_router(daemon, cfg_enabled);

    let resp_unauth = app_enabled
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Authorized GET /metrics returns Prometheus text 0.0.4 with bounded labels.
    let resp_ok = app_enabled
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {cap_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let ct = resp_ok
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(ct, portus_protocol_transport::PROMETHEUS_CONTENT_TYPE);
    let bytes = axum::body::to_bytes(resp_ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains("portus_roles_health_total{status=\"HEALTHY\"} 2"));
    assert!(text.contains("portus_webhook_deliveries_total{result=\"ok\"} 1"));
    assert!(text.contains("portus_http_rate_limited_total 0"));
    assert!(!text.contains("did:key:"));
}
