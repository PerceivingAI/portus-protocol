//! End-to-end CLI tests verifying JSON output and deterministic exit codes `0`/`2`/`3`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn portus_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_portus-protocol"))
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("vectors")
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_exit_codes_and_json_output() {
    // 1. Exit 0: `portus version`
    let ver = Command::new(portus_bin()).arg("version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    let ver_json: Value = serde_json::from_slice(&ver.stdout).unwrap();
    assert_eq!(
        ver_json.get("protocol_version").and_then(Value::as_str),
        Some("0.1.0")
    );

    // 2. Exit 0: `portus key generate` -> `portus key inspect`
    let generated = Command::new(portus_bin())
        .args([
            "key",
            "generate",
            "--seed-hex",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ])
        .output()
        .unwrap();
    assert_eq!(generated.status.code(), Some(0));
    let gen_json: Value = serde_json::from_slice(&generated.stdout).unwrap();
    let did = gen_json.get("did").and_then(Value::as_str).unwrap();
    let pk = gen_json.get("public_key_hex").and_then(Value::as_str).unwrap();

    let insp = Command::new(portus_bin())
        .args(["key", "inspect", "--did", did])
        .output()
        .unwrap();
    assert_eq!(insp.status.code(), Some(0));
    let insp_json: Value = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(
        insp_json.get("public_key_hex").and_then(Value::as_str),
        Some(pk)
    );

    // 3. Exit 2 (usage/validation): invalid did:key on `portus key inspect`
    let bad_did = Command::new(portus_bin())
        .args(["key", "inspect", "--did", "not-a-did"])
        .output()
        .unwrap();
    assert_eq!(bad_did.status.code(), Some(2));

    // 4. Exit 0 & Exit 3 (protocol rejection): `portus capability issue` + `verify`
    let issued = Command::new(portus_bin())
        .args([
            "capability",
            "issue",
            "--issuer-seed-hex",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "--subject-did",
            did,
            "--role-uri",
            "role://acme/ap",
            "--with",
            "state://acme/invoices/*",
            "--can",
            "PROPOSE",
        ])
        .output()
        .unwrap();
    assert_eq!(issued.status.code(), Some(0));
    let issued_json: Value = serde_json::from_slice(&issued.stdout).unwrap();
    let tok = issued_json.get("token").and_then(Value::as_str).unwrap();

    let ok_verify = Command::new(portus_bin())
        .args([
            "capability",
            "verify",
            "--token",
            tok,
            "--role-uri",
            "role://acme/ap",
            "--state-uri",
            "state://acme/invoices/inv_1",
            "--intent",
            "PROPOSE",
            "--issuer-public-key",
            pk,
        ])
        .output()
        .unwrap();
    assert_eq!(ok_verify.status.code(), Some(0));

    // Wrong intent COMMIT -> Exit 3 (protocol rejection)
    let rej_verify = Command::new(portus_bin())
        .args([
            "capability",
            "verify",
            "--token",
            tok,
            "--role-uri",
            "role://acme/ap",
            "--state-uri",
            "state://acme/invoices/inv_1",
            "--intent",
            "COMMIT",
            "--issuer-public-key",
            pk,
        ])
        .output()
        .unwrap();
    assert_eq!(rej_verify.status.code(), Some(3));

    // 5. Exit 0: `portus conformance --vectors spec/vectors`
    let conf = Command::new(portus_bin())
        .args(["conformance", "--vectors"])
        .arg(vectors_dir())
        .output()
        .unwrap();
    assert_eq!(conf.status.code(), Some(0));
    let conf_json: Value = serde_json::from_slice(&conf.stdout).unwrap();
    assert_eq!(conf_json.get("failed").and_then(Value::as_u64), Some(0));
    assert_eq!(conf_json.get("skipped").and_then(Value::as_u64), Some(0));
    assert_eq!(conf_json.get("passed").and_then(Value::as_u64), Some(121));
}

#[test]
fn cli_validates_all_canonical_yaml_profiles() {
    let config_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("config");
    for file in [
        "default.yaml",
        "agent-mesh.example.yaml",
        "tier1-personal.example.yaml",
        "tier2-smb.example.yaml",
    ] {
        let out = Command::new(portus_bin())
            .args(["config", "validate", "--file"])
            .arg(config_dir.join(file))
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "profile {file} failed validation: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_phase5_peer_schema_db_capability_and_policy_commands() {
    let tmp = std::env::temp_dir().join(format!("portus_cli_p5_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let db_path = tmp.join("node.db");
    let keyring_path = tmp.join("keyring.json");
    let config_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("config")
        .join("default.yaml");

    // 1. Bootstrap node via `portus init`
    let init = Command::new(portus_bin())
        .args(["init", "--config"])
        .arg(&config_path)
        .arg("--db")
        .arg(&db_path)
        .arg("--keyring")
        .arg(&keyring_path)
        .args(["--passphrase", "test-passphrase-123"])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // 2. `portus db stats` & `portus db integrity`
    let stats = Command::new(portus_bin())
        .args(["db", "stats", "--db"])
        .arg(&db_path)
        .output()
        .unwrap();
    assert_eq!(stats.status.code(), Some(0));
    let stats_json: Value = serde_json::from_slice(&stats.stdout).unwrap();
    assert_eq!(stats_json.get("ok").and_then(Value::as_bool), Some(true));

    let integrity = Command::new(portus_bin())
        .args(["db", "integrity", "--db"])
        .arg(&db_path)
        .output()
        .unwrap();
    assert_eq!(integrity.status.code(), Some(0));
    let int_json: Value = serde_json::from_slice(&integrity.stdout).unwrap();
    assert_eq!(
        int_json.get("integrity_check").and_then(Value::as_str),
        Some("ok")
    );

    // 3. `portus peer add` -> `list` -> `trust` -> `revoke` -> `remove`
    let peer_seed = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    let peer_key_out = Command::new(portus_bin())
        .args(["key", "generate", "--seed-hex", peer_seed])
        .output()
        .unwrap();
    let peer_key_json: Value = serde_json::from_slice(&peer_key_out.stdout).unwrap();
    let peer_did = peer_key_json.get("did").and_then(Value::as_str).unwrap();

    let add = Command::new(portus_bin())
        .args(["peer", "add", "--db"])
        .arg(&db_path)
        .args([
            "--peer-did",
            peer_did,
            "--org",
            "org://partner-a",
            "--endpoint",
            "https://partner-a.example",
            "--role",
            "role://partner-a/ap",
        ])
        .output()
        .unwrap();
    assert_eq!(add.status.code(), Some(0));

    let list = Command::new(portus_bin())
        .args(["peer", "list", "--db"])
        .arg(&db_path)
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["peers"].as_array().unwrap().len(), 1);

    let trust = Command::new(portus_bin())
        .args(["peer", "trust", "--db"])
        .arg(&db_path)
        .args(["--peer-did", peer_did, "--mirror-grant", "true"])
        .output()
        .unwrap();
    assert_eq!(trust.status.code(), Some(0));

    let revoke = Command::new(portus_bin())
        .args(["peer", "revoke", "--db"])
        .arg(&db_path)
        .args(["--peer-did", peer_did])
        .output()
        .unwrap();
    assert_eq!(revoke.status.code(), Some(0));

    let remove = Command::new(portus_bin())
        .args(["peer", "remove", "--db"])
        .arg(&db_path)
        .args(["--peer-did", peer_did])
        .output()
        .unwrap();
    assert_eq!(remove.status.code(), Some(0));

    // 4. `portus schema register` -> `get` -> `list` -> `validate`
    let schema_file = tmp.join("custom_schema.json");
    std::fs::write(
        &schema_file,
        r#"{"type":"object","required":["ticket_id"],"properties":{"ticket_id":{"type":"string"}},"additionalProperties":false}"#,
    )
    .unwrap();
    let payload_file = tmp.join("custom_payload.json");
    std::fs::write(&payload_file, r#"{"ticket_id":"TKT-42"}"#).unwrap();

    let reg = Command::new(portus_bin())
        .args(["schema", "register", "--db"])
        .arg(&db_path)
        .args([
            "--schema-uri",
            "schema://acme/support-ticket/v1",
            "--name",
            "support-ticket",
            "--file",
        ])
        .arg(&schema_file)
        .output()
        .unwrap();
    assert_eq!(reg.status.code(), Some(0));

    let get_schema = Command::new(portus_bin())
        .args(["schema", "get", "--schema-uri", "schema://acme/support-ticket/v1", "--db"])
        .arg(&db_path)
        .output()
        .unwrap();
    assert_eq!(get_schema.status.code(), Some(0));

    let val_schema = Command::new(portus_bin())
        .args(["schema", "validate", "--schema-uri", "schema://acme/support-ticket/v1", "--file"])
        .arg(&payload_file)
        .arg("--db")
        .arg(&db_path)
        .output()
        .unwrap();
    assert_eq!(val_schema.status.code(), Some(0));

    // 5. `portus capability renew`
    let seed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let issued = Command::new(portus_bin())
        .args([
            "capability",
            "issue",
            "--issuer-seed-hex",
            seed,
            "--subject-did",
            peer_did,
            "--role-uri",
            "role://acme/ap",
            "--with",
            "state://acme/invoices/*",
            "--can",
            "PROPOSE",
            "--ttl-seconds",
            "60",
        ])
        .output()
        .unwrap();
    assert_eq!(issued.status.code(), Some(0));
    let issued_json: Value = serde_json::from_slice(&issued.stdout).unwrap();
    let old_tok = issued_json.get("token").and_then(Value::as_str).unwrap();

    let renewed = Command::new(portus_bin())
        .args([
            "capability",
            "renew",
            "--token",
            old_tok,
            "--issuer-seed-hex",
            seed,
            "--ttl-seconds",
            "7200",
        ])
        .output()
        .unwrap();
    assert_eq!(renewed.status.code(), Some(0));
    let renewed_json: Value = serde_json::from_slice(&renewed.stdout).unwrap();
    assert!(renewed_json.get("token").and_then(Value::as_str).is_some());

    // 6. `portus policy simulate`
    let policy_file = tmp.join("candidate_policy.json");
    std::fs::write(
        &policy_file,
        r#"{"allowed_namespaces":["state://local-dev/*"],"allowed_intents":["PROPOSE","COMMIT"],"max_autonomous_spend_usd":100.0,"max_autonomous_hops":4,"require_human_on_external_commit":true}"#,
    )
    .unwrap();
    // Query actual role_uri from default.yaml (`role://personal/life`)
    let sim = Command::new(portus_bin())
        .args(["policy", "simulate", "--db"])
        .arg(&db_path)
        .args(["--role-uri", "role://personal/life", "--policy-file"])
        .arg(&policy_file)
        .output()
        .unwrap();
    assert_eq!(
        sim.status.code(),
        Some(0),
        "policy simulate failed: {}",
        String::from_utf8_lossy(&sim.stdout)
    );
    let sim_json: Value = serde_json::from_slice(&sim.stdout).unwrap();
    assert!(sim_json.get("attention_impact").is_some());

    // Opt-in `--format table` renders human-readable summary for policy simulate & db stats
    let sim_table = Command::new(portus_bin())
        .args(["--format", "table", "policy", "simulate", "--db"])
        .arg(&db_path)
        .args(["--role-uri", "role://personal/life", "--policy-file"])
        .arg(&policy_file)
        .output()
        .unwrap();
    assert_eq!(sim_table.status.code(), Some(0));
    let sim_table_str = String::from_utf8_lossy(&sim_table.stdout);
    assert!(sim_table_str.contains("Policy Simulation Impact"));

    let stats_table = Command::new(portus_bin())
        .args(["--format", "table", "db", "stats", "--db"])
        .arg(&db_path)
        .output()
        .unwrap();
    assert_eq!(stats_table.status.code(), Some(0));
    let stats_table_str = String::from_utf8_lossy(&stats_table.stdout);
    assert!(stats_table_str.contains("TABLE"));

    // 7. `portus skill print` & `portus skill install --dir <tmp>`
    let skill_print = Command::new(portus_bin())
        .args(["skill", "print"])
        .output()
        .unwrap();
    assert_eq!(skill_print.status.code(), Some(0));
    let skill_print_json: Value = serde_json::from_slice(&skill_print.stdout).unwrap();
    assert_eq!(
        skill_print_json.get("name").and_then(Value::as_str),
        Some("portus-protocol")
    );
    assert!(
        skill_print_json
            .get("skill_markdown")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("name: portus-protocol"))
    );

    let skills_root = tmp.join("agent_skills");
    let skill_install = Command::new(portus_bin())
        .args(["skill", "install", "--dir"])
        .arg(&skills_root)
        .output()
        .unwrap();
    assert_eq!(skill_install.status.code(), Some(0));
    let installed_file = skills_root.join("portus-protocol").join("SKILL.md");
    assert!(installed_file.exists());
    let installed_text = std::fs::read_to_string(&installed_file).unwrap();
    assert!(installed_text.contains("name: portus-protocol"));

    // 8. `portus-protocol deck sign` using encrypted keyring + key-id and writing --out envelope file
    let env_file = tmp.join("resolution_envelope.json");
    let deck_sign = Command::new(portus_bin())
        .env("PORTUS_KEYRING_PASSPHRASE", "test-passphrase-123")
        .args([
            "deck",
            "sign",
            "--state-uri",
            "state://personal/work/inv_1",
            "--action-id",
            "APPROVE_ONCE",
            "--intent",
            "COMMIT",
            "--keyring",
        ])
        .arg(&keyring_path)
        .args(["--key-id", "owner_human", "--out"])
        .arg(&env_file)
        .output()
        .unwrap();
    assert_eq!(
        deck_sign.status.code(),
        Some(0),
        "deck sign failed: {}",
        String::from_utf8_lossy(&deck_sign.stdout)
    );
    let sign_json: Value = serde_json::from_slice(&deck_sign.stdout).unwrap();
    assert_eq!(sign_json.get("ok").and_then(Value::as_bool), Some(true));
    assert!(env_file.exists());
    let env_text = std::fs::read_to_string(&env_file).unwrap();
    let env_val: Value = serde_json::from_str(&env_text).unwrap();
    assert_eq!(
        env_val.get("action_id").and_then(Value::as_str),
        Some("APPROVE_ONCE")
    );
    assert!(
        env_val
            .get("signature")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() == portus_protocol_core::did::ML_DSA_65_SIGNATURE_B64URL_LEN)
    );

    // 9. `portus-protocol key list` & `portus-protocol key add` (never exposes private_key_hex)
    let key_list = Command::new(portus_bin())
        .env("PORTUS_KEYRING_PASSPHRASE", "test-passphrase-123")
        .args(["key", "list", "--keyring"])
        .arg(&keyring_path)
        .output()
        .unwrap();
    assert_eq!(key_list.status.code(), Some(0));
    let key_list_text = String::from_utf8_lossy(&key_list.stdout);
    assert!(!key_list_text.contains("private_key_hex"));
    let key_list_json: Value = serde_json::from_slice(&key_list.stdout).unwrap();
    let initial_count = key_list_json
        .get("keys")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert!(initial_count >= 2);

    let key_add = Command::new(portus_bin())
        .env("PORTUS_KEYRING_PASSPHRASE", "test-passphrase-123")
        .args([
            "key",
            "add",
            "--keyring",
        ])
        .arg(&keyring_path)
        .args(["--key-id", "backup_human", "--kind", "HUMAN"])
        .output()
        .unwrap();
    assert_eq!(key_add.status.code(), Some(0));
    let key_add_text = String::from_utf8_lossy(&key_add.stdout);
    assert!(!key_add_text.contains("private_key_hex"));

    // Duplicate --key-id MUST fail with exit code 2 (validation error)
    let dup_add = Command::new(portus_bin())
        .env("PORTUS_KEYRING_PASSPHRASE", "test-passphrase-123")
        .args(["key", "add", "--keyring"])
        .arg(&keyring_path)
        .args(["--key-id", "backup_human", "--kind", "HUMAN"])
        .output()
        .unwrap();
    assert_eq!(dup_add.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn human_client_deck_resolution_and_filtered_ws_stream_end_to_end() {
    let db = portus_protocol_storage::DatabaseManager::open_in_memory().unwrap();
    let root = portus_protocol_core::did::generate_keypair();
    let human = portus_protocol_core::did::generate_keypair();
    let agent = portus_protocol_core::did::generate_keypair();
    let now_iso = chrono::Utc::now().to_rfc3339();

    let daemon = portus_protocol_daemon::StateDaemon::new(
        db,
        portus_protocol_daemon::StateDaemonOptions {
            enforce_signatures: true,
            org_root_public_key: Some(root.public_key_hex.clone()),
            org_root_private_key: Some(root.signing_key()),
            ..portus_protocol_daemon::StateDaemonOptions::default()
        },
    );
    for (kp, t, name) in [
        (&human, portus_protocol_core::contracts::ActorType::Human, "Owner"),
        (&agent, portus_protocol_core::contracts::ActorType::Agent, "AP Agent"),
    ] {
        daemon
            .actors
            .upsert_actor(&portus_protocol_core::contracts::ActorNode {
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

    let role = portus_protocol_core::signer::sign_role_contract(
        &portus_protocol_core::contracts::RoleContract {
            role_uri: "role://hc-org/ap".to_owned(),
            org_namespace: "org://hc-org".to_owned(),
            primary_agent_did: agent.did.clone(),
            escalation_human_dids: vec![human.did.clone()],
            quorum_required: 1,
            policy: portus_protocol_core::contracts::RolePolicy {
                allowed_namespaces: vec!["state://hc-org/invoices/*".to_owned()],
                allowed_intents: vec![
                    portus_protocol_core::contracts::IntentVerb::Propose,
                    portus_protocol_core::contracts::IntentVerb::Commit,
                ],
                max_autonomous_spend_usd: Some(500.0),
                max_schedule_shift_minutes: None,
                max_autonomous_hops: Some(6),
                require_human_on_external_commit: false,
                custom_cel_expression: None,
                escalation_ttl: Some("2h".to_owned()),
                escalation_ttl_seconds: Some(7200),
                intermediary_agent_did: None,
                advertise: Some(false),
            },
            updated_at: now_iso.clone(),
            org_root_signature: String::new(),
        },
        &root.signing_key(),
    )
    .unwrap();
    daemon.roles.upsert_role(&role).unwrap();

    let cfg = portus_protocol_transport::PortusServerConfig {
        org_namespace: "org://hc-org".to_owned(),
        node_did: root.did.clone(),
        root_public_key_hex: root.public_key_hex.clone(),
        root_signing_key: root.signing_key(),
        allow_local_admin_unlock: false,
        max_body_bytes: portus_protocol_transport::DEFAULT_MAX_BODY_BYTES,
        ip_rate_limit_per_minute: 300,
        peer_rate_limit_per_minute: 300,
        max_concurrent_requests: 64,
        ui_enabled: false,
        bridge_email_enabled: false,
        bridge_auto_upgrade_did_discovery: false,
        prometheus_enabled: false,
        metrics: None,
    };
    let app = portus_protocol_transport::build_node_router(daemon.clone(), cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let now_epoch = chrono::Utc::now().timestamp();
    let cap_tok = portus_protocol_core::capability::issue_capability_token(
        &portus_protocol_core::contracts::CapabilityClaim {
            iss: root.did.clone(),
            sub: agent.did.clone(),
            aud: "*".to_owned(),
            role_uri: role.role_uri.clone(),
            att: vec![portus_protocol_core::contracts::CapabilityAttenuation {
                with: "state://hc-org/invoices/*".to_owned(),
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

    let client =
        portus_protocol_sdk::PortusClient::new(&format!("http://{addr}"), Some(cap_tok.clone()))
            .unwrap();
    let human_client = portus_protocol_sdk::HumanClient::new(
        client,
        human.did.clone(),
        human.signing_key(),
    );

    // Connect filtered WebSocket stream BEFORE escalating
    let mut stream = human_client
        .subscribe_stream(
            Some(&["packet:escalated"]),
            Some("role://hc-org/ap"),
            Some("CRITICAL_INTERRUPT"),
        )
        .await
        .unwrap();

    // Escalate a packet via daemon
    let state_uri = "state://hc-org/invoices/inv_hc_1";
    let esc_pkt = portus_protocol_core::signer::sign_intent_packet(
        &portus_protocol_core::contracts::IntentPacket {
            packet_id: "pkt_hc_1".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso,
            sender: portus_protocol_core::contracts::PacketSender {
                actor_did: agent.did.clone(),
                on_behalf_of_role: role.role_uri.clone(),
                capability_token: cap_tok,
            },
            target: portus_protocol_core::contracts::PacketTarget {
                role_uri: Some(role.role_uri.clone()),
                actor_did: None,
            },
            state_context: portus_protocol_core::contracts::StateContext {
                state_uri: state_uri.to_owned(),
                parent_packet_id: None,
                state_version: 1,
                hop_count: 1,
            },
            intent: portus_protocol_core::contracts::IntentVerb::Commit,
            resolves_to_intent: None,
            payload: portus_protocol_core::contracts::PacketPayload {
                schema_uri: portus_protocol_core::contracts::SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
                patch_op: portus_protocol_core::contracts::PatchOperation::Replace,
                data: serde_json::json!({
                    "currency": "USD",
                    "amount_usd_equivalent": 1800,
                    "vendor_or_counterparty": "StreamVendor",
                    "line_items": [{ "description": "Cluster", "amount": 1800 }],
                    "due_date": "2026-12-31T00:00:00Z"
                })
                .as_object()
                .unwrap()
                .clone(),
            },
            gatekeeper: portus_protocol_core::contracts::GatekeeperMetadata {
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

    // Receive enriched dual-shape WS event
    let ws_evt = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next_event())
        .await
        .expect("WS stream timed out")
        .expect("WS stream closed")
        .unwrap();
    assert_eq!(ws_evt.get("event").and_then(Value::as_str), Some("packet:escalated"));
    assert_eq!(ws_evt.get("event_version").and_then(Value::as_u64), Some(1));
    assert_eq!(ws_evt.get("state_uri").and_then(Value::as_str), Some(state_uri));
    assert_eq!(
        ws_evt.pointer("/data/urgency").and_then(Value::as_str),
        Some("CRITICAL_INTERRUPT")
    );

    // Typed HumanClient::list_deck + get_card + resolve_card
    let cards = human_client
        .list_deck(Some("role://hc-org/ap"), Some("CRITICAL_INTERRUPT"))
        .await
        .unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].state.state_uri, state_uri);
    let card = human_client.get_card(state_uri).await.unwrap();
    assert_eq!(card.quorum.required, 1);

    // Verify `portus-protocol deck watch --once` renders the escalated card and exits 0
    let watch_out = Command::new(portus_bin())
        .args([
            "deck",
            "watch",
            "--url",
            &format!("http://{addr}"),
            "--token",
            human_client.client.bearer_token().unwrap(),
            "--once",
        ])
        .output()
        .unwrap();
    assert_eq!(watch_out.status.code(), Some(0));
    let watch_json: Value = serde_json::from_slice(&watch_out.stdout).unwrap();
    assert_eq!(watch_json.get("cards_count").and_then(Value::as_u64), Some(1));

    let resolved = human_client
        .resolve_card(
            state_uri,
            "APPROVE_ONCE",
            Some(portus_protocol_core::contracts::ResolvesToIntent::Commit),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resolved.get("resolved").and_then(Value::as_bool), Some(true));
    assert_eq!(
        resolved.pointer("/state/status").and_then(Value::as_str),
        Some("COMMITTED")
    );

    server_handle.abort();
}
