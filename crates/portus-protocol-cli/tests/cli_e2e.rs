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
            .is_some_and(|s| s.len() == 86)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
