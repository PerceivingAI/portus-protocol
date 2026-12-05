//! Extended Phase 5 CLI command implementations (`policy`, `peer`, `schema`, `state sync`,
//! `capability renew`, `agent`, and `db`).

use std::fs;
use std::path::Path;

use chrono::Utc;
use clap::Subcommand;
use portus_protocol_core::capability::{decode_capability_token, issue_capability_token};
use portus_protocol_core::contracts::{
    AdminAction, AdminActionKind, CapabilityClaim, IntroductionToken, PatchOperation,
    PeerTrustStatus, ResolutionEnvelope, ResolvesToIntent, RolePolicy, SCHEMA_DELIVERABLE_HANDOFF,
    SCHEMA_FINANCIAL_COMMITMENT, SCHEMA_SCHEDULE_SLOT, SCHEMA_TASK_NEGOTIATION,
};
use portus_protocol_core::did::{did_to_public_key, keypair_from_seed_hex, parse_signing_key_hex};
use portus_protocol_core::json_schema::{
    task_negotiation_json_schema, validate_against_json_schema, validate_builtin_core_payload,
    validate_declarative_json_schema_definition,
};
use portus_protocol_core::signer::{
    sign_admin_action, sign_introduction_token, sign_resolution_envelope,
};
use portus_protocol_core::validation::{
    is_valid_did, is_valid_org_uri, is_valid_peer_endpoint_url, is_valid_role_uri,
    is_valid_schema_uri, is_valid_state_uri,
};
use portus_protocol_policy::{PolicySimulationEntry, simulate_policy_against_ledger};
use portus_protocol_sdk::{AgentClient, AgentInbox, PortusClient};
use portus_protocol_storage::{
    ActorRepository, DatabaseManager, FileKeyring, IdentityRepository, PeerTrustRecord,
    PeerTrustRepository, RoleRepository, SchemaRepository, StateLedgerRepository,
    StateObjectStatus,
};
use serde_json::{Map, Value, json};

use crate::{CliFailure, resolve_passphrase};

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyAction {
    /// Simulate a candidate `RolePolicy` JSON file against recorded ledger history (read-only).
    Simulate {
        #[arg(long, default_value = "portus.db")]
        db: std::path::PathBuf,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        policy_file: std::path::PathBuf,
        #[arg(long)]
        state_uri: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AgentAction {
    /// Sign and submit a PROPOSE packet to a Portus node.
    Propose {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        actor_seed_hex: String,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        data_file: std::path::PathBuf,
        #[arg(long)]
        target_role_uri: Option<String>,
        #[arg(long)]
        parent_packet_id: Option<String>,
        #[arg(long, default_value_t = 1)]
        state_version: u64,
        #[arg(long, default_value_t = 1)]
        hop_count: u32,
        #[arg(long, default_value = "REPLACE")]
        patch_op: String,
    },
    /// Sign and submit a COMMIT packet to a Portus node.
    Commit {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        actor_seed_hex: String,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        data_file: std::path::PathBuf,
        #[arg(long)]
        target_role_uri: Option<String>,
        #[arg(long)]
        parent_packet_id: Option<String>,
        #[arg(long, default_value_t = 1)]
        state_version: u64,
        #[arg(long, default_value_t = 1)]
        hop_count: u32,
        #[arg(long, default_value = "REPLACE")]
        patch_op: String,
    },
    /// Sign and submit a REJECT packet to a Portus node.
    Reject {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        actor_seed_hex: String,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        parent_packet_id: Option<String>,
        #[arg(long, default_value_t = 1)]
        state_version: u64,
    },
    /// Sign and submit a QUERY packet to a Portus node.
    Query {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        actor_seed_hex: String,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        parent_packet_id: Option<String>,
        #[arg(long, default_value_t = 1)]
        state_version: u64,
    },
    /// Poll the Attention Deck & negotiating states, or stream live events over WebSocket `/v1/stream`.
    Inbox {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value = "poll")]
        mode: String,
        #[arg(long, default_value_t = 1)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DbAction {
    /// Show `SQLite` row counts and node metadata summary.
    Stats {
        #[arg(long, default_value = "portus.db")]
        db: std::path::PathBuf,
    },
    /// Run `SQLite` `PRAGMA integrity_check`.
    Integrity {
        #[arg(long, default_value = "portus.db")]
        db: std::path::PathBuf,
    },
    /// Export state objects and ledger history as JSON.
    Export {
        #[arg(long, default_value = "portus.db")]
        db: std::path::PathBuf,
        #[arg(long)]
        state_uri: Option<String>,
    },
}

/// Bundled agent skill definition (`skills/portus-protocol/SKILL.md`).
pub(crate) const BUNDLED_SKILL_MD: &str =
    include_str!("../../../skills/portus-protocol/SKILL.md");

#[derive(Debug, Subcommand)]
pub(crate) enum SkillAction {
    /// Print the bundled `portus-protocol` agent skill (`SKILL.md`).
    Print,
    /// Install `portus-protocol/SKILL.md` into an agent skills directory (or auto-detect standard ones).
    Install {
        /// Explicit target skills root directory (e.g. `~/.agents/skills` or `~/.claude/skills`).
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DeckAction {
    /// List hydrated escalated cards on the Attention Deck (`GET /v1/deck`).
    List {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        human_did: Option<String>,
        #[arg(long)]
        intermediary_agent_did: Option<String>,
        #[arg(long)]
        role_uri: Option<String>,
        #[arg(long)]
        urgency: Option<String>,
        /// Free-text multi-term AND search across URIs, roles, schemas, status, headlines, breach reasons, signer DIDs, and payload fields.
        #[arg(short = 'q', long)]
        query: Option<String>,
    },
    /// Show a single hydrated Attention Deck card (`GET /v1/deck/<state_uri>`).
    Show {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        state_uri: String,
    },
    /// Offline-sign a zero-custody `ResolutionEnvelope` JSON document.
    Sign {
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        action_id: String,
        #[arg(long)]
        intent: Option<String>,
        #[arg(long)]
        override_file: Option<std::path::PathBuf>,
        #[arg(long)]
        human_seed_hex: Option<String>,
        #[arg(long)]
        keyring: Option<std::path::PathBuf>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Resolve an escalated Attention Deck card via signed `ResolutionEnvelope` (`POST /v1/deck/resolve`).
    Resolve {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        envelope_file: Option<std::path::PathBuf>,
        #[arg(long)]
        state_uri: Option<String>,
        #[arg(long)]
        action_id: Option<String>,
        #[arg(long)]
        intent: Option<String>,
        #[arg(long)]
        override_file: Option<std::path::PathBuf>,
        #[arg(long)]
        human_seed_hex: Option<String>,
        #[arg(long)]
        keyring: Option<std::path::PathBuf>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Interactive terminal review mode for escalated Attention Deck cards (opt-in human review).
    Watch {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        human_did: Option<String>,
        #[arg(long)]
        role_uri: Option<String>,
        #[arg(long)]
        urgency: Option<String>,
        #[arg(long)]
        human_seed_hex: Option<String>,
        #[arg(long)]
        keyring: Option<std::path::PathBuf>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        /// Render the current Attention Deck once and exit cleanly (non-interactive).
        #[arg(long, default_value_t = false)]
        once: bool,
    },
    /// Fetch Attention Deck autonomy KPIs and escalation metrics (`GET /v1/metrics/attention`).
    Metrics {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
    },
    /// Open the loopback Web Attention Deck (`/deck`) in the default OS browser.
    Open {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        /// Validate and print the loopback `/deck` URL without launching a browser.
        #[arg(long, default_value_t = false)]
        print_only: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RoleAction {
    /// List roles on a running Portus node (`GET /v1/roles`).
    List {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
    },
    /// Hot-swap escalation humans, quorum, and optional TTL via signed `ROLE_UPDATE` (`PUT /v1/roles/<role_uri>/humans`).
    HotSwap {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        role_uri: String,
        #[arg(long = "human-did", required = true)]
        human_dids: Vec<String>,
        #[arg(long)]
        quorum: Option<u32>,
        /// Duration string (e.g. `24h`, `30m`) or `none`/`clear` to remove TTL.
        #[arg(long)]
        escalation_ttl: Option<String>,
        #[arg(long)]
        actor_seed_hex: Option<String>,
        #[arg(long)]
        keyring: Option<std::path::PathBuf>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AdminCliAction {
    /// Execute a signed `AdminAction` (`ROLE_UPDATE`, `PEER_TRUST`, `KEY_ROTATE`) via `POST /v1/admin/action`.
    Action {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        action_file: Option<std::path::PathBuf>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        payload_file: Option<std::path::PathBuf>,
        #[arg(long)]
        actor_seed_hex: Option<String>,
        #[arg(long)]
        keyring: Option<std::path::PathBuf>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Query the signed admin audit log (`GET /v1/admin/audit`).
    Audit {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        actor_did: Option<String>,
        #[arg(long)]
        action: Option<String>,
    },
}

fn parse_patch_op(raw: &str) -> Result<PatchOperation, CliFailure> {
    match raw.to_ascii_uppercase().as_str() {
        "REPLACE" => Ok(PatchOperation::Replace),
        "MERGE" => Ok(PatchOperation::Merge),
        _ => Err(CliFailure::validation(format!(
            "Invalid --patch-op '{raw}'. Expected REPLACE or MERGE."
        ))),
    }
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>, CliFailure> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CliFailure::validation(format!("Failed to read '{}': {e}", path.display())))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| CliFailure::validation(format!("Invalid JSON in '{}': {e}", path.display())))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| CliFailure::validation("Payload data file must contain a JSON object."))
}

pub(crate) fn run_policy_action(action: PolicyAction) -> Result<Value, CliFailure> {
    match action {
        PolicyAction::Simulate {
            db,
            role_uri,
            policy_file,
            state_uri,
        } => {
            let db_mgr =
                DatabaseManager::open(&db).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let roles = RoleRepository::new(db_mgr.clone());
            let ledger = StateLedgerRepository::new(db_mgr);

            let role = roles
                .get_role_by_uri(&role_uri)
                .map_err(|e| CliFailure::runtime(e.to_string()))?
                .ok_or_else(|| {
                    CliFailure::validation(format!("Role '{role_uri}' not found in database."))
                })?;

            let raw = fs::read_to_string(&policy_file)
                .map_err(|e| CliFailure::validation(format!("Failed to read policy file: {e}")))?;
            let candidate_policy: RolePolicy = serde_json::from_str(&raw)
                .map_err(|e| CliFailure::validation(format!("Invalid RolePolicy JSON: {e}")))?;

            let state_uris: Vec<String> = if let Some(uri) = state_uri {
                vec![uri]
            } else {
                ledger
                    .list_state_objects(None)
                    .map_err(|e| CliFailure::runtime(e.to_string()))?
                    .into_iter()
                    .filter(|s| s.owner_role_uri == role_uri)
                    .map(|s| s.state_uri)
                    .collect()
            };

            let mut entries = Vec::new();
            for uri in state_uris {
                let hist = ledger
                    .get_ledger_history(&uri)
                    .map_err(|e| CliFailure::runtime(e.to_string()))?;
                for h in hist {
                    entries.push(PolicySimulationEntry {
                        packet: h.packet,
                        prior_within_role_policy: h.gatekeeper.within_role_policy,
                    });
                }
            }

            let sim = simulate_policy_against_ledger(&role, candidate_policy, &entries);
            let mut val =
                serde_json::to_value(&sim).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let newly_esc = i64::try_from(sim.commit_to_escalate).unwrap_or(i64::MAX);
            let auto_app = i64::try_from(sim.escalate_to_commit).unwrap_or(i64::MAX);
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "attention_impact".to_owned(),
                    json!({
                        "would_newly_escalate": sim.commit_to_escalate,
                        "would_auto_approve": sim.escalate_to_commit,
                        "net_escalation_delta": newly_esc - auto_app,
                    }),
                );
            }
            Ok(val)
        }
    }
}

pub(crate) fn run_capability_renew(
    token: &str,
    issuer_seed_hex: &str,
    ttl_seconds: i64,
) -> Result<Value, CliFailure> {
    if ttl_seconds <= 0 {
        return Err(CliFailure::validation(
            "--ttl-seconds must be a positive integer.",
        ));
    }
    let kp = keypair_from_seed_hex(issuer_seed_hex)
        .map_err(|e| CliFailure::validation(e.to_string()))?;
    let existing = decode_capability_token(token)
        .map_err(|e| CliFailure::validation(format!("Failed to decode capability token: {e}")))?;
    if existing.iss != kp.did {
        return Err(CliFailure::protocol(format!(
            "Issuer seed DID '{}' does not match token.iss '{}'.",
            kp.did, existing.iss
        )));
    }
    let now = Utc::now().timestamp();
    let renewed = CapabilityClaim {
        iss: kp.did.clone(),
        sub: existing.sub,
        aud: existing.aud,
        role_uri: existing.role_uri,
        att: existing.att,
        exp: now + ttl_seconds,
        nbf: Some(now - 5),
        prf: None,
        sig: String::new(),
    };
    let fresh = issue_capability_token(&renewed, &kp.signing_key())
        .map_err(|e| CliFailure::validation(e.to_string()))?;
    Ok(json!({
        "ok": true,
        "token": fresh,
        "exp": renewed.exp,
    }))
}

pub(crate) fn run_schema_list(db: Option<&Path>) -> Result<Value, CliFailure> {
    let mut schemas = vec![
        SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
        SCHEMA_SCHEDULE_SLOT.to_owned(),
        SCHEMA_DELIVERABLE_HANDOFF.to_owned(),
        SCHEMA_TASK_NEGOTIATION.to_owned(),
    ];
    if let Some(db_path) = db {
        let db_mgr =
            DatabaseManager::open(db_path).map_err(|e| CliFailure::runtime(e.to_string()))?;
        let repo = SchemaRepository::new(db_mgr);
        for rec in repo
            .list_schemas()
            .map_err(|e| CliFailure::runtime(e.to_string()))?
        {
            if !schemas.contains(&rec.schema_uri) {
                schemas.push(rec.schema_uri);
            }
        }
    }
    Ok(json!({ "ok": true, "schemas": schemas }))
}

pub(crate) async fn run_schema_get(
    schema_uri: &str,
    url: Option<&str>,
    db: Option<&Path>,
) -> Result<Value, CliFailure> {
    if !is_valid_schema_uri(schema_uri) {
        return Err(CliFailure::validation(format!(
            "Invalid schema URI '{schema_uri}'."
        )));
    }
    if let Some(base_url) = url {
        let client = PortusClient::new(base_url, None).map_err(CliFailure::from_sdk)?;
        return client
            .get_schema(schema_uri)
            .await
            .map_err(CliFailure::from_sdk);
    }
    if schema_uri == SCHEMA_TASK_NEGOTIATION {
        return Ok(json!({
            "ok": true,
            "schema_uri": schema_uri,
            "declarative": true,
            "json_schema": task_negotiation_json_schema(),
        }));
    }
    if matches!(
        schema_uri,
        SCHEMA_FINANCIAL_COMMITMENT | SCHEMA_SCHEDULE_SLOT | SCHEMA_DELIVERABLE_HANDOFF
    ) {
        return Ok(json!({
            "ok": true,
            "schema_uri": schema_uri,
            "declarative": false,
        }));
    }
    if let Some(db_path) = db {
        let db_mgr =
            DatabaseManager::open(db_path).map_err(|e| CliFailure::runtime(e.to_string()))?;
        let repo = SchemaRepository::new(db_mgr);
        if let Some(rec) = repo
            .get_schema(schema_uri)
            .map_err(|e| CliFailure::runtime(e.to_string()))?
        {
            return serde_json::to_value(rec).map_err(|e| CliFailure::runtime(e.to_string()));
        }
    }
    Err(CliFailure::validation(format!(
        "Schema '{schema_uri}' not found."
    )))
}

pub(crate) fn run_schema_register(
    db: &Path,
    schema_uri: &str,
    name: &str,
    file: &Path,
) -> Result<Value, CliFailure> {
    if !is_valid_schema_uri(schema_uri) {
        return Err(CliFailure::validation(format!(
            "Invalid schema URI '{schema_uri}'."
        )));
    }
    let raw = fs::read_to_string(file)
        .map_err(|e| CliFailure::validation(format!("Failed to read schema file: {e}")))?;
    let schema_val: Value = serde_json::from_str(&raw)
        .map_err(|e| CliFailure::validation(format!("Invalid JSON Schema file: {e}")))?;
    let def_check = validate_declarative_json_schema_definition(&schema_val, "$");
    if !def_check.valid {
        return Err(CliFailure::validation(format!(
            "Invalid JSON Schema definition: {}",
            def_check.summary()
        )));
    }

    let db_mgr = DatabaseManager::open(db).map_err(|e| CliFailure::runtime(e.to_string()))?;
    let repo = SchemaRepository::new(db_mgr);
    let rec = repo
        .upsert_schema(schema_uri, name, &schema_val, &Utc::now().to_rfc3339())
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok(json!({ "ok": true, "schema": rec }))
}

pub(crate) fn run_schema_validate(
    schema_uri: &str,
    file: &Path,
    db: Option<&Path>,
) -> Result<Value, CliFailure> {
    let raw = fs::read_to_string(file)
        .map_err(|e| CliFailure::validation(format!("Failed to read file: {e}")))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| CliFailure::validation(format!("Invalid JSON: {e}")))?;
    if let Some(res) = validate_builtin_core_payload(schema_uri, &val) {
        if !res.valid {
            return Err(CliFailure::validation(res.summary()));
        }
        return Ok(json!({ "ok": true, "valid": true, "schema_uri": schema_uri }));
    }
    if let Some(db_path) = db {
        let db_mgr =
            DatabaseManager::open(db_path).map_err(|e| CliFailure::runtime(e.to_string()))?;
        let repo = SchemaRepository::new(db_mgr);
        if let Some(rec) = repo
            .get_schema(schema_uri)
            .map_err(|e| CliFailure::runtime(e.to_string()))?
        {
            let res = validate_against_json_schema(&val, &rec.json_schema, "payload.data");
            if !res.valid {
                return Err(CliFailure::validation(res.summary()));
            }
            return Ok(json!({ "ok": true, "valid": true, "schema_uri": schema_uri }));
        }
    }
    Err(CliFailure::validation(format!(
        "Unknown schema URI '{schema_uri}'."
    )))
}

pub(crate) fn run_peer_list(db: &Path) -> Result<Value, CliFailure> {
    let db_mgr = DatabaseManager::open(db).map_err(|e| CliFailure::runtime(e.to_string()))?;
    let peers = PeerTrustRepository::new(db_mgr)
        .list_peers()
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok(json!({ "ok": true, "peers": peers }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_peer_add(
    db: &Path,
    peer_did: &str,
    org_namespace: &str,
    endpoint: Option<String>,
    role_uris: Vec<String>,
    mirror_grant: bool,
    status: &str,
) -> Result<Value, CliFailure> {
    if !is_valid_did(peer_did) {
        return Err(CliFailure::validation(format!(
            "Invalid peer DID '{peer_did}'."
        )));
    }
    if !is_valid_org_uri(org_namespace) {
        return Err(CliFailure::validation(format!(
            "Invalid org namespace '{org_namespace}'."
        )));
    }
    if let Some(ref ep) = endpoint
        && !is_valid_peer_endpoint_url(ep)
    {
        return Err(CliFailure::validation(format!(
            "Invalid or SSRF-blocked endpoint URL '{ep}'."
        )));
    }
    let pk_bytes =
        did_to_public_key(peer_did).map_err(|e| CliFailure::validation(e.to_string()))?;
    let parsed_status = match status.to_ascii_uppercase().as_str() {
        "TRUSTED" => PeerTrustStatus::Trusted,
        "PENDING" => PeerTrustStatus::Pending,
        _ => {
            return Err(CliFailure::validation(format!(
                "Invalid --status '{status}'. Expected PENDING or TRUSTED."
            )));
        }
    };
    let trusted_at = if parsed_status == PeerTrustStatus::Trusted {
        Some(Utc::now().to_rfc3339())
    } else {
        None
    };
    let rec = PeerTrustRecord {
        peer_did: peer_did.to_owned(),
        org_namespace: org_namespace.to_owned(),
        root_public_key: hex::encode(pk_bytes.as_slice()),
        role_uris,
        endpoint,
        status: parsed_status,
        trusted_at,
        expires_at: None,
        introduction_id: None,
        mirror_grant,
    };
    let db_mgr = DatabaseManager::open(db).map_err(|e| CliFailure::runtime(e.to_string()))?;
    PeerTrustRepository::new(db_mgr)
        .upsert_peer(&rec)
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok(json!({ "ok": true, "peer": rec }))
}

pub(crate) fn run_peer_trust(
    db: &Path,
    peer_did: &str,
    mirror_grant: Option<bool>,
) -> Result<Value, CliFailure> {
    let db_mgr = DatabaseManager::open(db).map_err(|e| CliFailure::runtime(e.to_string()))?;
    let repo = PeerTrustRepository::new(db_mgr);
    let mut rec = repo
        .get_peer(peer_did)
        .map_err(|e| CliFailure::runtime(e.to_string()))?
        .ok_or_else(|| CliFailure::validation(format!("Peer '{peer_did}' not found.")))?;
    rec.status = PeerTrustStatus::Trusted;
    rec.trusted_at = Some(Utc::now().to_rfc3339());
    if let Some(mg) = mirror_grant {
        rec.mirror_grant = mg;
    }
    repo.upsert_peer(&rec)
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok(json!({ "ok": true, "peer": rec }))
}

pub(crate) fn run_peer_revoke(db: &Path, peer_did: &str) -> Result<Value, CliFailure> {
    let db_mgr = DatabaseManager::open(db).map_err(|e| CliFailure::runtime(e.to_string()))?;
    let repo = PeerTrustRepository::new(db_mgr);
    if repo
        .get_peer(peer_did)
        .map_err(|e| CliFailure::runtime(e.to_string()))?
        .is_none()
    {
        return Err(CliFailure::validation(format!(
            "Peer '{peer_did}' not found."
        )));
    }
    repo.revoke_peer(peer_did)
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok(json!({ "ok": true, "revoked": true, "peer_did": peer_did }))
}

pub(crate) fn run_peer_remove(db: &Path, peer_did: &str) -> Result<Value, CliFailure> {
    let db_mgr = DatabaseManager::open(db).map_err(|e| CliFailure::runtime(e.to_string()))?;
    PeerTrustRepository::new(db_mgr)
        .remove_peer(peer_did)
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok(json!({ "ok": true, "removed": true, "peer_did": peer_did }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_peer_introduce(
    url: &str,
    issuer_seed_hex: &str,
    subject_did: &str,
    audience_did: &str,
    org_namespace: &str,
    role_uris: Vec<String>,
    endpoint: Option<String>,
    mirror_grant: bool,
    ttl_seconds: i64,
    token: Option<String>,
) -> Result<Value, CliFailure> {
    let kp = keypair_from_seed_hex(issuer_seed_hex)
        .map_err(|e| CliFailure::validation(e.to_string()))?;
    let now = Utc::now().timestamp();
    let intro = sign_introduction_token(
        &IntroductionToken {
            iss: kp.did.clone(),
            sub: subject_did.to_owned(),
            aud: audience_did.to_owned(),
            org_namespace: org_namespace.to_owned(),
            role_uris,
            exp: now + ttl_seconds,
            nbf: Some(now - 5),
            prf: None,
            sig: String::new(),
        },
        &kp.signing_key(),
    )
    .map_err(|e| CliFailure::validation(e.to_string()))?;
    let client = PortusClient::new(url, token).map_err(CliFailure::from_sdk)?;
    client
        .introduce_peer(&intro, endpoint.as_deref(), mirror_grant)
        .await
        .map_err(CliFailure::from_sdk)
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn run_agent_action(action: AgentAction) -> Result<Value, CliFailure> {
    match action {
        AgentAction::Propose {
            url,
            actor_seed_hex,
            role_uri,
            token,
            state_uri,
            schema_uri,
            data_file,
            target_role_uri,
            parent_packet_id,
            state_version,
            hop_count,
            patch_op,
        } => {
            let kp = keypair_from_seed_hex(&actor_seed_hex)
                .map_err(|e| CliFailure::validation(e.to_string()))?;
            let data = read_json_object(&data_file)?;
            let op = parse_patch_op(&patch_op)?;
            let client = PortusClient::new(&url, Some(token.clone())).map_err(CliFailure::from_sdk)?;
            let agent = AgentClient::new(client, kp.did.clone(), role_uri, token, kp.signing_key());
            agent
                .propose(
                    &state_uri,
                    target_role_uri.as_deref(),
                    parent_packet_id,
                    state_version,
                    hop_count,
                    &schema_uri,
                    op,
                    data,
                )
                .await
                .map_err(CliFailure::from_sdk)
        }
        AgentAction::Commit {
            url,
            actor_seed_hex,
            role_uri,
            token,
            state_uri,
            schema_uri,
            data_file,
            target_role_uri,
            parent_packet_id,
            state_version,
            hop_count,
            patch_op,
        } => {
            let kp = keypair_from_seed_hex(&actor_seed_hex)
                .map_err(|e| CliFailure::validation(e.to_string()))?;
            let data = read_json_object(&data_file)?;
            let op = parse_patch_op(&patch_op)?;
            let client = PortusClient::new(&url, Some(token.clone())).map_err(CliFailure::from_sdk)?;
            let agent = AgentClient::new(client, kp.did.clone(), role_uri, token, kp.signing_key());
            agent
                .commit(
                    &state_uri,
                    target_role_uri.as_deref(),
                    parent_packet_id,
                    state_version,
                    hop_count,
                    &schema_uri,
                    op,
                    data,
                )
                .await
                .map_err(CliFailure::from_sdk)
        }
        AgentAction::Reject {
            url,
            actor_seed_hex,
            role_uri,
            token,
            state_uri,
            schema_uri,
            parent_packet_id,
            state_version,
        } => {
            let kp = keypair_from_seed_hex(&actor_seed_hex)
                .map_err(|e| CliFailure::validation(e.to_string()))?;
            let client = PortusClient::new(&url, Some(token.clone())).map_err(CliFailure::from_sdk)?;
            let agent = AgentClient::new(client, kp.did.clone(), role_uri, token, kp.signing_key());
            agent
                .reject(&state_uri, parent_packet_id, state_version, &schema_uri)
                .await
                .map_err(CliFailure::from_sdk)
        }
        AgentAction::Query {
            url,
            actor_seed_hex,
            role_uri,
            token,
            state_uri,
            schema_uri,
            parent_packet_id,
            state_version,
        } => {
            let kp = keypair_from_seed_hex(&actor_seed_hex)
                .map_err(|e| CliFailure::validation(e.to_string()))?;
            let client = PortusClient::new(&url, Some(token.clone())).map_err(CliFailure::from_sdk)?;
            let agent = AgentClient::new(client, kp.did.clone(), role_uri, token, kp.signing_key());
            agent
                .query(&state_uri, parent_packet_id, state_version, &schema_uri)
                .await
                .map_err(CliFailure::from_sdk)
        }
        AgentAction::Inbox {
            url,
            token,
            mode,
            limit,
        } => {
            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            let inbox = AgentInbox::new(client);
            match mode.to_ascii_lowercase().as_str() {
                "poll" => {
                    let deck = inbox.poll_deck().await.map_err(CliFailure::from_sdk)?;
                    let negotiating = inbox
                        .poll_negotiating()
                        .await
                        .map_err(CliFailure::from_sdk)?;
                    Ok(json!({
                        "ok": true,
                        "mode": "poll",
                        "deck": deck,
                        "negotiating": negotiating,
                    }))
                }
                "stream" => {
                    let mut stream = inbox
                        .subscribe_stream()
                        .await
                        .map_err(CliFailure::from_sdk)?;
                    let mut events = Vec::with_capacity(limit);
                    while events.len() < limit {
                        match stream.next_event().await {
                            Some(Ok(evt)) => events.push(evt),
                            Some(Err(e)) => return Err(CliFailure::from_sdk(e)),
                            None => break,
                        }
                    }
                    let _ = stream.close().await;
                    Ok(json!({
                        "ok": true,
                        "mode": "stream",
                        "events": events,
                    }))
                }
                _ => Err(CliFailure::validation(format!(
                    "Invalid --mode '{mode}'. Expected 'poll' or 'stream'."
                ))),
            }
        }
    }
}

pub(crate) fn run_db_action(action: DbAction) -> Result<Value, CliFailure> {
    match action {
        DbAction::Stats { db } => {
            let db_mgr =
                DatabaseManager::open(&db).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let actors = ActorRepository::new(db_mgr.clone())
                .list_actors()
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let roles = RoleRepository::new(db_mgr.clone())
                .list_roles()
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let states = StateLedgerRepository::new(db_mgr.clone())
                .list_state_objects(None)
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let peers = PeerTrustRepository::new(db_mgr.clone())
                .list_peers()
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let schemas = SchemaRepository::new(db_mgr.clone())
                .list_schemas()
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let org_ns = IdentityRepository::new(db_mgr)
                .get_meta("org_namespace")
                .map_err(|e| CliFailure::runtime(e.to_string()))?;

            let escalated = states
                .iter()
                .filter(|s| s.status == StateObjectStatus::Escalated)
                .count();
            let committed = states
                .iter()
                .filter(|s| s.status == StateObjectStatus::Committed)
                .count();
            let rejected = states
                .iter()
                .filter(|s| s.status == StateObjectStatus::Rejected)
                .count();
            let negotiating = states
                .iter()
                .filter(|s| s.status == StateObjectStatus::Negotiating)
                .count();

            Ok(json!({
                "ok": true,
                "org_namespace": org_ns,
                "actors": actors.len(),
                "roles": roles.len(),
                "peers": peers.len(),
                "custom_schemas": schemas.len(),
                "states": {
                    "total": states.len(),
                    "negotiating": negotiating,
                    "escalated": escalated,
                    "committed": committed,
                    "rejected": rejected,
                }
            }))
        }
        DbAction::Integrity { db } => {
            let db_mgr =
                DatabaseManager::open(&db).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let result: String = db_mgr
                .with_conn(|conn| {
                    conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                        .map_err(portus_protocol_storage::StorageError::from)
                })
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            Ok(json!({
                "ok": result == "ok",
                "integrity_check": result,
            }))
        }
        DbAction::Export { db, state_uri } => {
            let db_mgr =
                DatabaseManager::open(&db).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let ledger = StateLedgerRepository::new(db_mgr);
            if let Some(uri) = state_uri {
                let state = ledger
                    .get_state_object(&uri)
                    .map_err(|e| CliFailure::runtime(e.to_string()))?;
                let entries = ledger
                    .get_ledger_history(&uri)
                    .map_err(|e| CliFailure::runtime(e.to_string()))?;
                Ok(json!({
                    "ok": true,
                    "state": state,
                    "entries": entries,
                }))
            } else {
                let states = ledger
                    .list_state_objects(None)
                    .map_err(|e| CliFailure::runtime(e.to_string()))?;
                Ok(json!({
                    "ok": true,
                    "states": states,
                }))
            }
        }
    }
}

pub(crate) fn install_bundled_skill(dir: Option<&Path>) -> Result<Vec<String>, CliFailure> {
    let target_roots: Vec<std::path::PathBuf> = if let Some(explicit) = dir {
        vec![explicit.to_path_buf()]
    } else {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(std::path::PathBuf::from)
            .ok_or_else(|| {
                CliFailure::runtime(
                    "Could not determine home directory; pass --dir <PATH> explicitly.",
                )
            })?;
        let candidates = [
            home.join(".agents").join("skills"),
            home.join(".claude").join("skills"),
            home.join(".gemini").join("antigravity").join("skills"),
            home.join(".codex").join("skills"),
            home.join(".cursor").join("skills"),
        ];
        let existing: Vec<std::path::PathBuf> = candidates
            .into_iter()
            .filter(|p| p.parent().is_some_and(Path::exists))
            .collect();
        if existing.is_empty() {
            vec![home.join(".agents").join("skills")]
        } else {
            existing
        }
    };

    let mut installed = Vec::with_capacity(target_roots.len());
    for root in target_roots {
        let skill_dir = root.join("portus-protocol");
        fs::create_dir_all(&skill_dir).map_err(|e| {
            CliFailure::runtime(format!(
                "Failed to create skill directory '{}': {e}",
                skill_dir.display()
            ))
        })?;
        let dest = skill_dir.join("SKILL.md");
        fs::write(&dest, BUNDLED_SKILL_MD).map_err(|e| {
            CliFailure::runtime(format!("Failed to write '{}': {e}", dest.display()))
        })?;
        installed.push(dest.display().to_string());
    }
    Ok(installed)
}

pub(crate) fn run_skill_action(action: SkillAction) -> Result<Value, CliFailure> {
    match action {
        SkillAction::Print => Ok(json!({
            "ok": true,
            "name": "portus-protocol",
            "skill_markdown": BUNDLED_SKILL_MD,
        })),
        SkillAction::Install { dir } => {
            let paths = install_bundled_skill(dir.as_deref())?;
            Ok(json!({
                "ok": true,
                "name": "portus-protocol",
                "installed_paths": paths,
            }))
        }
    }
}

fn resolve_signing_identity(
    seed_hex: Option<String>,
    keyring_path: Option<std::path::PathBuf>,
    key_id: Option<String>,
    passphrase: Option<String>,
    seed_flag_name: &str,
) -> Result<(String, portus_protocol_core::did::SigningKey), CliFailure> {
    if let Some(seed_raw) = seed_hex {
        let seed = zeroize::Zeroizing::new(seed_raw);
        if keyring_path.is_some() || key_id.is_some() {
            return Err(CliFailure::validation(format!(
                "Specify either {seed_flag_name} OR --keyring + --key-id, not both."
            )));
        }
        let kp =
            keypair_from_seed_hex(seed.as_str()).map_err(|e| CliFailure::validation(e.to_string()))?;
        return Ok((kp.did.clone(), kp.signing_key()));
    }

    let (Some(kr_path), Some(kid)) = (keyring_path, key_id) else {
        return Err(CliFailure::validation(format!(
            "Provide signing credentials via {seed_flag_name} or --keyring <PATH> --key-id <ID>."
        )));
    };
    let pass = resolve_passphrase(passphrase)?;
    let kr = FileKeyring::load(&kr_path, pass.as_str())
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    let rec = kr.get_key(&kid).ok_or_else(|| {
        CliFailure::validation(format!(
            "Key ID '{kid}' not found in keyring '{}'.",
            kr_path.display()
        ))
    })?;
    let sk = parse_signing_key_hex(&rec.private_key_hex)
        .map_err(|e| CliFailure::runtime(e.to_string()))?;
    Ok((rec.did.clone(), sk))
}

fn parse_resolves_to_intent(raw: &str) -> Result<ResolvesToIntent, CliFailure> {
    ResolvesToIntent::from_wire(&raw.to_ascii_uppercase()).ok_or_else(|| {
        CliFailure::validation(format!(
            "Invalid --intent '{raw}'. Expected COMMIT, PROPOSE, or REJECT."
        ))
    })
}

fn parse_admin_action_kind(raw: &str) -> Result<AdminActionKind, CliFailure> {
    match raw.to_ascii_uppercase().as_str() {
        "ROLE_UPDATE" => Ok(AdminActionKind::RoleUpdate),
        "PEER_TRUST" => Ok(AdminActionKind::PeerTrust),
        "KEY_ROTATE" => Ok(AdminActionKind::KeyRotate),
        _ => Err(CliFailure::validation(format!(
            "Invalid --kind '{raw}'. Expected ROLE_UPDATE, PEER_TRUST, or KEY_ROTATE."
        ))),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn filter_items_by_query(
    mut response: Value,
    array_key: &str,
    query: Option<&str>,
) -> Value {
    let terms: Vec<String> = query
        .map(|q| {
            q.split_whitespace()
                .map(str::to_lowercase)
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if terms.is_empty() {
        return response;
    }
    if let Some(items) = response.get_mut(array_key).and_then(Value::as_array_mut) {
        items.retain(|item| item_matches_query(item, &terms));
    }
    response
}

fn item_matches_query(item: &Value, terms: &[String]) -> bool {
    let mut parts: Vec<String> = Vec::new();
    for field in ["state_uri", "owner_role_uri", "schema_uri", "status"] {
        if let Some(s) = item.get(field).and_then(Value::as_str) {
            parts.push(s.to_owned());
        }
    }
    if let Some(a2h) = item.get("a2h_presentation") {
        for field in ["headline", "summary"] {
            if let Some(s) = a2h.get(field).and_then(Value::as_str) {
                parts.push(s.to_owned());
            }
        }
    }
    if let Some(reasons) = item.get("breach_reasons").and_then(Value::as_array) {
        for r in reasons {
            if let Some(s) = r.as_str() {
                parts.push(s.to_owned());
            }
        }
    }
    if let Some(dids) = item
        .get("quorum")
        .and_then(|q| q.get("approved_by_dids"))
        .and_then(Value::as_array)
    {
        for d in dids {
            if let Some(s) = d.as_str() {
                parts.push(s.to_owned());
            }
        }
    }
    if let Some(mat) = item.get("materialized_state") {
        parts.push(mat.to_string());
    }
    let hay = parts.join(" ").to_lowercase();
    terms.iter().all(|t| hay.contains(t))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn run_deck_action(action: DeckAction) -> Result<Value, CliFailure> {
    match action {
        DeckAction::List {
            url,
            token,
            human_did,
            intermediary_agent_did,
            role_uri,
            urgency,
            query,
        } => {
            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            let res = client
                .get_deck_filtered(
                    human_did.as_deref(),
                    intermediary_agent_did.as_deref(),
                    role_uri.as_deref(),
                    urgency.as_deref(),
                )
                .await
                .map_err(CliFailure::from_sdk)?;
            Ok(filter_items_by_query(res, "cards", query.as_deref()))
        }
        DeckAction::Show {
            url,
            token,
            state_uri,
        } => {
            if !is_valid_state_uri(&state_uri) {
                return Err(CliFailure::validation(format!(
                    "Invalid state URI '{state_uri}'."
                )));
            }
            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client
                .get_deck_card(&state_uri)
                .await
                .map_err(CliFailure::from_sdk)
        }
        DeckAction::Sign {
            state_uri,
            action_id,
            intent,
            override_file,
            human_seed_hex,
            keyring,
            key_id,
            passphrase,
            out,
        } => {
            if !is_valid_state_uri(&state_uri) {
                return Err(CliFailure::validation(format!(
                    "Invalid state URI '{state_uri}'."
                )));
            }
            let resolves_to_intent = intent.as_deref().map(parse_resolves_to_intent).transpose()?;
            let payload_override = override_file
                .as_deref()
                .map(read_json_object)
                .transpose()?;
            let (human_did, human_sk) = resolve_signing_identity(
                human_seed_hex,
                keyring,
                key_id,
                passphrase,
                "--human-seed-hex",
            )?;
            let signed = sign_resolution_envelope(
                &ResolutionEnvelope {
                    state_uri,
                    human_did,
                    action_id,
                    resolves_to_intent,
                    payload_override,
                    timestamp: Utc::now().to_rfc3339(),
                    signature: String::new(),
                },
                &human_sk,
            )
            .map_err(|e| CliFailure::validation(e.to_string()))?;
            let env_val =
                serde_json::to_value(&signed).map_err(|e| CliFailure::runtime(e.to_string()))?;
            if let Some(out_path) = out {
                let pretty = serde_json::to_string_pretty(&env_val)
                    .map_err(|e| CliFailure::runtime(e.to_string()))?;
                fs::write(&out_path, pretty).map_err(|e| {
                    CliFailure::runtime(format!("Failed to write '{}': {e}", out_path.display()))
                })?;
                return Ok(json!({
                    "ok": true,
                    "written_to": out_path.display().to_string(),
                    "resolution_envelope": env_val,
                }));
            }
            Ok(json!({
                "ok": true,
                "resolution_envelope": env_val,
            }))
        }
        DeckAction::Resolve {
            url,
            token,
            envelope_file,
            state_uri,
            action_id,
            intent,
            override_file,
            human_seed_hex,
            keyring,
            key_id,
            passphrase,
        } => {
            let envelope = if let Some(env_path) = envelope_file {
                let raw = fs::read_to_string(&env_path).map_err(|e| {
                    CliFailure::validation(format!("Failed to read '{}': {e}", env_path.display()))
                })?;
                let val: Value = serde_json::from_str(&raw).map_err(|e| {
                    CliFailure::validation(format!("Invalid JSON in '{}': {e}", env_path.display()))
                })?;
                let env_json = val
                    .get("resolution_envelope")
                    .cloned()
                    .unwrap_or(val);
                serde_json::from_value::<ResolutionEnvelope>(env_json).map_err(|e| {
                    CliFailure::validation(format!("Invalid ResolutionEnvelope JSON: {e}"))
                })?
            } else {
                let state_uri = state_uri.ok_or_else(|| {
                    CliFailure::validation(
                        "--state-uri is required unless --envelope-file is provided.",
                    )
                })?;
                if !is_valid_state_uri(&state_uri) {
                    return Err(CliFailure::validation(format!(
                        "Invalid state URI '{state_uri}'."
                    )));
                }
                let action_id = action_id.ok_or_else(|| {
                    CliFailure::validation(
                        "--action-id is required unless --envelope-file is provided.",
                    )
                })?;
                let resolves_to_intent =
                    intent.as_deref().map(parse_resolves_to_intent).transpose()?;
                let payload_override = override_file
                    .as_deref()
                    .map(read_json_object)
                    .transpose()?;
                let (human_did, human_sk) = resolve_signing_identity(
                    human_seed_hex,
                    keyring,
                    key_id,
                    passphrase,
                    "--human-seed-hex",
                )?;
                sign_resolution_envelope(
                    &ResolutionEnvelope {
                        state_uri,
                        human_did,
                        action_id,
                        resolves_to_intent,
                        payload_override,
                        timestamp: Utc::now().to_rfc3339(),
                        signature: String::new(),
                    },
                    &human_sk,
                )
                .map_err(|e| CliFailure::validation(e.to_string()))?
            };

            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client
                .resolve_with_envelope(
                    &envelope,
                    envelope.resolves_to_intent,
                    envelope.payload_override.clone(),
                )
                .await
                .map_err(CliFailure::from_sdk)
        }
        DeckAction::Watch {
            url,
            token,
            human_did,
            role_uri,
            urgency,
            human_seed_hex,
            keyring,
            key_id,
            passphrase,
            once,
        } => {
            run_deck_watch(
                &url,
                token,
                human_did,
                role_uri,
                urgency,
                human_seed_hex,
                keyring,
                key_id,
                passphrase,
                once,
            )
            .await
        }
        DeckAction::Metrics { url, token } => {
            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client
                .attention_metrics()
                .await
                .map_err(CliFailure::from_sdk)
        }
        DeckAction::Open { url, print_only } => {
            let deck_url = validate_loopback_deck_url(&url)?;
            if !print_only {
                launch_loopback_browser(&deck_url)?;
            }
            Ok(json!({
                "ok": true,
                "url": deck_url,
                "launched": !print_only,
            }))
        }
    }
}

fn validate_loopback_deck_url(raw: &str) -> Result<String, CliFailure> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        CliFailure::validation(
            "Refusing to open non-http URL. Local Attention Deck requires loopback http://127.0.0.1, http://localhost, or http://[::1].",
        )
    })?;
    let authority = rest.strip_suffix("/deck").unwrap_or(rest);
    if authority.contains('/') || authority.contains('?') || authority.contains('#') {
        return Err(CliFailure::validation(format!(
            "Invalid Attention Deck URL '{raw}'. Expected http://<loopback>[:<port>]."
        )));
    }
    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix("[::1]") {
        let port = match after_bracket {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| {
                CliFailure::validation(format!("Invalid IPv6 loopback URL '{raw}'."))
            })?),
        };
        ("[::1]", port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Err(CliFailure::validation(format!(
            "Refusing to open non-loopback host '{host}'. Local Attention Deck is strictly loopback-only."
        )));
    }
    if let Some(p) = port_opt {
        let parsed: u16 = p.parse().map_err(|_| {
            CliFailure::validation(format!("Invalid port '{p}' in Attention Deck URL."))
        })?;
        if parsed == 0 {
            return Err(CliFailure::validation(
                "Port 0 is not a valid Attention Deck port.",
            ));
        }
        Ok(format!("http://{host}:{parsed}/deck"))
    } else {
        Ok(format!("http://{host}/deck"))
    }
}

fn launch_loopback_browser(deck_url: &str) -> Result<(), CliFailure> {
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", deck_url]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(deck_url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(deck_url);
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| CliFailure::runtime(format!("Failed to launch browser for '{deck_url}': {e}")))?;
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_deck_watch(
    url: &str,
    token: Option<String>,
    human_did: Option<String>,
    role_uri: Option<String>,
    urgency: Option<String>,
    human_seed_hex: Option<String>,
    keyring: Option<std::path::PathBuf>,
    key_id: Option<String>,
    passphrase: Option<String>,
    once: bool,
) -> Result<Value, CliFailure> {
    use std::io::Write as _;

    let signer = if human_seed_hex.is_some() || keyring.is_some() || key_id.is_some() {
        Some(resolve_signing_identity(
            human_seed_hex,
            keyring,
            key_id,
            passphrase,
            "--human-seed-hex",
        )?)
    } else {
        None
    };
    let effective_human_filter = human_did.or_else(|| signer.as_ref().map(|(d, _)| d.clone()));
    let client = PortusClient::new(url, token).map_err(CliFailure::from_sdk)?;
    let mut resolved_count = 0_usize;

    loop {
        let deck_val = client
            .get_deck_filtered(
                effective_human_filter.as_deref(),
                None,
                role_uri.as_deref(),
                urgency.as_deref(),
            )
            .await
            .map_err(CliFailure::from_sdk)?;
        let cards_val = deck_val
            .get("cards")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let cards: Vec<portus_protocol_core::contracts::HydratedDeckCard> =
            serde_json::from_value(cards_val)
                .map_err(|e| CliFailure::runtime(format!("Failed to parse deck cards: {e}")))?;

        eprintln!("=== Portus Attention Deck ({} escalated) ===", cards.len());
        if cards.is_empty() {
            eprintln!("  All agents are operating within policy bounds.");
        } else {
            for (idx, card) in cards.iter().enumerate() {
                let urg = card.a2h_presentation.as_ref().map_or("NEXT_BREAK", |p| match p.urgency {
                    portus_protocol_core::contracts::A2HUrgency::CriticalInterrupt => "CRITICAL_INTERRUPT",
                    portus_protocol_core::contracts::A2HUrgency::NextBreak => "NEXT_BREAK",
                    portus_protocol_core::contracts::A2HUrgency::AmbientDigest => "AMBIENT_DIGEST",
                });
                let headline = card
                    .a2h_presentation
                    .as_ref()
                    .map_or(card.state.state_uri.as_str(), |p| p.headline.as_str());
                eprintln!(
                    "\n[{}] [{}] {} ({})",
                    idx + 1,
                    urg,
                    headline,
                    card.state.state_uri
                );
                eprintln!(
                    "    Role: {} | Quorum: {}/{} | TTL: {}",
                    card.state.owner_role_uri,
                    card.quorum.collected,
                    card.quorum.required,
                    card.ttl
                        .remaining_seconds
                        .map_or_else(|| "none".to_owned(), |s| format!("{s}s"))
                );
                for reason in &card.breach_reasons {
                    eprintln!("    Breach: {reason}");
                }
                if let Some(ctrls) = card
                    .a2h_presentation
                    .as_ref()
                    .and_then(|p| p.decision_controls.as_ref())
                {
                    for (c_idx, ctrl) in ctrls.iter().enumerate() {
                        eprintln!(
                            "      ({}.{}) {} [{} -> {}]",
                            idx + 1,
                            c_idx + 1,
                            ctrl.label,
                            ctrl.action_id,
                            ctrl.resolves_to_intent.as_str()
                        );
                    }
                }
            }
        }

        if once {
            return Ok(json!({
                "ok": true,
                "mode": "watch",
                "cards_count": cards.len(),
                "resolved_count": resolved_count,
            }));
        }

        eprint!("\nCommand (<card>.<action> to resolve, 'r' refresh, 'q' quit): ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let read_bytes = std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| CliFailure::runtime(format!("Failed reading stdin: {e}")))?;
        if read_bytes == 0 {
            return Ok(json!({
                "ok": true,
                "mode": "watch",
                "resolved_count": resolved_count,
            }));
        }
        let cmd = line.trim();
        if cmd.eq_ignore_ascii_case("q") || cmd.eq_ignore_ascii_case("quit") {
            return Ok(json!({
                "ok": true,
                "mode": "watch",
                "resolved_count": resolved_count,
            }));
        }
        if cmd.is_empty() || cmd.eq_ignore_ascii_case("r") || cmd.eq_ignore_ascii_case("refresh") {
            continue;
        }
        let Some((card_part, action_part)) = cmd.split_once('.') else {
            eprintln!("Invalid command '{cmd}'. Use <card>.<action> (e.g. 1.1), 'r', or 'q'.");
            continue;
        };
        let (Ok(card_num), Ok(action_num)) = (card_part.parse::<usize>(), action_part.parse::<usize>())
        else {
            eprintln!("Invalid numbers in '{cmd}'.");
            continue;
        };
        let Some(card) = card_num.checked_sub(1).and_then(|i| cards.get(i)) else {
            eprintln!("Card #{card_num} not found.");
            continue;
        };
        let Some(ctrl) = card
            .a2h_presentation
            .as_ref()
            .and_then(|p| p.decision_controls.as_ref())
            .and_then(|ctrls| action_num.checked_sub(1).and_then(|i| ctrls.get(i)))
        else {
            eprintln!("Action #{action_num} not found on card #{card_num}.");
            continue;
        };
        let Some((ref signer_did, ref signer_sk)) = signer else {
            eprintln!(
                "No signing key configured. Re-run with --keyring <PATH> --key-id <ID> (or --human-seed-hex)."
            );
            continue;
        };

        let env = sign_resolution_envelope(
            &ResolutionEnvelope {
                state_uri: card.state.state_uri.clone(),
                human_did: signer_did.clone(),
                action_id: ctrl.action_id.clone(),
                resolves_to_intent: Some(ctrl.resolves_to_intent),
                payload_override: ctrl.preset_payload_override.clone(),
                timestamp: Utc::now().to_rfc3339(),
                signature: String::new(),
            },
            signer_sk,
        )
        .map_err(|e| CliFailure::validation(e.to_string()))?;
        match client
            .resolve_with_envelope(&env, env.resolves_to_intent, env.payload_override.clone())
            .await
        {
            Ok(res) => {
                resolved_count += 1;
                let st = res
                    .pointer("/state/status")
                    .and_then(Value::as_str)
                    .unwrap_or("OK");
                eprintln!("Resolved {} -> {st}", card.state.state_uri);
            }
            Err(err) => {
                eprintln!("Resolution failed: {err}");
            }
        }
    }
}

fn format_ascii_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }
    let mut out = String::new();
    let header_line: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| format!("{h:<width$}", width = widths[i]))
        .collect();
    out.push_str(&header_line.join(" | "));
    out.push('\n');
    let sep_line: Vec<String> = widths.iter().map(|&w| "-".repeat(w)).collect();
    out.push_str(&sep_line.join("-+-"));
    out.push('\n');
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = widths.get(i).copied().unwrap_or(0)))
            .collect();
        out.push_str(&cells.join(" | "));
        out.push('\n');
    }
    out
}

/// Renders a human-readable ASCII table/summary for opt-in `--format table` CLI output,
/// falling back to pretty JSON for commands without a specialized table layout.
#[must_use]
#[allow(clippy::too_many_lines)]
pub(crate) fn render_table_output(val: &Value) -> String {
    // 1. Attention Deck list (`{ cards: [...] }`)
    if let Some(cards) = val.get("cards").and_then(Value::as_array) {
        if cards.is_empty() {
            return "Attention Deck is empty (0 escalated states).\n".to_owned();
        }
        let rows: Vec<Vec<String>> = cards
            .iter()
            .map(|c| {
                let uri = c.get("state_uri").and_then(Value::as_str).unwrap_or("-");
                let role = c.get("owner_role_uri").and_then(Value::as_str).unwrap_or("-");
                let urg = c
                    .pointer("/a2h_presentation/urgency")
                    .and_then(Value::as_str)
                    .unwrap_or("NEXT_BREAK");
                let q_col = c.pointer("/quorum/collected").and_then(Value::as_u64).unwrap_or(0);
                let q_req = c.pointer("/quorum/required").and_then(Value::as_u64).unwrap_or(1);
                let ttl = c
                    .pointer("/ttl/remaining_seconds")
                    .and_then(Value::as_i64)
                    .map_or_else(|| "none".to_owned(), |s| format!("{s}s"));
                let headline = c
                    .pointer("/a2h_presentation/headline")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                vec![
                    urg.to_owned(),
                    uri.to_owned(),
                    role.to_owned(),
                    format!("{q_col}/{q_req}"),
                    ttl,
                    headline.to_owned(),
                ]
            })
            .collect();
        return format_ascii_table(&["URGENCY", "STATE_URI", "ROLE", "QUORUM", "TTL", "HEADLINE"], &rows);
    }

    // 2. Single hydrated deck card (`deck show`)
    if val.get("quorum").is_some() && val.get("state_uri").is_some() {
        let uri = val.get("state_uri").and_then(Value::as_str).unwrap_or("-");
        let role = val.get("owner_role_uri").and_then(Value::as_str).unwrap_or("-");
        let urg = val
            .pointer("/a2h_presentation/urgency")
            .and_then(Value::as_str)
            .unwrap_or("NEXT_BREAK");
        let headline = val
            .pointer("/a2h_presentation/headline")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let q_col = val.pointer("/quorum/collected").and_then(Value::as_u64).unwrap_or(0);
        let q_req = val.pointer("/quorum/required").and_then(Value::as_u64).unwrap_or(1);
        let ttl = val
            .pointer("/ttl/remaining_seconds")
            .and_then(Value::as_i64)
            .map_or_else(|| "none".to_owned(), |s| format!("{s}s"));
        let mut out = format!(
            "State:    {uri}\nRole:     {role}\nUrgency:  {urg}\nQuorum:   {q_col}/{q_req}\nTTL:      {ttl}\nHeadline: {headline}\n"
        );
        if let Some(ctrls) = val
            .pointer("/a2h_presentation/decision_controls")
            .and_then(Value::as_array)
        {
            out.push_str("\nDecision Controls:\n");
            let rows: Vec<Vec<String>> = ctrls
                .iter()
                .map(|c| {
                    vec![
                        c.get("action_id").and_then(Value::as_str).unwrap_or("-").to_owned(),
                        c.get("resolves_to_intent").and_then(Value::as_str).unwrap_or("-").to_owned(),
                        c.get("label").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    ]
                })
                .collect();
            out.push_str(&format_ascii_table(&["ACTION_ID", "INTENT", "LABEL"], &rows));
        }
        return out;
    }

    // 3. Policy simulation (`policy simulate`)
    if let Some(impact) = val.get("attention_impact") {
        let role = val.get("role_uri").and_then(Value::as_str).unwrap_or("-");
        let total = val.get("total_packets").and_then(Value::as_u64).unwrap_or(0);
        let unchanged = val.get("unchanged").and_then(Value::as_u64).unwrap_or(0);
        let changed = val.get("changed").and_then(Value::as_u64).unwrap_or(0);
        let newly_esc = impact
            .get("would_newly_escalate")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let auto_app = impact
            .get("would_auto_approve")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let net = impact
            .get("net_escalation_delta")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let mut out = format!(
            "Policy Simulation Impact ({role})\n  Total Packets:        {total}\n  Unchanged:            {unchanged}\n  Changed:              {changed}\n  Would Newly Escalate: +{newly_esc}\n  Would Auto-Approve:   -{auto_app}\n  Net Escalation Delta: {net:+}\n"
        );
        if let Some(changes) = val.get("changes").and_then(Value::as_array)
            && !changes.is_empty()
        {
            out.push('\n');
            let rows: Vec<Vec<String>> = changes
                .iter()
                .map(|ch| {
                    let reasons = ch
                        .get("breach_reasons")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join("; ")
                        })
                        .unwrap_or_default();
                    vec![
                        ch.get("state_uri").and_then(Value::as_str).unwrap_or("-").to_owned(),
                        ch.get("packet_id").and_then(Value::as_str).unwrap_or("-").to_owned(),
                        ch.get("before").and_then(Value::as_str).unwrap_or("-").to_owned(),
                        ch.get("after").and_then(Value::as_str).unwrap_or("-").to_owned(),
                        if reasons.is_empty() { "-".to_owned() } else { reasons },
                    ]
                })
                .collect();
            out.push_str(&format_ascii_table(&["STATE_URI", "PACKET_ID", "BEFORE", "AFTER", "REASONS"], &rows));
        }
        return out;
    }

    // 4. State list (`{ states: [...] }`)
    if let Some(states) = val.get("states").and_then(Value::as_array) {
        if states.is_empty() {
            return "No state objects found.\n".to_owned();
        }
        let rows: Vec<Vec<String>> = states
            .iter()
            .map(|s| {
                vec![
                    s.get("status").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    s.get("state_uri").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    s.get("owner_role_uri").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    s.get("current_version")
                        .and_then(Value::as_u64)
                        .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                ]
            })
            .collect();
        return format_ascii_table(&["STATUS", "STATE_URI", "ROLE", "VERSION"], &rows);
    }

    // 5. Role list (`{ roles: [...] }`)
    if let Some(roles) = val.get("roles").and_then(Value::as_array) {
        if roles.is_empty() {
            return "No roles found.\n".to_owned();
        }
        let rows: Vec<Vec<String>> = roles
            .iter()
            .map(|r| {
                let humans = r
                    .get("escalation_human_dids")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let quorum = r
                    .get("quorum_required")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let ttl = r
                    .pointer("/policy/escalation_ttl")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let health = r
                    .pointer("/health/status")
                    .and_then(Value::as_str)
                    .unwrap_or("HEALTHY");
                vec![
                    r.get("role_uri").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    health.to_owned(),
                    quorum.to_string(),
                    humans.to_string(),
                    ttl.to_owned(),
                ]
            })
            .collect();
        return format_ascii_table(&["ROLE_URI", "HEALTH", "QUORUM", "HUMANS", "TTL"], &rows);
    }

    // 6. Admin audit (`{ entries: [...] }`)
    if let Some(entries) = val.get("entries").and_then(Value::as_array) {
        if entries.is_empty() {
            return "No audit entries found.\n".to_owned();
        }
        let rows: Vec<Vec<String>> = entries
            .iter()
            .map(|e| {
                vec![
                    e.get("timestamp").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    e.get("action").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    e.get("result").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    e.get("target").and_then(Value::as_str).unwrap_or("-").to_owned(),
                    e.get("actor_did").and_then(Value::as_str).unwrap_or("-").to_owned(),
                ]
            })
            .collect();
        return format_ascii_table(&["TIMESTAMP", "ACTION", "RESULT", "TARGET", "ACTOR_DID"], &rows);
    }

    // 7. DB stats (`{ actors: N, roles: N, states: { total, ... } }`)
    if let Some(states_obj) = val.get("states").and_then(Value::as_object)
        && val.get("actors").is_some()
    {
        let mut rows = vec![
            vec![
                "org_namespace".to_owned(),
                val.get("org_namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
            ],
            vec![
                "actors".to_owned(),
                val.get("actors").map_or_else(|| "0".to_owned(), Value::to_string),
            ],
            vec![
                "roles".to_owned(),
                val.get("roles").map_or_else(|| "0".to_owned(), Value::to_string),
            ],
            vec![
                "peers".to_owned(),
                val.get("peers").map_or_else(|| "0".to_owned(), Value::to_string),
            ],
            vec![
                "custom_schemas".to_owned(),
                val.get("custom_schemas")
                    .map_or_else(|| "0".to_owned(), Value::to_string),
            ],
        ];
        for (k, v) in states_obj {
            rows.push(vec![format!("states.{k}"), v.to_string()]);
        }
        return format_ascii_table(&["TABLE", "COUNT"], &rows);
    }

    serde_json::to_string_pretty(val).unwrap_or_default()
}

pub(crate) async fn run_role_action(action: RoleAction) -> Result<Value, CliFailure> {
    match action {
        RoleAction::List { url, token } => {
            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client.list_roles().await.map_err(CliFailure::from_sdk)
        }
        RoleAction::HotSwap {
            url,
            token,
            role_uri,
            human_dids,
            quorum,
            escalation_ttl,
            actor_seed_hex,
            keyring,
            key_id,
            passphrase,
        } => {
            if !is_valid_role_uri(&role_uri) {
                return Err(CliFailure::validation(format!(
                    "Invalid role URI '{role_uri}'."
                )));
            }
            for did in &human_dids {
                if !is_valid_did(did) {
                    return Err(CliFailure::validation(format!(
                        "Invalid --human-did '{did}'."
                    )));
                }
            }
            let (actor_did, actor_sk) = resolve_signing_identity(
                actor_seed_hex,
                keyring,
                key_id,
                passphrase,
                "--actor-seed-hex",
            )?;
            let mut payload = Map::new();
            payload.insert(
                "escalation_human_dids".to_owned(),
                Value::Array(human_dids.into_iter().map(Value::String).collect()),
            );
            if let Some(q) = quorum {
                payload.insert("quorum_required".to_owned(), Value::from(q));
            }
            if let Some(ttl) = escalation_ttl {
                if ttl.eq_ignore_ascii_case("clear") || ttl.eq_ignore_ascii_case("none") {
                    payload.insert("escalation_ttl".to_owned(), Value::Null);
                } else {
                    payload.insert("escalation_ttl".to_owned(), Value::String(ttl));
                }
            }
            let signed = sign_admin_action(
                &AdminAction {
                    actor_did,
                    action: AdminActionKind::RoleUpdate,
                    target: role_uri.clone(),
                    payload,
                    timestamp: Utc::now().to_rfc3339(),
                    signature: String::new(),
                },
                &actor_sk,
            )
            .map_err(|e| CliFailure::validation(e.to_string()))?;

            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client
                .hot_swap_role_humans(&role_uri, &signed)
                .await
                .map_err(CliFailure::from_sdk)
        }
    }
}

pub(crate) async fn run_admin_action(action: AdminCliAction) -> Result<Value, CliFailure> {
    match action {
        AdminCliAction::Action {
            url,
            token,
            action_file,
            kind,
            target,
            payload_file,
            actor_seed_hex,
            keyring,
            key_id,
            passphrase,
        } => {
            let signed = if let Some(path) = action_file {
                let raw = fs::read_to_string(&path).map_err(|e| {
                    CliFailure::validation(format!("Failed to read '{}': {e}", path.display()))
                })?;
                let val: Value = serde_json::from_str(&raw).map_err(|e| {
                    CliFailure::validation(format!("Invalid JSON in '{}': {e}", path.display()))
                })?;
                let action_val = val.get("admin_action").cloned().unwrap_or(val);
                serde_json::from_value::<AdminAction>(action_val)
                    .map_err(|e| CliFailure::validation(format!("Invalid AdminAction JSON: {e}")))?
            } else {
                let kind_str = kind.ok_or_else(|| {
                    CliFailure::validation("--kind is required unless --action-file is provided.")
                })?;
                let action_kind = parse_admin_action_kind(&kind_str)?;
                let target = target.ok_or_else(|| {
                    CliFailure::validation("--target is required unless --action-file is provided.")
                })?;
                let payload = if let Some(pf) = payload_file {
                    read_json_object(&pf)?
                } else {
                    Map::new()
                };
                let (actor_did, actor_sk) = resolve_signing_identity(
                    actor_seed_hex,
                    keyring,
                    key_id,
                    passphrase,
                    "--actor-seed-hex",
                )?;
                sign_admin_action(
                    &AdminAction {
                        actor_did,
                        action: action_kind,
                        target,
                        payload,
                        timestamp: Utc::now().to_rfc3339(),
                        signature: String::new(),
                    },
                    &actor_sk,
                )
                .map_err(|e| CliFailure::validation(e.to_string()))?
            };

            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client
                .execute_admin_action(&signed)
                .await
                .map_err(CliFailure::from_sdk)
        }
        AdminCliAction::Audit {
            url,
            token,
            limit,
            actor_did,
            action,
        } => {
            let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
            client
                .list_admin_audit(Some(limit), actor_did.as_deref(), action.as_deref())
                .await
                .map_err(CliFailure::from_sdk)
        }
    }
}

#[cfg(test)]
mod deck_open_tests {
    use serde_json::json;

    use super::{filter_items_by_query, validate_loopback_deck_url};

    #[test]
    fn loopback_deck_url_validation_allows_local_and_rejects_external_or_injection() {
        assert_eq!(
            validate_loopback_deck_url("http://127.0.0.1:8787").ok().as_deref(),
            Some("http://127.0.0.1:8787/deck")
        );
        assert_eq!(
            validate_loopback_deck_url("http://localhost:4110/deck/").ok().as_deref(),
            Some("http://localhost:4110/deck")
        );
        assert_eq!(
            validate_loopback_deck_url("http://[::1]:8787").ok().as_deref(),
            Some("http://[::1]:8787/deck")
        );
        assert!(validate_loopback_deck_url("https://example.com").is_err());
        assert!(validate_loopback_deck_url("http://192.168.1.5:8787").is_err());
        assert!(validate_loopback_deck_url("http://127.0.0.1:8787&calc").is_err());
        assert!(validate_loopback_deck_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn cli_query_filter_supports_multi_term_and_across_all_card_fields() {
        let payload = json!({
            "cards": [
                {
                    "state_uri": "state://acme/invoices/inv_1",
                    "owner_role_uri": "role://acme/accounts-payable",
                    "schema_uri": "schema://core/financial-commitment/v1",
                    "status": "ESCALATED",
                    "a2h_presentation": {
                        "headline": "Approve Vendor Invoice",
                        "summary": "Exceeds autonomous spend cap"
                    },
                    "breach_reasons": ["max_autonomous_spend_usd (1000)"],
                    "quorum": { "approved_by_dids": ["did:key:z5FbAlice"] },
                    "materialized_state": { "amount_usd": 5200, "counterparty_org": "Northwind" }
                },
                {
                    "state_uri": "state://acme/schedules/cal_2",
                    "owner_role_uri": "role://acme/ops",
                    "schema_uri": "schema://core/schedule-slot/v1",
                    "status": "ESCALATED",
                    "materialized_state": { "shift_minutes": 45 }
                }
            ]
        });

        let matched = filter_items_by_query(payload.clone(), "cards", Some("northwind 5200 z5fbalice"));
        assert_eq!(matched["cards"].as_array().map(Vec::len), Some(1));
        assert_eq!(matched["cards"][0]["state_uri"], "state://acme/invoices/inv_1");

        let by_schema = filter_items_by_query(payload.clone(), "cards", Some("schedule-slot 45"));
        assert_eq!(by_schema["cards"].as_array().map(Vec::len), Some(1));
        assert_eq!(by_schema["cards"][0]["state_uri"], "state://acme/schedules/cal_2");

        let empty = filter_items_by_query(payload, "cards", Some("   "));
        assert_eq!(empty["cards"].as_array().map(Vec::len), Some(2));
    }
}
