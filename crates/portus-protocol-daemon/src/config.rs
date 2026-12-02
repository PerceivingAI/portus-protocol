//! Declarative YAML/JSON node configuration loader with `extends`, `${ENV_VAR}` interpolation,
//! strict unknown-key rejection, and deterministic `bootstrap_node()`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use portus_protocol_core::contracts::{
    ActorNode, ActorType, IntentVerb, RoleContract, RolePolicy,
};
use portus_protocol_core::did::{generate_keypair, parse_signing_key_hex};
use portus_protocol_core::signer::sign_role_contract;
use portus_protocol_storage::{
    ActorRepository, DatabaseManager, FileKeyring, IdentityRepository, KeyHistoryRecord, KeyKind,
    KeyRecord, RoleRepository,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::errors::DaemonError;

/// Declarative node configuration (`config/*.yaml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortusNodeConfig {
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub protocol_version: Option<String>,
    #[serde(default)]
    pub org_namespace: Option<String>,
    #[serde(default)]
    pub tier: Option<u8>,
    #[serde(default)]
    pub node: Option<NodeSection>,
    #[serde(default)]
    pub daemon: DaemonSection,
    #[serde(default)]
    pub storage: StorageSection,
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub ui: UiSection,
    #[serde(default)]
    pub bridge: BridgeSection,
    #[serde(default)]
    pub schemas: BTreeMap<String, SchemaConfig>,
    #[serde(default)]
    pub actors: Vec<ActorConfig>,
    #[serde(default)]
    pub roles: Vec<RoleConfig>,
    #[serde(default)]
    pub federation: Option<FederationSection>,
    #[serde(default)]
    pub notifications: NotificationsSection,
    #[serde(default)]
    pub observability: ObservabilitySection,
}

impl PortusNodeConfig {
    /// Returns the configured `org_namespace` from either top-level `org_namespace`
    /// or nested `node.org_namespace`.
    ///
    /// # Errors
    /// Returns `DaemonError::Validation` if neither field is set.
    pub fn effective_org_namespace(&self) -> Result<&str, DaemonError> {
        if let Some(ns) = self.org_namespace.as_deref() {
            return Ok(ns);
        }
        if let Some(node) = &self.node {
            return Ok(&node.org_namespace);
        }
        Err(DaemonError::Validation(
            "Config must specify 'org_namespace' (or 'node.org_namespace').".to_owned(),
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    pub org_namespace: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// Default background escalation TTL sweep interval in seconds (`0` disables the sweeper).
pub const DEFAULT_TTL_SWEEP_INTERVAL_SECONDS: u64 = 30;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonSection {
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub default_max_autonomous_hops: Option<u32>,
    #[serde(default)]
    pub enforce_signatures: Option<bool>,
    #[serde(default)]
    pub allow_local_admin_unlock: Option<bool>,
    #[serde(default)]
    pub rotated_key_grace_seconds: Option<u64>,
    #[serde(default)]
    pub ttl_sweep_interval_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiSection {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeSection {
    #[serde(default)]
    pub email_enabled: bool,
    #[serde(default)]
    pub auto_upgrade_did_discovery: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaConfig {
    pub name: String,
    pub json_schema: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSection {
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub keyring_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub allow_local_admin_unlock: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorConfig {
    #[serde(alias = "key_id")]
    pub id: String,
    pub actor_type: ActorType,
    pub display_name: String,
    #[serde(default)]
    pub routing_endpoint: Option<String>,
    #[serde(default)]
    pub is_local: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    pub role_uri: String,
    #[serde(alias = "primary_agent_key_id")]
    pub primary_agent: String,
    #[serde(alias = "escalation_human_key_ids")]
    pub escalation_humans: Vec<String>,
    #[serde(default)]
    pub intermediary_agent_key_id: Option<String>,
    #[serde(default = "default_quorum")]
    pub quorum_required: u32,
    pub policy: RolePolicy,
}

const fn default_quorum() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerPinConfig {
    pub peer_did: String,
    pub org_namespace: String,
    pub root_public_key: String,
    #[serde(default)]
    pub role_uris: Vec<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub mirror_grant: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationSection {
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub relay_poll_interval_ms: Option<u64>,
    #[serde(default)]
    pub packet_clock_skew_seconds: Option<u64>,
    #[serde(default)]
    pub peer_rate_limit_per_minute: Option<u32>,
    #[serde(default)]
    pub peers: Vec<PeerPinConfig>,
}

/// Outbound notification webhook configuration (`notifications.webhooks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Target HTTPS (or opt-in HTTP) webhook URL validated by `PORTUS-SEC-003`.
    pub url: String,
    /// Optional event filter list (e.g. `["packet:escalated", "state:quorum_progress", "packet:rejected"]`).
    /// Empty defaults to `["packet:escalated", "state:quorum_progress", "packet:rejected"]`.
    #[serde(default)]
    pub events: Vec<String>,
    /// Optional urgency filter list (e.g. `["CRITICAL_INTERRUPT", "NEXT_BREAK"]`).
    /// Empty matches all urgencies.
    #[serde(default)]
    pub urgencies: Vec<String>,
    /// Optional environment variable name holding an HMAC-SHA256 shared secret
    /// (`X-Portus-Signature-256`). Raw secrets are never stored in YAML or SQLite.
    #[serde(default)]
    pub secret_env: Option<String>,
    /// Allow loopback/LAN webhook targets (default `false`; metadata/link-local always blocked).
    #[serde(default)]
    pub allow_private_endpoints: bool,
    /// HTTP timeout in seconds per attempt (default `5`, clamped `1..=30`).
    #[serde(default = "default_webhook_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Maximum delivery attempts including the initial try (default `3`, clamped `1..=5`).
    #[serde(default = "default_webhook_max_attempts")]
    pub max_attempts: u32,
}

const fn default_webhook_timeout_seconds() -> u64 {
    5
}

const fn default_webhook_max_attempts() -> u32 {
    3
}

/// Opt-in outbound notification configuration (`notifications:` in YAML; empty/disabled by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsSection {
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
}

/// Structured operational logging and optional Prometheus metrics configuration (`observability:` in YAML).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilitySection {
    /// Log format: `"json"` (default) or `"text"`.
    #[serde(default)]
    pub log_format: Option<String>,
    /// Log level: `"info"` (default), `"error"`, `"warn"`, `"debug"`, or `"off"`.
    #[serde(default)]
    pub log_level: Option<String>,
    /// Opt-in auth-gated Prometheus `GET /metrics` endpoint (default `false`).
    #[serde(default)]
    pub prometheus_enabled: bool,
}

fn interpolate_env_vars(raw: &str) -> Result<String, DaemonError> {
    let re = Regex::new(r"\$\{([A-Z0-9_]+)(?::-(.*?))?\}")
        .map_err(|e| DaemonError::Internal(e.to_string()))?;
    let mut missing = Vec::new();
    let result = re.replace_all(raw, |caps: &regex::Captures<'_>| {
        let var_name = &caps[1];
        if let Ok(val) = std::env::var(var_name) {
            val
        } else if let Some(default_val) = caps.get(2) {
            default_val.as_str().to_owned()
        } else {
            missing.push(var_name.to_owned());
            String::new()
        }
    });
    if !missing.is_empty() {
        return Err(DaemonError::Validation(format!(
            "Unresolved environment variable(s) in config: {}",
            missing.join(", ")
        )));
    }
    Ok(result.into_owned())
}

fn merge_json_values(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base_map), Value::Object(overlay_map)) => {
            for (k, v) in overlay_map {
                if k == "extends" {
                    continue;
                }
                if let Some(existing) = base_map.get_mut(&k) {
                    merge_json_values(existing, v);
                } else {
                    base_map.insert(k, v);
                }
            }
        }
        (slot, other) => {
            *slot = other;
        }
    }
}

const MAX_EXTENDS_DEPTH: usize = 16;

fn load_raw_config_value(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<Value, DaemonError> {
    if depth > MAX_EXTENDS_DEPTH {
        return Err(DaemonError::Validation(format!(
            "Config 'extends' nesting exceeds maximum depth ({MAX_EXTENDS_DEPTH})."
        )));
    }
    let canonical = fs::canonicalize(path).map_err(|e| {
        DaemonError::Validation(format!("Failed to resolve config '{}': {e}", path.display()))
    })?;
    if !visited.insert(canonical.clone()) {
        return Err(DaemonError::Validation(format!(
            "Cyclic 'extends' reference detected at '{}'.",
            canonical.display()
        )));
    }
    let raw = fs::read_to_string(&canonical).map_err(|e| {
        DaemonError::Validation(format!("Failed to read config '{}': {e}", canonical.display()))
    })?;
    let interpolated = interpolate_env_vars(&raw)?;
    let val: Value = if canonical.extension().is_some_and(|e| e == "json") {
        serde_json::from_str(&interpolated)
            .map_err(|e| DaemonError::Validation(format!("Invalid JSON config: {e}")))?
    } else {
        serde_yaml_ng::from_str(&interpolated)
            .map_err(|e| DaemonError::Validation(format!("Invalid YAML config: {e}")))?
    };

    if let Some(ext) = val.get("extends").and_then(Value::as_str) {
        let base_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
        let parent_path = base_dir.join(ext);
        let mut base = load_raw_config_value(&parent_path, visited, depth + 1)?;
        merge_json_values(&mut base, val);
        Ok(base)
    } else {
        Ok(val)
    }
}

/// Loads a YAML or JSON `PortusNodeConfig`, resolving `extends` inheritance, `${ENV_VAR}`
/// interpolation, and rejecting any unknown fields.
///
/// # Errors
/// Returns `DaemonError::Validation` if the file is unreadable, has missing env vars,
/// contains unknown keys, or fails deserialization.
pub fn load_node_config(path: impl AsRef<Path>) -> Result<PortusNodeConfig, DaemonError> {
    let mut visited = HashSet::new();
    let merged = load_raw_config_value(path.as_ref(), &mut visited, 0)?;
    serde_json::from_value(merged)
        .map_err(|e| DaemonError::Validation(format!("Invalid PortusNodeConfig: {e}")))
}

/// Result of deterministic node bootstrapping.
#[derive(Debug)]
pub struct BootstrappedNode {
    pub root_did: String,
    pub root_public_key_hex: String,
    pub actor_dids: BTreeMap<String, String>,
    pub roles: Vec<RoleContract>,
}

/// Deterministically initializes/bootstraps a node's encrypted keyring, `SQLite` actors,
/// key history, and signed `RoleContract`s from a `PortusNodeConfig`.
///
/// # Errors
/// Returns `DaemonError` if keyring creation, signing, or persistence fails.
#[allow(clippy::too_many_lines)]
pub fn bootstrap_node(
    config: &PortusNodeConfig,
    db: &DatabaseManager,
    keyring_path: impl AsRef<Path>,
    passphrase: &str,
) -> Result<BootstrappedNode, DaemonError> {
    let now_iso = Utc::now().to_rfc3339();
    let mut keyring = if keyring_path.as_ref().exists() {
        FileKeyring::load(&keyring_path, passphrase)?
    } else {
        let root_kp = generate_keypair();
        FileKeyring::create(
            &keyring_path,
            passphrase,
            vec![KeyRecord {
                key_id: "root".to_owned(),
                kind: KeyKind::Root,
                did: root_kp.did.clone(),
                public_key_hex: root_kp.public_key_hex.clone(),
                private_key_hex: root_kp.private_key_hex(),
                created_at: now_iso.clone(),
                rotated_from: None,
            }],
        )?
    };

    let root_rec = keyring
        .get_key("root")
        .ok_or_else(|| DaemonError::Internal("Keyring missing 'root' key.".to_owned()))?
        .clone();
    let root_signing_key = parse_signing_key_hex(&root_rec.private_key_hex)
        .map_err(|e| DaemonError::Internal(e.to_string()))?;

    let org_namespace = config.effective_org_namespace()?.to_owned();
    let identity_repo = IdentityRepository::new(db.clone());
    identity_repo.set_meta("org_namespace", &org_namespace)?;
    identity_repo.set_meta("root_did", &root_rec.did)?;
    identity_repo.set_meta("root_public_key", &root_rec.public_key_hex)?;
    let ttl_sweep_secs = config
        .daemon
        .ttl_sweep_interval_seconds
        .unwrap_or(DEFAULT_TTL_SWEEP_INTERVAL_SECONDS);
    identity_repo.set_meta("ttl_sweep_interval_seconds", &ttl_sweep_secs.to_string())?;
    for wh in &config.notifications.webhooks {
        if !portus_protocol_core::validation::is_valid_peer_endpoint_url(&wh.url) {
            return Err(DaemonError::Validation(format!(
                "Disallowed notification webhook URL '{}' (PORTUS-SEC-003).",
                wh.url
            )));
        }
    }
    let webhooks_json = serde_json::to_string(&config.notifications.webhooks)
        .map_err(|e| DaemonError::Validation(e.to_string()))?;
    identity_repo.set_meta("notification_webhooks_json", &webhooks_json)?;
    identity_repo.set_meta("ui_enabled", if config.ui.enabled { "true" } else { "false" })?;
    identity_repo.set_meta(
        "bridge_email_enabled",
        if config.bridge.email_enabled {
            "true"
        } else {
            "false"
        },
    )?;
    identity_repo.set_meta(
        "bridge_auto_upgrade_did_discovery",
        if config.bridge.auto_upgrade_did_discovery {
            "true"
        } else {
            "false"
        },
    )?;
    let log_format = config
        .observability
        .log_format
        .as_deref()
        .unwrap_or("json")
        .to_ascii_lowercase();
    if !matches!(log_format.as_str(), "json" | "text") {
        return Err(DaemonError::Validation(format!(
            "Invalid observability.log_format '{log_format}'. Expected 'json' or 'text'."
        )));
    }
    let log_level = config
        .observability
        .log_level
        .as_deref()
        .unwrap_or("info")
        .to_ascii_lowercase();
    if !matches!(log_level.as_str(), "off" | "error" | "warn" | "info" | "debug") {
        return Err(DaemonError::Validation(format!(
            "Invalid observability.log_level '{log_level}'. Expected 'off', 'error', 'warn', 'info', or 'debug'."
        )));
    }
    identity_repo.set_meta("observability_log_format", &log_format)?;
    identity_repo.set_meta("observability_log_level", &log_level)?;
    identity_repo.set_meta(
        "observability_prometheus_enabled",
        if config.observability.prometheus_enabled {
            "true"
        } else {
            "false"
        },
    )?;
    identity_repo.record_key_history(&KeyHistoryRecord {
        key_id: "root".to_owned(),
        did: root_rec.did.clone(),
        kind: KeyKind::Root,
        public_key_hex: root_rec.public_key_hex.clone(),
        valid_from: root_rec.created_at.clone(),
        valid_to: None,
        rotation_signature: None,
    })?;

    let actor_repo = ActorRepository::new(db.clone());
    let mut actor_dids = BTreeMap::new();
    for actor_cfg in &config.actors {
        let key_rec = if let Some(existing) = keyring.get_key(&actor_cfg.id) {
            existing.clone()
        } else {
            let kp = generate_keypair();
            let rec = KeyRecord {
                key_id: actor_cfg.id.clone(),
                kind: match actor_cfg.actor_type {
                    ActorType::Human => KeyKind::Human,
                    ActorType::Agent => KeyKind::Agent,
                },
                did: kp.did.clone(),
                public_key_hex: kp.public_key_hex.clone(),
                private_key_hex: kp.private_key_hex(),
                created_at: now_iso.clone(),
                rotated_from: None,
            };
            keyring.add_key(rec.clone())?;
            rec
        };

        actor_repo.upsert_actor(&ActorNode {
            did: key_rec.did.clone(),
            actor_type: actor_cfg.actor_type,
            display_name: actor_cfg.display_name.clone(),
            public_key_ed25519: key_rec.public_key_hex.clone(),
            routing_endpoint: actor_cfg
                .routing_endpoint
                .clone()
                .unwrap_or_else(|| format!("local://{}", actor_cfg.id)),
            is_local: actor_cfg.is_local.unwrap_or(true),
            active: true,
            created_at: key_rec.created_at.clone(),
        })?;
        identity_repo.record_key_history(&KeyHistoryRecord {
            key_id: key_rec.key_id.clone(),
            did: key_rec.did.clone(),
            kind: key_rec.kind,
            public_key_hex: key_rec.public_key_hex.clone(),
            valid_from: key_rec.created_at.clone(),
            valid_to: None,
            rotation_signature: None,
        })?;
        actor_dids.insert(actor_cfg.id.clone(), key_rec.did);
    }

    let role_repo = RoleRepository::new(db.clone());
    let mut signed_roles = Vec::with_capacity(config.roles.len());
    for role_cfg in &config.roles {
        let primary_did = actor_dids
            .get(&role_cfg.primary_agent)
            .cloned()
            .ok_or_else(|| {
                DaemonError::Validation(format!(
                    "Role '{}' references unknown primary_agent '{}'.",
                    role_cfg.role_uri, role_cfg.primary_agent
                ))
            })?;
        let mut human_dids = Vec::with_capacity(role_cfg.escalation_humans.len());
        for h_id in &role_cfg.escalation_humans {
            let did = actor_dids.get(h_id).cloned().ok_or_else(|| {
                DaemonError::Validation(format!(
                    "Role '{}' references unknown escalation human '{}'.",
                    role_cfg.role_uri, h_id
                ))
            })?;
            human_dids.push(did);
        }
        let mut policy = role_cfg.policy.clone();
        if policy.allowed_intents.is_empty() {
            policy.allowed_intents = vec![IntentVerb::Propose, IntentVerb::Query];
        }
        if let Some(ref intermediary_id) = role_cfg.intermediary_agent_key_id {
            let inter_did = actor_dids.get(intermediary_id).cloned().ok_or_else(|| {
                DaemonError::Validation(format!(
                    "Role '{}' references unknown intermediary_agent_key_id '{}'.",
                    role_cfg.role_uri, intermediary_id
                ))
            })?;
            policy.intermediary_agent_did = Some(inter_did);
        }
        let unsigned = RoleContract {
            role_uri: role_cfg.role_uri.clone(),
            org_namespace: org_namespace.clone(),
            primary_agent_did: primary_did,
            escalation_human_dids: human_dids,
            quorum_required: role_cfg.quorum_required,
            policy,
            updated_at: now_iso.clone(),
            org_root_signature: String::new(),
        };
        let signed = sign_role_contract(&unsigned, &root_signing_key)
            .map_err(|e| DaemonError::Validation(e.to_string()))?;
        role_repo.upsert_role(&signed)?;
        signed_roles.push(signed);
    }

    // Persist declarative custom schemas (`config.schemas`)
    let schema_repo = portus_protocol_storage::SchemaRepository::new(db.clone());
    for (schema_uri, schema_cfg) in &config.schemas {
        if !portus_protocol_core::validation::is_valid_schema_uri(schema_uri) {
            return Err(DaemonError::Validation(format!(
                "Invalid custom schema URI '{schema_uri}' in config."
            )));
        }
        let check = portus_protocol_core::json_schema::validate_declarative_json_schema_definition(
            &schema_cfg.json_schema,
            "json_schema",
        );
        if !check.valid {
            return Err(DaemonError::Validation(format!(
                "Invalid declarative JSON Schema '{schema_uri}': {}",
                check.summary()
            )));
        }
        schema_repo.upsert_schema(
            schema_uri,
            &schema_cfg.name,
            &schema_cfg.json_schema,
            &now_iso,
        )?;
    }

    // Persist pinned federation peers (`config.federation.peers`)
    if let Some(ref fed) = config.federation {
        let peer_repo = portus_protocol_storage::PeerTrustRepository::new(db.clone());
        for peer in &fed.peers {
            if !portus_protocol_core::validation::is_valid_did(&peer.peer_did) {
                return Err(DaemonError::Validation(format!(
                    "Invalid pinned peer_did '{}'.",
                    peer.peer_did
                )));
            }
            if !portus_protocol_core::did::key_matches_did(&peer.root_public_key, &peer.peer_did) {
                return Err(DaemonError::Validation(format!(
                    "Pinned peer '{}' root_public_key does not match peer_did.",
                    peer.peer_did
                )));
            }
            if let Some(ref ep) = peer.endpoint
                && !portus_protocol_core::validation::is_valid_peer_endpoint_url(ep)
            {
                return Err(DaemonError::Validation(format!(
                    "Pinned peer '{}' has disallowed endpoint URL '{ep}'.",
                    peer.peer_did
                )));
            }
            let status = match peer.status.as_deref().unwrap_or("TRUSTED") {
                "TRUSTED" => portus_protocol_core::contracts::PeerTrustStatus::Trusted,
                "PENDING" => portus_protocol_core::contracts::PeerTrustStatus::Pending,
                "REVOKED" => portus_protocol_core::contracts::PeerTrustStatus::Revoked,
                other => {
                    return Err(DaemonError::Validation(format!(
                        "Invalid peer trust status '{other}' for '{}'.",
                        peer.peer_did
                    )));
                }
            };
            peer_repo.upsert_peer(&portus_protocol_storage::PeerTrustRecord {
                peer_did: peer.peer_did.clone(),
                org_namespace: peer.org_namespace.clone(),
                root_public_key: peer.root_public_key.clone(),
                role_uris: peer.role_uris.clone(),
                endpoint: peer.endpoint.clone(),
                status,
                trusted_at: Some(now_iso.clone()),
                expires_at: None,
                introduction_id: None,
                mirror_grant: peer.mirror_grant,
            })?;
        }
    }

    Ok(BootstrappedNode {
        root_did: root_rec.did,
        root_public_key_hex: root_rec.public_key_hex,
        actor_dids,
        roles: signed_roles,
    })
}
