//! Single static `portus` binary: JSON-native CLI with deterministic exit codes (`0`/`1`/`2`/`3`).

mod commands;
mod conformance;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use chrono::Utc;
use clap::{Parser, Subcommand};
use portus_protocol_core::PROTOCOL_VERSION;
use portus_protocol_core::capability::{
    CapabilityVerificationOptions, DelegateCapabilityParams, delegate_capability_token,
    issue_capability_token, verify_capability_token_detailed,
};
use portus_protocol_core::contracts::{CapabilityAttenuation, CapabilityClaim, IntentVerb};
use portus_protocol_core::did::{
    did_to_public_key, generate_keypair, keypair_from_seed_hex, parse_signing_key_hex,
};
use portus_protocol_daemon::{
    DEFAULT_TTL_SWEEP_INTERVAL_SECONDS, StateDaemon, StateDaemonOptions, WebhookConfig,
    bootstrap_node, load_node_config,
};
use portus_protocol_sdk::{PortusClient, SdkError};
use portus_protocol_storage::{DatabaseManager, FileKeyring, KeyKind, KeyRecord};
use std::sync::Arc;
use portus_protocol_transport::{
    DEFAULT_MAX_BODY_BYTES, LogFormat, LogLevel, PortusRelayConfig, PortusServerConfig,
    StructuredLogger, TransportMetrics, build_node_router, build_relay_router, spawn_event_logger,
    spawn_webhook_dispatcher_with_observability,
};
use serde_json::{Value, json};

/// Deterministic CLI exit codes (`PLAN_RS.md` Phase 5).
const EXIT_SUCCESS: u8 = 0;
const EXIT_RUNTIME: u8 = 1;
const EXIT_VALIDATION: u8 = 2;
const EXIT_PROTOCOL_REJECTION: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum OutputFormat {
    Json,
    Table,
}

#[derive(Debug, Parser)]
#[command(
    name = "portus-protocol",
    version = PROTOCOL_VERSION,
    about = "Portus Protocol v0.1.0 — single static daemon, relay, conformance runner, and agent CLI"
)]
struct Cli {
    /// Output format (`json` default for agents/scripts; `table` opt-in for human review).
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print protocol version and binary info as JSON.
    Version,
    /// Bootstrap `SQLite` database and encrypted `FileKeyring` from a YAML/JSON config.
    Init {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long, default_value = "portus.keyring.json")]
        keyring: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        /// Also install the bundled `portus-protocol` agent skill into detected agent skill directories.
        #[arg(long, default_value_t = false)]
        install_skill: bool,
    },
    /// Start the Portus HTTP/WS node daemon.
    Start {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long, default_value = "portus.keyring.json")]
        keyring: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8787)]
        port: u16,
        #[arg(long, default_value_t = false)]
        allow_local_admin_unlock: bool,
        /// Background escalation TTL sweep interval in seconds (`0` disables sweeper; defaults to node config or 30s).
        #[arg(long)]
        ttl_sweep_seconds: Option<u64>,
        /// Enable the opt-in embedded local Web Attention Deck UI (`/` and `/deck`, disabled by default).
        #[arg(long, default_value_t = false)]
        ui: bool,
        /// Structured log format written to stderr (`json` or `text`; defaults to node config or `json`).
        #[arg(long)]
        log_format: Option<String>,
        /// Structured log level (`off`, `error`, `warn`, `info`, or `debug`; defaults to node config or `info`).
        #[arg(long)]
        log_level: Option<String>,
        /// Enable the opt-in auth-gated Prometheus `GET /metrics` endpoint (disabled by default).
        #[arg(long, default_value_t = false)]
        prometheus: bool,
    },
    /// Manage or start a standalone untrusted ADR-023 store-and-forward relay.
    Relay {
        #[command(subcommand)]
        action: RelayAction,
    },
    /// Key generation and inspection utilities.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// UCAN capability token issuance, delegation, and verification.
    Capability {
        #[command(subcommand)]
        action: CapabilityAction,
    },
    /// Core payload schema listing and validation.
    Schema {
        #[command(subcommand)]
        action: SchemaAction,
    },
    /// Query state objects, heads, and ledgers from a running node.
    State {
        #[command(subcommand)]
        action: StateAction,
    },
    /// Discover and manage federated peer trust records.
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
    /// Read-only policy simulation against historical ledger entries.
    Policy {
        #[command(subcommand)]
        action: commands::PolicyAction,
    },
    /// Headless agent packet submission and inbox (poll or WebSocket stream).
    Agent {
        #[command(subcommand)]
        action: commands::AgentAction,
    },
    /// Human-in-the-loop Attention Deck inspection and zero-custody `ResolutionEnvelope` signing/resolution.
    Deck {
        #[command(subcommand)]
        action: commands::DeckAction,
    },
    /// Role listing and PTO human/quorum/TTL hot-swap (`PUT /v1/roles/<role_uri>/humans`).
    Role {
        #[command(subcommand)]
        action: commands::RoleAction,
    },
    /// Signed administrative actions (`ROLE_UPDATE`, `PEER_TRUST`, `KEY_ROTATE`) and audit log.
    Admin {
        #[command(subcommand)]
        action: commands::AdminCliAction,
    },
    /// Local `SQLite` database inspection and export utilities.
    Db {
        #[command(subcommand)]
        action: commands::DbAction,
    },
    /// Print or install the bundled `portus-protocol` agent skill (`SKILL.md`).
    Skill {
        #[command(subcommand)]
        action: commands::SkillAction,
    },
    /// Validate a declarative YAML/JSON node config file.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Execute wire conformance vectors from `spec/vectors/`.
    Conformance {
        #[arg(long, default_value = "spec/vectors")]
        vectors: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum RelayAction {
    /// Start an untrusted store-and-forward relay server.
    Start {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8790)]
        port: u16,
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
        /// Structured log format written to stderr (`json` or `text`).
        #[arg(long, default_value = "json")]
        log_format: String,
        /// Structured log level (`off`, `error`, `warn`, `info`, or `debug`).
        #[arg(long, default_value = "info")]
        log_level: String,
    },
}

#[derive(Debug, Subcommand)]
enum KeyAction {
    /// Generate a fresh ML-DSA-65 (FIPS 204) did:key keypair (or derive deterministically from --seed-hex).
    Generate {
        #[arg(long)]
        seed_hex: Option<String>,
    },
    /// Decode an ML-DSA-65 did:key URI into its 3,904-hex (1,952-byte) public key.
    Inspect {
        #[arg(long)]
        did: String,
    },
    /// List public key metadata in an encrypted `FileKeyring` (never prints private keys).
    List {
        #[arg(long, default_value = "portus.keyring.json")]
        keyring: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Generate or import a key directly into an encrypted `FileKeyring` (never prints private keys).
    Add {
        #[arg(long, default_value = "portus.keyring.json")]
        keyring: PathBuf,
        #[arg(long)]
        key_id: String,
        #[arg(long, default_value = "HUMAN")]
        kind: String,
        #[arg(long)]
        seed_hex: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum CapabilityAction {
    /// Issue a root-signed UCAN capability token.
    Issue {
        #[arg(long)]
        issuer_seed_hex: String,
        #[arg(long)]
        subject_did: String,
        #[arg(long, default_value = "*")]
        audience: String,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        with: String,
        #[arg(long, default_value = "*")]
        can: String,
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: i64,
    },
    /// Sub-delegate an existing capability token with monotonic attenuation.
    Delegate {
        #[arg(long)]
        parent_token: String,
        #[arg(long)]
        delegator_seed_hex: String,
        #[arg(long)]
        subject_did: String,
        #[arg(long)]
        with: String,
        #[arg(long)]
        can: String,
        #[arg(long, default_value_t = 1800)]
        ttl_seconds: i64,
    },
    /// Verify a compact UCAN capability token against role, state URI, and intent.
    Verify {
        #[arg(long)]
        token: String,
        #[arg(long)]
        role_uri: String,
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        intent: String,
        #[arg(long)]
        issuer_public_key: String,
    },
    /// Renew an existing root-issued capability token with a fresh expiration window.
    Renew {
        #[arg(long)]
        token: String,
        #[arg(long)]
        issuer_seed_hex: String,
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: i64,
    },
}

#[derive(Debug, Subcommand)]
enum SchemaAction {
    /// List built-in core schemas (and optional custom schemas from --db).
    List {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Fetch a schema manifest/definition from a running node (--url) or local database (--db).
    Get {
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Register a declarative custom JSON Schema into a local node database.
    Register {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Validate a JSON payload file against a built-in or registered custom schema URI.
    Validate {
        #[arg(long)]
        schema_uri: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum StateAction {
    /// List state objects from a Portus node.
    List {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        status: Option<String>,
        /// Free-text multi-term AND search across URIs, roles, schemas, status, and materialized state fields.
        #[arg(short = 'q', long)]
        query: Option<String>,
    },
    /// Fetch a state object by URI.
    Get {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        state_uri: String,
    },
    /// Fetch a lightweight state head by URI.
    Head {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        state_uri: String,
    },
    /// Fetch causal ledger history by URI.
    Ledger {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        state_uri: String,
    },
    /// Trigger pull-based ledger sync from a trusted remote peer (`POST /v1/ledger/sync`).
    Sync {
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        url: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        peer_did: String,
        #[arg(long)]
        state_uri: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_private_endpoints: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PeerAction {
    /// Discover and cryptographically verify a remote node's identity document.
    Discover {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        expected_did: Option<String>,
    },
    /// List all peers in the local `peer_trust` store.
    List {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
    },
    /// Add or update a peer record in the local `peer_trust` store.
    Add {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long)]
        peer_did: String,
        #[arg(long)]
        org: String,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long = "role")]
        role_uris: Vec<String>,
        #[arg(long, default_value_t = false)]
        mirror_grant: bool,
        #[arg(long, default_value = "PENDING")]
        status: String,
    },
    /// Mark an existing peer as TRUSTED (optionally updating `mirror_grant`).
    Trust {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long)]
        peer_did: String,
        #[arg(long)]
        mirror_grant: Option<bool>,
    },
    /// Revoke a peer in the local `peer_trust` store.
    Revoke {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long)]
        peer_did: String,
    },
    /// Remove a peer record from the local `peer_trust` store.
    Remove {
        #[arg(long, default_value = "portus.db")]
        db: PathBuf,
        #[arg(long)]
        peer_did: String,
    },
    /// Sign and submit an `IntroductionToken` to a remote node (`POST /v1/peers/introduce`).
    Introduce {
        #[arg(long)]
        url: String,
        #[arg(long)]
        issuer_seed_hex: String,
        #[arg(long)]
        subject_did: String,
        #[arg(long)]
        audience_did: String,
        #[arg(long)]
        org: String,
        #[arg(long = "role")]
        role_uris: Vec<String>,
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long, default_value_t = false)]
        mirror_grant: bool,
        #[arg(long, default_value_t = 86400)]
        ttl_seconds: i64,
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Validate a YAML/JSON node config file.
    Validate {
        #[arg(long)]
        file: PathBuf,
    },
}

struct CliFailure {
    exit_code: u8,
    error_code: String,
    message: String,
}

impl CliFailure {
    fn validation(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_VALIDATION,
            error_code: "PORTUS-E-VALIDATION".to_owned(),
            message: msg.into(),
        }
    }

    fn runtime(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_RUNTIME,
            error_code: "PORTUS-E-INTERNAL".to_owned(),
            message: msg.into(),
        }
    }

    fn protocol(msg: impl Into<String>) -> Self {
        Self::protocol_with_code("PORTUS-E-CAPABILITY", msg)
    }

    fn protocol_with_code(code: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_PROTOCOL_REJECTION,
            error_code: code.into(),
            message: msg.into(),
        }
    }

    fn from_sdk(err: SdkError) -> Self {
        match err {
            SdkError::InvalidUrl(m) => Self::validation(m),
            SdkError::Protocol { code, message, .. } => Self::protocol_with_code(
                code.unwrap_or_else(|| "PORTUS-E-CAPABILITY".to_owned()),
                message,
            ),
            SdkError::Network(m) | SdkError::Core(m) => Self::runtime(m),
        }
    }
}

pub(crate) fn resolve_passphrase(flag: Option<String>) -> Result<zeroize::Zeroizing<String>, CliFailure> {
    let pass = flag
        .or_else(|| std::env::var("PORTUS_KEYRING_PASSPHRASE").ok())
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| {
            CliFailure::validation(
                "Passphrase required via --passphrase or PORTUS_KEYRING_PASSPHRASE.",
            )
        })?;
    if pass.trim().is_empty() {
        return Err(CliFailure::validation("Keyring passphrase must not be empty."));
    }
    Ok(pass)
}

fn emit_json(value: &Value) {
    if let Ok(s) = serde_json::to_string_pretty(value) {
        println!("{s}");
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let code = if err.use_stderr() {
                EXIT_VALIDATION
            } else {
                EXIT_SUCCESS
            };
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    let format = cli.format;
    match run(cli).await {
        Ok(val) => {
            match format {
                OutputFormat::Json => emit_json(&val),
                OutputFormat::Table => print!("{}", commands::render_table_output(&val)),
            }
            ExitCode::from(EXIT_SUCCESS)
        }
        Err(fail) => {
            emit_json(&json!({
                "ok": false,
                "error": {
                    "code": fail.error_code,
                    "message": fail.message,
                }
            }));
            ExitCode::from(fail.exit_code)
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run(cli: Cli) -> Result<Value, CliFailure> {
    match cli.command {
        Commands::Version => Ok(json!({
            "ok": true,
            "binary": "portus-protocol",
            "protocol_version": PROTOCOL_VERSION,
        })),
        Commands::Init {
            config,
            db,
            keyring,
            passphrase,
            install_skill,
        } => {
            let pass = resolve_passphrase(passphrase)?;
            let cfg = load_node_config(&config).map_err(|e| CliFailure::validation(e.to_string()))?;
            let db_mgr =
                DatabaseManager::open(&db).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let boot = bootstrap_node(&cfg, &db_mgr, &keyring, pass.as_str())
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let installed_skill_paths = if install_skill {
                Some(commands::install_bundled_skill(None)?)
            } else {
                None
            };
            Ok(json!({
                "ok": true,
                "root_did": boot.root_did,
                "root_public_key_hex": boot.root_public_key_hex,
                "actors": boot.actor_dids,
                "roles_count": boot.roles.len(),
                "installed_skill_paths": installed_skill_paths,
            }))
        }
        Commands::Start {
            db,
            keyring,
            passphrase,
            host,
            port,
            allow_local_admin_unlock,
            ttl_sweep_seconds,
            ui,
            log_format,
            log_level,
            prometheus,
        } => {
            let pass = resolve_passphrase(passphrase)?;
            let db_mgr =
                DatabaseManager::open(&db).map_err(|e| CliFailure::runtime(e.to_string()))?;
            let kr = FileKeyring::load(&keyring, pass.as_str())
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let root = kr
                .get_key("root")
                .ok_or_else(|| CliFailure::runtime("Keyring missing 'root' key."))?;
            let root_sk = parse_signing_key_hex(&root.private_key_hex)
                .map_err(|e| CliFailure::runtime(e.to_string()))?;
            let id_repo = portus_protocol_storage::IdentityRepository::new(db_mgr.clone());
            let org_ns = id_repo
                .get_meta("org_namespace")
                .map_err(|e| CliFailure::runtime(e.to_string()))?
                .unwrap_or_else(|| "org://local".to_owned());
            let configured_sweep = id_repo
                .get_meta("ttl_sweep_interval_seconds")
                .map_err(|e| CliFailure::runtime(e.to_string()))?
                .and_then(|s| s.parse::<u64>().ok());
            let sweep_secs = ttl_sweep_seconds
                .or(configured_sweep)
                .unwrap_or(DEFAULT_TTL_SWEEP_INTERVAL_SECONDS);
            let ui_enabled = ui
                || id_repo
                    .get_meta("ui_enabled")
                    .map_err(|e| CliFailure::runtime(e.to_string()))?
                    .as_deref()
                    == Some("true");
            let bridge_email_enabled = id_repo
                .get_meta("bridge_email_enabled")
                .map_err(|e| CliFailure::runtime(e.to_string()))?
                .as_deref()
                == Some("true");
            let bridge_auto_upgrade_did_discovery = id_repo
                .get_meta("bridge_auto_upgrade_did_discovery")
                .map_err(|e| CliFailure::runtime(e.to_string()))?
                .as_deref()
                == Some("true");
            let webhooks: Vec<WebhookConfig> = id_repo
                .get_meta("notification_webhooks_json")
                .map_err(|e| CliFailure::runtime(e.to_string()))?
                .and_then(|raw| serde_json::from_str::<Vec<WebhookConfig>>(&raw).ok())
                .unwrap_or_default();
            let raw_fmt = log_format
                .or_else(|| id_repo.get_meta("observability_log_format").ok().flatten())
                .unwrap_or_else(|| "json".to_owned());
            let parsed_fmt = LogFormat::parse(&raw_fmt).ok_or_else(|| {
                CliFailure::validation(format!(
                    "Invalid --log-format '{raw_fmt}'. Expected 'json' or 'text'."
                ))
            })?;
            let raw_lvl = log_level
                .or_else(|| id_repo.get_meta("observability_log_level").ok().flatten())
                .unwrap_or_else(|| "info".to_owned());
            let parsed_lvl = LogLevel::parse(&raw_lvl).ok_or_else(|| {
                CliFailure::validation(format!(
                    "Invalid --log-level '{raw_lvl}'. Expected 'off', 'error', 'warn', 'info', or 'debug'."
                ))
            })?;
            let logger = StructuredLogger::new(parsed_fmt, parsed_lvl);
            let prometheus_enabled = prometheus
                || id_repo
                    .get_meta("observability_prometheus_enabled")
                    .map_err(|e| CliFailure::runtime(e.to_string()))?
                    .as_deref()
                    == Some("true");
            let transport_metrics = Arc::new(TransportMetrics::new());

            let daemon = StateDaemon::new(
                db_mgr,
                StateDaemonOptions {
                    enforce_signatures: true,
                    org_root_public_key: Some(root.public_key_hex.clone()),
                    org_root_private_key: Some(root_sk.clone()),
                    ..StateDaemonOptions::default()
                },
            );
            let _ttl_sweeper = if sweep_secs > 0 {
                Some(daemon.spawn_ttl_sweeper(std::time::Duration::from_secs(sweep_secs)))
            } else {
                None
            };
            let _event_logger = spawn_event_logger(&daemon, logger);
            let webhooks_count = webhooks.len();
            let _webhook_dispatcher = spawn_webhook_dispatcher_with_observability(
                &daemon,
                root.did.clone(),
                root_sk.clone(),
                webhooks,
                Some(logger),
                Some(Arc::clone(&transport_metrics)),
            );
            let cfg = PortusServerConfig {
                org_namespace: org_ns.clone(),
                node_did: root.did.clone(),
                root_public_key_hex: root.public_key_hex.clone(),
                root_signing_key: root_sk,
                allow_local_admin_unlock,
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                ip_rate_limit_per_minute: 300,
                peer_rate_limit_per_minute: 300,
                max_concurrent_requests: 128,
                ui_enabled,
                bridge_email_enabled,
                bridge_auto_upgrade_did_discovery,
                prometheus_enabled,
                metrics: Some(transport_metrics),
            };
            let app = build_node_router(daemon, cfg);
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .map_err(|e| CliFailure::validation(format!("Invalid bind address: {e}")))?;
            if allow_local_admin_unlock && !addr.ip().is_loopback() {
                return Err(CliFailure::validation(format!(
                    "Refusing --allow-local-admin-unlock on non-loopback bind address '{addr}'. Bind to 127.0.0.1 / ::1 or use UCAN bearer authentication."
                )));
            }
            if ui_enabled && !addr.ip().is_loopback() {
                return Err(CliFailure::validation(format!(
                    "Refusing --ui / ui.enabled=true on non-loopback bind address '{addr}'. Bind to 127.0.0.1 / ::1 to keep the local Attention Deck UI loopback-only."
                )));
            }
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| CliFailure::runtime(format!("Failed to bind {addr}: {e}")))?;
            logger.info(
                "daemon:started",
                &json!({
                    "listen_addr": addr.to_string(),
                    "org_namespace": org_ns,
                    "node_did": root.did,
                    "ui_enabled": ui_enabled,
                    "bridge_email_enabled": bridge_email_enabled,
                    "prometheus_enabled": prometheus_enabled,
                    "ttl_sweep_seconds": sweep_secs,
                    "webhooks_count": webhooks_count,
                }),
            );
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| CliFailure::runtime(e.to_string()))?;
            Ok(json!({ "ok": true }))
        }
        Commands::Relay {
            action:
                RelayAction::Start {
                    host,
                    port,
                    ttl,
                    log_format,
                    log_level,
                },
        } => {
            let parsed_fmt = LogFormat::parse(&log_format).ok_or_else(|| {
                CliFailure::validation(format!(
                    "Invalid --log-format '{log_format}'. Expected 'json' or 'text'."
                ))
            })?;
            let parsed_lvl = LogLevel::parse(&log_level).ok_or_else(|| {
                CliFailure::validation(format!(
                    "Invalid --log-level '{log_level}'. Expected 'off', 'error', 'warn', 'info', or 'debug'."
                ))
            })?;
            let logger = StructuredLogger::new(parsed_fmt, parsed_lvl);
            let app = build_relay_router(PortusRelayConfig {
                default_ttl_seconds: ttl,
                ..PortusRelayConfig::default()
            });
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .map_err(|e| CliFailure::validation(format!("Invalid bind address: {e}")))?;
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| CliFailure::runtime(format!("Failed to bind {addr}: {e}")))?;
            logger.info(
                "relay:started",
                &json!({
                    "listen_addr": addr.to_string(),
                    "default_ttl_seconds": ttl,
                }),
            );
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| CliFailure::runtime(e.to_string()))?;
            Ok(json!({ "ok": true }))
        }
        Commands::Key { action } => match action {
            KeyAction::Generate { seed_hex } => {
                let kp = match seed_hex {
                    Some(hex) => keypair_from_seed_hex(&hex)
                        .map_err(|e| CliFailure::validation(e.to_string()))?,
                    None => generate_keypair(),
                };
                Ok(json!({
                    "ok": true,
                    "did": kp.did,
                    "public_key_hex": kp.public_key_hex,
                    "private_key_hex": kp.private_key_hex().as_str(),
                }))
            }
            KeyAction::Inspect { did } => {
                let pk = did_to_public_key(&did)
                    .map_err(|e| CliFailure::validation(e.to_string()))?;
                Ok(json!({
                    "ok": true,
                    "did": did,
                    "public_key_hex": hex::encode(pk.as_slice()),
                }))
            }
            KeyAction::List {
                keyring,
                passphrase,
            } => {
                let pass = resolve_passphrase(passphrase)?;
                let kr = FileKeyring::load(&keyring, pass.as_str())
                    .map_err(|e| CliFailure::runtime(e.to_string()))?;
                let keys: Vec<Value> = kr
                    .list_keys()
                    .iter()
                    .map(|k| {
                        json!({
                            "key_id": k.key_id,
                            "kind": k.kind,
                            "did": k.did,
                            "public_key_hex": k.public_key_hex,
                            "created_at": k.created_at,
                            "rotated_from": k.rotated_from,
                        })
                    })
                    .collect();
                Ok(json!({
                    "ok": true,
                    "keyring": keyring.display().to_string(),
                    "keys": keys,
                }))
            }
            KeyAction::Add {
                keyring,
                key_id,
                kind,
                seed_hex,
                passphrase,
            } => {
                if key_id.trim().is_empty() {
                    return Err(CliFailure::validation("--key-id must not be empty."));
                }
                let parsed_kind = match kind.to_ascii_uppercase().as_str() {
                    "HUMAN" => KeyKind::Human,
                    "AGENT" => KeyKind::Agent,
                    "BRIDGE" => KeyKind::Bridge,
                    "ROOT" => KeyKind::Root,
                    other => {
                        return Err(CliFailure::validation(format!(
                            "Invalid --kind '{other}'. Expected HUMAN, AGENT, BRIDGE, or ROOT."
                        )));
                    }
                };
                let kp = match seed_hex {
                    Some(hex_seed) => keypair_from_seed_hex(&hex_seed)
                        .map_err(|e| CliFailure::validation(e.to_string()))?,
                    None => generate_keypair(),
                };
                let pass = resolve_passphrase(passphrase)?;
                let rec = KeyRecord {
                    key_id: key_id.clone(),
                    kind: parsed_kind,
                    did: kp.did.clone(),
                    public_key_hex: kp.public_key_hex.clone(),
                    private_key_hex: kp.private_key_hex(),
                    created_at: Utc::now().to_rfc3339(),
                    rotated_from: None,
                };
                if keyring.exists() {
                    let mut kr = FileKeyring::load(&keyring, pass.as_str())
                        .map_err(|e| CliFailure::runtime(e.to_string()))?;
                    if kr.get_key(&key_id).is_some() {
                        return Err(CliFailure::validation(format!(
                            "Key ID '{key_id}' already exists in '{}'.",
                            keyring.display()
                        )));
                    }
                    kr.add_key(rec.clone())
                        .map_err(|e| CliFailure::runtime(e.to_string()))?;
                } else {
                    FileKeyring::create(&keyring, pass.as_str(), vec![rec.clone()])
                        .map_err(|e| CliFailure::runtime(e.to_string()))?;
                }
                Ok(json!({
                    "ok": true,
                    "keyring": keyring.display().to_string(),
                    "key": {
                        "key_id": rec.key_id,
                        "kind": rec.kind,
                        "did": rec.did,
                        "public_key_hex": rec.public_key_hex,
                        "created_at": rec.created_at,
                    }
                }))
            }
        },
        Commands::Capability { action } => match action {
            CapabilityAction::Issue {
                issuer_seed_hex,
                subject_did,
                audience,
                role_uri,
                with,
                can,
                ttl_seconds,
            } => {
                let kp = keypair_from_seed_hex(&issuer_seed_hex)
                    .map_err(|e| CliFailure::validation(e.to_string()))?;
                let now = Utc::now().timestamp();
                let claim = CapabilityClaim {
                    iss: kp.did.clone(),
                    sub: subject_did,
                    aud: audience,
                    role_uri,
                    att: vec![CapabilityAttenuation {
                        with,
                        can,
                        nb: None,
                    }],
                    exp: now + ttl_seconds,
                    nbf: Some(now - 5),
                    prf: None,
                    sig: String::new(),
                };
                let token = issue_capability_token(&claim, &kp.signing_key())
                    .map_err(|e| CliFailure::validation(e.to_string()))?;
                Ok(json!({ "ok": true, "token": token }))
            }
            CapabilityAction::Delegate {
                parent_token,
                delegator_seed_hex,
                subject_did,
                with,
                can,
                ttl_seconds,
            } => {
                let sk = parse_signing_key_hex(&delegator_seed_hex)
                    .map_err(|e| CliFailure::validation(e.to_string()))?;
                let token = delegate_capability_token(&DelegateCapabilityParams {
                    parent_token: &parent_token,
                    delegator_key: &sk,
                    subject_did: &subject_did,
                    attenuations: vec![CapabilityAttenuation {
                        with,
                        can,
                        nb: None,
                    }],
                    ttl_seconds: Some(ttl_seconds),
                    exp: None,
                    nbf: None,
                    audience: None,
                    now_epoch_seconds: None,
                })
                .map_err(|e| CliFailure::protocol(e.to_string()))?;
                Ok(json!({ "ok": true, "token": token }))
            }
            CapabilityAction::Verify {
                token,
                role_uri,
                state_uri,
                intent,
                issuer_public_key,
            } => {
                let verb = IntentVerb::from_wire(&intent).ok_or_else(|| {
                    CliFailure::validation(format!("Invalid intent verb '{intent}'."))
                })?;
                let res = verify_capability_token_detailed(
                    &token,
                    &role_uri,
                    &state_uri,
                    verb,
                    Some(&issuer_public_key),
                    &CapabilityVerificationOptions::default(),
                );
                if !res.valid {
                    return Err(CliFailure::protocol(
                        res.reason
                            .unwrap_or_else(|| "Capability verification failed.".to_owned()),
                    ));
                }
                Ok(json!({
                    "ok": true,
                    "valid": true,
                    "delegation_depth": res.delegation_depth,
                }))
            }
            CapabilityAction::Renew {
                token,
                issuer_seed_hex,
                ttl_seconds,
            } => commands::run_capability_renew(&token, &issuer_seed_hex, ttl_seconds),
        },
        Commands::Schema { action } => match action {
            SchemaAction::List { db } => commands::run_schema_list(db.as_deref()),
            SchemaAction::Get {
                schema_uri,
                url,
                db,
            } => commands::run_schema_get(&schema_uri, url.as_deref(), db.as_deref()).await,
            SchemaAction::Register {
                db,
                schema_uri,
                name,
                file,
            } => commands::run_schema_register(&db, &schema_uri, &name, &file),
            SchemaAction::Validate {
                schema_uri,
                file,
                db,
            } => commands::run_schema_validate(&schema_uri, &file, db.as_deref()),
        },
        Commands::State { action } => match action {
            StateAction::List {
                url,
                token,
                status,
                query,
            } => {
                let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
                let res = client
                    .list_states(status.as_deref())
                    .await
                    .map_err(CliFailure::from_sdk)?;
                Ok(commands::filter_items_by_query(
                    res,
                    "states",
                    query.as_deref(),
                ))
            }
            StateAction::Get {
                url,
                token,
                state_uri,
            } => {
                let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
                client
                    .get_state(&state_uri)
                    .await
                    .map_err(CliFailure::from_sdk)
            }
            StateAction::Head { url, state_uri } => {
                let client = PortusClient::new(&url, None).map_err(CliFailure::from_sdk)?;
                client
                    .get_state_head(&state_uri)
                    .await
                    .map_err(CliFailure::from_sdk)
            }
            StateAction::Ledger { url, state_uri } => {
                let client = PortusClient::new(&url, None).map_err(CliFailure::from_sdk)?;
                client
                    .get_ledger(&state_uri)
                    .await
                    .map_err(CliFailure::from_sdk)
            }
            StateAction::Sync {
                url,
                token,
                peer_did,
                state_uri,
                endpoint,
                allow_private_endpoints,
            } => {
                let client = PortusClient::new(&url, token).map_err(CliFailure::from_sdk)?;
                client
                    .sync_ledger(
                        &peer_did,
                        &state_uri,
                        endpoint.as_deref(),
                        allow_private_endpoints,
                    )
                    .await
                    .map_err(CliFailure::from_sdk)
            }
        },
        Commands::Peer { action } => match action {
            PeerAction::Discover {
                endpoint,
                expected_did,
            } => {
                let client = PortusClient::new(&endpoint, None).map_err(CliFailure::from_sdk)?;
                let doc = client
                    .get_node(expected_did.as_deref())
                    .await
                    .map_err(CliFailure::from_sdk)?;
                serde_json::to_value(doc).map_err(|e| CliFailure::runtime(e.to_string()))
            }
            PeerAction::List { db } => commands::run_peer_list(&db),
            PeerAction::Add {
                db,
                peer_did,
                org,
                endpoint,
                role_uris,
                mirror_grant,
                status,
            } => commands::run_peer_add(
                &db,
                &peer_did,
                &org,
                endpoint,
                role_uris,
                mirror_grant,
                &status,
            ),
            PeerAction::Trust {
                db,
                peer_did,
                mirror_grant,
            } => commands::run_peer_trust(&db, &peer_did, mirror_grant),
            PeerAction::Revoke { db, peer_did } => commands::run_peer_revoke(&db, &peer_did),
            PeerAction::Remove { db, peer_did } => commands::run_peer_remove(&db, &peer_did),
            PeerAction::Introduce {
                url,
                issuer_seed_hex,
                subject_did,
                audience_did,
                org,
                role_uris,
                endpoint,
                mirror_grant,
                ttl_seconds,
                token,
            } => {
                commands::run_peer_introduce(
                    &url,
                    &issuer_seed_hex,
                    &subject_did,
                    &audience_did,
                    &org,
                    role_uris,
                    endpoint,
                    mirror_grant,
                    ttl_seconds,
                    token,
                )
                .await
            }
        },
        Commands::Policy { action } => commands::run_policy_action(action),
        Commands::Agent { action } => commands::run_agent_action(action).await,
        Commands::Deck { action } => commands::run_deck_action(action).await,
        Commands::Role { action } => commands::run_role_action(action).await,
        Commands::Admin { action } => commands::run_admin_action(action).await,
        Commands::Db { action } => commands::run_db_action(action),
        Commands::Skill { action } => commands::run_skill_action(action),
        Commands::Config {
            action: ConfigAction::Validate { file },
        } => {
            let cfg = load_node_config(&file).map_err(|e| CliFailure::validation(e.to_string()))?;
            let org_namespace = cfg
                .effective_org_namespace()
                .map_err(|e| CliFailure::validation(e.to_string()))?;
            Ok(json!({
                "ok": true,
                "org_namespace": org_namespace,
                "actors": cfg.actors.len(),
                "roles": cfg.roles.len(),
            }))
        }
        Commands::Conformance { vectors } => conformance::run_cli_conformance(&vectors),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_links_core_protocol_version() {
        assert_eq!(portus_protocol_core::PROTOCOL_VERSION, "0.1.0");
    }
}
