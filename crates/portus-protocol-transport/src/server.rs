//! HTTP REST + `WebSocket` server (`axum`) implementing all normative Portus `v0.1.0` routes.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{Extensions, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use portus_protocol_core::PROTOCOL_VERSION;
use portus_protocol_core::canonical::canonicalize_json;
use portus_protocol_core::contracts::{
    A2HUrgency, AdminAction, AdminActionKind, AdvertisedRoleManifest, AdvertisedSchemaManifest,
    IntentPacket, IntroductionToken, NodeIdentityDocument, NodeKeyHistoryEntry, PeerTrustStatus,
    ResolutionEnvelope, ResolvesToIntent, SCHEMA_DELIVERABLE_HANDOFF, SCHEMA_FINANCIAL_COMMITMENT,
    SCHEMA_SCHEDULE_SLOT, SCHEMA_TASK_NEGOTIATION,
};
use portus_protocol_core::did::did_to_public_key;
use portus_protocol_core::errors::PortusErrorCode;
use portus_protocol_core::json_schema::task_negotiation_json_schema;
use portus_protocol_core::signer::{
    IntroductionVerificationOptions, sign_node_identity, verify_introduction_token_value,
};
use portus_protocol_daemon::{
    DeckFilter, PacketProcessingOptions, ResolveEscalationParams, StateDaemon,
};
use portus_protocol_storage::{PeerTrustRecord, StateObjectStatus};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Semaphore;

use crate::mirror::{LedgerPage, import_committed_mirror_page};
use crate::security::{
    FixedWindowRateLimiter, apply_security_headers,
    authorize_control_or_read, check_csrf_origin, error_response, quota_error_response,
};

/// Configuration for `PortusHttpServer`.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct PortusServerConfig {
    pub org_namespace: String,
    pub node_did: String,
    pub root_public_key_hex: String,
    pub root_signing_key: SigningKey,
    pub allow_local_admin_unlock: bool,
    pub max_body_bytes: usize,
    pub ip_rate_limit_per_minute: u32,
    pub peer_rate_limit_per_minute: u32,
    pub max_concurrent_requests: usize,
    /// Opt-in embedded local Web Attention Deck UI (default `false`).
    pub ui_enabled: bool,
    /// Opt-in external legacy bridge adapter ingestion (`POST /v1/bridge/sync`, default `false`).
    pub bridge_email_enabled: bool,
    /// Whether legacy bridge auto-upgrades DID discovery (metadata exposed on `GET /v1/bridge/status`).
    pub bridge_auto_upgrade_did_discovery: bool,
}

impl std::fmt::Debug for PortusServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortusServerConfig")
            .field("org_namespace", &self.org_namespace)
            .field("node_did", &self.node_did)
            .field("allow_local_admin_unlock", &self.allow_local_admin_unlock)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("ui_enabled", &self.ui_enabled)
            .field("bridge_email_enabled", &self.bridge_email_enabled)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Clone)]
struct BridgeSyncSnapshot {
    synced_at: Option<String>,
    ingested_packets: usize,
    ingested_resolutions: usize,
}

#[derive(Clone)]
struct ServerState {
    daemon: StateDaemon,
    config: Arc<PortusServerConfig>,
    ip_limiter: FixedWindowRateLimiter,
    read_ip_limiter: FixedWindowRateLimiter,
    peer_limiter: FixedWindowRateLimiter,
    admission: Arc<Semaphore>,
    bridge_sync: Arc<std::sync::Mutex<BridgeSyncSnapshot>>,
}

const UI_INDEX_HTML: &str = include_str!("ui/index.html");
const UI_STYLES_CSS: &str = include_str!("ui/styles.css");
const UI_APP_JS: &str = include_str!("ui/app.js");

fn json_ok<T: Serialize>(value: &T) -> Response {
    let mut resp = (StatusCode::OK, Json(value)).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

fn json_created<T: Serialize>(value: &T) -> Response {
    let mut resp = (StatusCode::CREATED, Json(value)).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

fn client_ip(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
}

fn client_ip_key(extensions: &Extensions) -> String {
    client_ip(extensions).map_or_else(|| "local".to_owned(), |ip| ip.to_string())
}

fn builtin_schema_manifests() -> Vec<AdvertisedSchemaManifest> {
    let task_canon = canonicalize_json(task_negotiation_json_schema()).unwrap_or_default();
    let task_sha = hex::encode(Sha256::digest(task_canon.as_bytes()));
    vec![
        AdvertisedSchemaManifest {
            schema_uri: SCHEMA_FINANCIAL_COMMITMENT.to_owned(),
            name: "financial-commitment".to_owned(),
            sha256: hex::encode(Sha256::digest(SCHEMA_FINANCIAL_COMMITMENT.as_bytes())),
            declarative: false,
        },
        AdvertisedSchemaManifest {
            schema_uri: SCHEMA_SCHEDULE_SLOT.to_owned(),
            name: "schedule-slot".to_owned(),
            sha256: hex::encode(Sha256::digest(SCHEMA_SCHEDULE_SLOT.as_bytes())),
            declarative: false,
        },
        AdvertisedSchemaManifest {
            schema_uri: SCHEMA_DELIVERABLE_HANDOFF.to_owned(),
            name: "deliverable-handoff".to_owned(),
            sha256: hex::encode(Sha256::digest(SCHEMA_DELIVERABLE_HANDOFF.as_bytes())),
            declarative: false,
        },
        AdvertisedSchemaManifest {
            schema_uri: SCHEMA_TASK_NEGOTIATION.to_owned(),
            name: "task-negotiation".to_owned(),
            sha256: task_sha,
            declarative: true,
        },
    ]
}

/// Builds the signed `NodeIdentityDocument` for this server (`FINDING-03`: opt-in `advertise == Some(true)`
/// only, and `AdvertisedRoleManifest` intentionally omits `quorum_required`).
///
/// # Errors
/// Returns an error string if role/history query or signing fails.
pub fn build_signed_node_identity(
    daemon: &StateDaemon,
    config: &PortusServerConfig,
) -> Result<NodeIdentityDocument, String> {
    let roles = daemon.roles.list_roles().map_err(|e| e.to_string())?;
    let advertised_roles: Vec<AdvertisedRoleManifest> = roles
        .into_iter()
        .filter(|r| r.policy.advertise == Some(true))
        .map(|r| AdvertisedRoleManifest {
            role_uri: r.role_uri,
            primary_agent_did: r.primary_agent_did,
            allowed_intents: r.policy.allowed_intents,
            allowed_namespaces: r.policy.allowed_namespaces,
            accepted_schemas: None,
        })
        .collect();

    let history_rows = daemon
        .identity
        .get_keys_for_did(&config.node_did)
        .unwrap_or_default();
    let key_history = if history_rows.is_empty() {
        vec![NodeKeyHistoryEntry {
            did: config.node_did.clone(),
            public_key_hex: config.root_public_key_hex.clone(),
            valid_from: Utc::now().to_rfc3339(),
            valid_to: None,
        }]
    } else {
        history_rows
            .into_iter()
            .map(|h| NodeKeyHistoryEntry {
                did: h.did,
                public_key_hex: h.public_key_hex,
                valid_from: h.valid_from,
                valid_to: h.valid_to,
            })
            .collect()
    };

    let mut all_schemas = builtin_schema_manifests();
    if let Ok(custom) = daemon.schemas.list_schemas() {
        for rec in custom {
            all_schemas.push(AdvertisedSchemaManifest {
                schema_uri: rec.schema_uri,
                name: rec.name,
                sha256: rec.schema_digest,
                declarative: true,
            });
        }
    }

    let unsigned = NodeIdentityDocument {
        node_did: config.node_did.clone(),
        org_namespace: config.org_namespace.clone(),
        protocol_version: PROTOCOL_VERSION.to_owned(),
        root_public_key: config.root_public_key_hex.clone(),
        key_history,
        protocol_features: Some(vec![
            "a2a-discovery".to_owned(),
            "declarative-schemas".to_owned(),
            "untrusted-relay".to_owned(),
        ]),
        advertised_roles: Some(advertised_roles),
        schemas: Some(all_schemas),
        signature: String::new(),
    };

    sign_node_identity(&unsigned, &config.root_signing_key).map_err(|e| e.to_string())
}

/// Builds the full `axum::Router` for a Portus node daemon.
pub fn build_node_router(daemon: StateDaemon, config: PortusServerConfig) -> Router {
    let max_conc = config.max_concurrent_requests.max(1);
    let ip_limiter = FixedWindowRateLimiter::new(
        config.ip_rate_limit_per_minute,
        Duration::from_mins(1),
    );
    let read_ip_limiter = FixedWindowRateLimiter::new(
        config.ip_rate_limit_per_minute.saturating_mul(5),
        Duration::from_mins(1),
    );
    let peer_limiter = FixedWindowRateLimiter::new(
        config.peer_rate_limit_per_minute,
        Duration::from_mins(1),
    );
    let ui_enabled = config.ui_enabled;
    let state = ServerState {
        daemon,
        config: Arc::new(config),
        ip_limiter,
        read_ip_limiter,
        peer_limiter,
        admission: Arc::new(Semaphore::new(max_conc)),
        bridge_sync: Arc::new(std::sync::Mutex::new(BridgeSyncSnapshot::default())),
    };

    let max_body = state.config.max_body_bytes;
    let mut router = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/v1/node", get(handle_get_node))
        .route("/v1/schemas", get(handle_list_schemas))
        .route("/v1/schemas/{*uri}", get(handle_get_schema))
        .route("/v1/peers/introduce", post(handle_introduce_peer))
        .route("/v1/packets", post(handle_post_packet))
        .route("/v1/ledger/import", post(handle_import_ledger))
        .route("/v1/ledger/sync", post(handle_sync_ledger))
        .route("/v1/ledger/{*uri}", get(handle_get_ledger))
        .route("/v1/state", get(handle_list_states))
        .route("/v1/state/{*uri}", get(handle_get_state))
        .route("/v1/deck", get(handle_get_deck))
        .route("/v1/deck/resolve", post(handle_resolve_deck))
        .route("/v1/deck/{*uri}", get(handle_get_deck_card))
        .route("/v1/roles", get(handle_list_roles))
        .route("/v1/roles/{*uri}", put(handle_put_role_humans))
        .route("/v1/admin/action", post(handle_post_admin_action))
        .route("/v1/admin/audit", get(handle_get_admin_audit))
        .route("/v1/bridge/status", get(handle_bridge_status))
        .route("/v1/bridge/sync", post(handle_bridge_sync))
        .route("/v1/metrics/attention", get(handle_attention_metrics))
        .route("/v1/stream", get(handle_ws_stream));

    if ui_enabled {
        router = router
            .route("/", get(handle_ui_index))
            .route("/deck", get(handle_ui_index))
            .route("/ui/styles.css", get(handle_ui_styles))
            .route("/ui/app.js", get(handle_ui_script));
    }

    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            node_rate_limit_and_headers_middleware,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(max_body.saturating_add(1024)))
        .with_state(state)
}

async fn node_rate_limit_and_headers_middleware(
    State(st): State<ServerState>,
    req: Request,
    next: Next,
) -> Response {
    let is_healthz = req.method() == Method::GET && req.uri().path() == "/healthz";
    if is_healthz {
        let mut resp = next.run(req).await;
        apply_security_headers(resp.headers_mut());
        return resp;
    }

    let Ok(_permit) = st.admission.clone().try_acquire_owned() else {
        return quota_error_response("Server admission concurrency cap reached.", 1);
    };

    let ip_key = client_ip_key(req.extensions());
    let is_read = matches!(*req.method(), Method::GET | Method::HEAD);
    let rate_check = if is_read {
        st.read_ip_limiter.check(&ip_key)
    } else {
        st.ip_limiter.check(&ip_key)
    };
    if let Err(retry) = rate_check {
        return quota_error_response("Per-IP rate limit exceeded.", retry);
    }

    let is_ui_route = st.config.ui_enabled
        && req.method() == Method::GET
        && matches!(req.uri().path(), "/" | "/deck" | "/ui/styles.css" | "/ui/app.js");

    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut());
    if is_ui_route {
        resp.headers_mut().insert(
            axum::http::header::CONTENT_SECURITY_POLICY,
            axum::http::HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'",
            ),
        );
    }
    resp
}

async fn handle_healthz() -> Response {
    json_ok(&json!({ "status": "ok", "protocol_version": PROTOCOL_VERSION }))
}

async fn handle_get_node(State(st): State<ServerState>) -> Response {
    match build_signed_node_identity(&st.daemon, &st.config) {
        Ok(doc) => json_ok(&doc),
        Err(msg) => error_response(PortusErrorCode::Internal, msg),
    }
}

async fn handle_list_schemas(State(st): State<ServerState>) -> Response {
    let mut manifests = builtin_schema_manifests();
    if let Ok(custom) = st.daemon.schemas.list_schemas() {
        for rec in custom {
            manifests.push(AdvertisedSchemaManifest {
                schema_uri: rec.schema_uri,
                name: rec.name,
                sha256: rec.schema_digest,
                declarative: true,
            });
        }
    }
    json_ok(&json!({ "schemas": manifests }))
}

async fn handle_get_schema(State(st): State<ServerState>, Path(uri): Path<String>) -> Response {
    let normalized = uri.trim_start_matches('/');
    let manifests = builtin_schema_manifests();
    if let Some(found) = manifests.into_iter().find(|s| s.schema_uri == normalized) {
        let mut body = json!({ "manifest": found });
        if normalized == SCHEMA_TASK_NEGOTIATION
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("json_schema".to_owned(), task_negotiation_json_schema().clone());
        }
        return json_ok(&body);
    }
    if let Ok(Some(rec)) = st.daemon.schemas.get_schema(normalized) {
        let manifest = AdvertisedSchemaManifest {
            schema_uri: rec.schema_uri,
            name: rec.name,
            sha256: rec.schema_digest,
            declarative: true,
        };
        return json_ok(&json!({
            "manifest": manifest,
            "json_schema": rec.json_schema,
        }));
    }
    error_response(
        PortusErrorCode::NotFound,
        format!("Schema '{normalized}' not found."),
    )
}

#[derive(Deserialize)]
struct IntroducePeerBody {
    token: IntroductionToken,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    mirror_grant: Option<bool>,
}

#[allow(clippy::too_many_lines)]
async fn handle_introduce_peer(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }

    let Ok(req) = serde_json::from_slice::<IntroducePeerBody>(&body) else {
        return error_response(
            PortusErrorCode::Validation,
            "Malformed peer introduction request body.",
        );
    };

    // Check issuer is trusted and NOT revoked
    let issuer_peer = match st.daemon.peer_trust.get_peer(&req.token.iss) {
        Ok(p) => p,
        Err(e) => return error_response(PortusErrorCode::Internal, e.to_string()),
    };
    let is_self_root = req.token.iss == st.config.node_did;
    let pinned_root = if is_self_root {
        st.config.node_did.clone()
    } else {
        let Some(iss) = issuer_peer else {
            return error_response(
                PortusErrorCode::Trust,
                format!("Introduction issuer '{}' is not a trusted peer.", req.token.iss),
            );
        };
        if iss.status == PeerTrustStatus::Revoked {
            return error_response(
                PortusErrorCode::Revoked,
                format!("Introduction issuer '{}' is REVOKED.", req.token.iss),
            );
        }
        if iss.status != PeerTrustStatus::Trusted {
            return error_response(
                PortusErrorCode::Trust,
                format!("Introduction issuer '{}' is not TRUSTED.", req.token.iss),
            );
        }
        iss.peer_did
    };

    let Ok(token_val) = serde_json::to_value(&req.token) else {
        return error_response(PortusErrorCode::Validation, "Invalid IntroductionToken.");
    };
    let verify = verify_introduction_token_value(
        &token_val,
        &IntroductionVerificationOptions {
            pinned_root_did_or_key: &pinned_root,
            expected_audience_did: Some(&st.config.node_did),
            now_epoch_seconds: None,
            parent_tokens: &[],
        },
    );
    if !verify.valid {
        return error_response(
            PortusErrorCode::Signature,
            verify
                .reason
                .unwrap_or_else(|| "IntroductionToken verification failed.".to_owned()),
        );
    }

    // Bind root_public_key directly to token.sub and reject conflicting overwrites
    let Ok(sub_pk_bytes) = did_to_public_key(&req.token.sub) else {
        return error_response(PortusErrorCode::Validation, "Invalid token.sub did:key.");
    };
    let sub_pk_hex = hex::encode(sub_pk_bytes);

    if let Ok(Some(existing)) = st.daemon.peer_trust.get_peer(&req.token.sub) {
        if existing.status == PeerTrustStatus::Revoked {
            return error_response(
                PortusErrorCode::Revoked,
                format!("Peer '{}' is REVOKED and cannot be re-introduced.", req.token.sub),
            );
        }
        if existing.root_public_key != sub_pk_hex || existing.org_namespace != req.token.org_namespace {
            return error_response(
                PortusErrorCode::Conflict,
                format!("Conflicting peer trust record already exists for '{}'.", req.token.sub),
            );
        }
    }

    if let Some(ref ep) = req.endpoint
        && let Err(msg) = crate::security::validate_outbound_url(ep)
    {
        return error_response(PortusErrorCode::Validation, msg);
    }

    // Security invariant: only authenticated control/admin callers may grant `mirror_grant: true`
    let mirror_grant = if req.mirror_grant.unwrap_or(false) {
        authorize_control_or_read(
            &headers,
            client_ip(&extensions),
            st.config.allow_local_admin_unlock,
            &st.daemon,
        )
        .is_ok()
    } else {
        false
    };

    let now_iso = Utc::now().to_rfc3339();
    let expires_at = chrono::DateTime::from_timestamp(req.token.exp, 0).map(|dt| dt.to_rfc3339());
    let record = PeerTrustRecord {
        peer_did: req.token.sub.clone(),
        org_namespace: req.token.org_namespace.clone(),
        root_public_key: sub_pk_hex,
        role_uris: req.token.role_uris.clone(),
        endpoint: req.endpoint,
        status: PeerTrustStatus::Trusted,
        trusted_at: Some(now_iso),
        expires_at,
        introduction_id: Some(req.token.iss),
        mirror_grant,
    };
    if let Err(e) = st.daemon.peer_trust.upsert_peer(&record) {
        return error_response(PortusErrorCode::Internal, e.to_string());
    }

    json_created(&json!({ "accepted": true, "peer": record }))
}

async fn handle_post_packet(
    State(st): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }

    let Ok(packet) = serde_json::from_slice::<IntentPacket>(&body) else {
        return error_response(
            PortusErrorCode::Validation,
            "Malformed IntentPacket JSON body.",
        );
    };

    match st
        .daemon
        .process_packet(&packet, &PacketProcessingOptions::default())
    {
        Ok(res) => json_ok(&json!({
            "accepted": res.accepted,
            "enforced_intent": res.enforced_packet.intent,
            "within_bounds": res.policy_result.within_bounds,
            "breach_reasons": res.policy_result.breach_reasons,
            "state": res.state_object,
            "packet_id": res.enforced_packet.packet_id,
        })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

async fn handle_import_ledger(
    State(st): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }

    let Ok(page) = serde_json::from_slice::<LedgerPage>(&body) else {
        return error_response(PortusErrorCode::Validation, "Malformed LedgerPage JSON body.");
    };

    // Apply verified-peer rate limit BEFORE replaying and mutating SQLite
    let now_iso = Utc::now().to_rfc3339();
    if st
        .daemon
        .peer_trust
        .is_trusted_peer(&page.peer_did, &now_iso)
        .unwrap_or(false)
        && let Err(retry) = st.peer_limiter.check(&page.peer_did)
    {
        return quota_error_response("Verified peer rate limit exceeded.", retry);
    }

    match import_committed_mirror_page(&st.daemon, &page, true) {
        Ok(mirror) => json_ok(&json!({ "imported": true, "mirror": mirror })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

#[derive(Deserialize)]
struct SyncLedgerBody {
    peer_did: String,
    state_uri: String,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    allow_private_endpoints: Option<bool>,
}

async fn handle_sync_ledger(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let Ok(req) = serde_json::from_slice::<SyncLedgerBody>(&body) else {
        return error_response(
            PortusErrorCode::Validation,
            "Sync request body must be JSON with 'peer_did' and 'state_uri'.",
        );
    };
    if !portus_protocol_core::validation::is_valid_did(&req.peer_did) {
        return error_response(
            PortusErrorCode::Validation,
            format!("Invalid peer_did '{}'.", req.peer_did),
        );
    }
    if !portus_protocol_core::validation::is_valid_state_uri(&req.state_uri) {
        return error_response(
            PortusErrorCode::Validation,
            format!("Invalid state_uri '{}'.", req.state_uri),
        );
    }

    let now_iso = Utc::now().to_rfc3339();
    let peer = match st.daemon.peer_trust.get_peer(&req.peer_did) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return error_response(
                PortusErrorCode::Trust,
                format!("Peer '{}' is not registered in peer_trust.", req.peer_did),
            );
        }
        Err(e) => return error_response(PortusErrorCode::Internal, e.to_string()),
    };
    if !st
        .daemon
        .peer_trust
        .is_trusted_peer(&req.peer_did, &now_iso)
        .unwrap_or(false)
    {
        return error_response(
            PortusErrorCode::Trust,
            format!("Peer '{}' is not currently trusted.", req.peer_did),
        );
    }
    if !peer.mirror_grant {
        return error_response(
            PortusErrorCode::Trust,
            format!("Peer '{}' does not hold a mirror_grant.", req.peer_did),
        );
    }

    let Some(endpoint) = req.endpoint.as_deref().or(peer.endpoint.as_deref()) else {
        return error_response(
            PortusErrorCode::Validation,
            format!("No endpoint provided or stored for peer '{}'.", req.peer_did),
        );
    };
    if let Err(msg) = crate::security::validate_outbound_url(endpoint) {
        return error_response(PortusErrorCode::Validation, msg);
    }

    let peer_client = crate::peer_client::PortusPeerClient::new_with_private_endpoints(
        req.allow_private_endpoints.unwrap_or(false),
    );
    let page = match peer_client.fetch_ledger_page(endpoint, &req.state_uri).await {
        Ok(p) => p,
        Err(msg) => return error_response(PortusErrorCode::Internal, msg),
    };
    if page.peer_did != req.peer_did || page.state_uri != req.state_uri {
        return error_response(
            PortusErrorCode::Trust,
            "Fetched LedgerPage peer_did or state_uri does not match sync request.",
        );
    }

    match import_committed_mirror_page(&st.daemon, &page, true) {
        Ok(mirror) => json_ok(&json!({ "synced": true, "mirror": mirror })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

#[derive(Deserialize)]
struct LedgerQuery {
    #[serde(default)]
    format: Option<String>,
}

async fn handle_get_ledger(
    State(st): State<ServerState>,
    Path(uri): Path<String>,
    Query(q): Query<LedgerQuery>,
) -> Response {
    let state_uri = uri.trim_start_matches('/');
    if q.format.as_deref() == Some("page") {
        let state_obj = match st.daemon.ledger.get_state_object(state_uri) {
            Ok(Some(s)) => s,
            Ok(None) => {
                return error_response(
                    PortusErrorCode::NotFound,
                    format!("State '{state_uri}' not found."),
                );
            }
            Err(e) => return error_response(PortusErrorCode::Internal, e.to_string()),
        };
        let entries = match st.daemon.ledger.get_ledger_history(state_uri) {
            Ok(e) => e,
            Err(e) => return error_response(PortusErrorCode::Internal, e.to_string()),
        };
        let packets: Vec<IntentPacket> = entries.into_iter().map(|entry| entry.packet).collect();
        let digest = match portus_protocol_storage::compute_state_digest(&state_obj.materialized_state) {
            Ok(d) => d,
            Err(e) => return error_response(PortusErrorCode::Internal, e.to_string()),
        };
        let unsigned = LedgerPage {
            state_uri: state_obj.state_uri,
            peer_did: st.config.node_did.clone(),
            owner_role_uri: state_obj.owner_role_uri,
            from_version: 1,
            to_version: state_obj.current_version,
            state_digest: digest,
            packets,
            signature: String::new(),
        };
        return match crate::mirror::sign_ledger_page(&unsigned, &st.config.root_signing_key) {
            Ok(signed) => json_ok(&signed),
            Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
        };
    }

    match st.daemon.ledger.get_ledger_history(state_uri) {
        Ok(entries) => {
            let head = st.daemon.ledger.get_state_head(state_uri).ok().flatten();
            json_ok(&json!({
                "state_uri": state_uri,
                "head": head,
                "entries": entries,
            }))
        }
        Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
    }
}

#[derive(Deserialize)]
struct StateQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    head: Option<String>,
}

async fn handle_list_states(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(q): Query<StateQuery>,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let filter = q.status.as_deref().and_then(StateObjectStatus::from_wire);
    match st.daemon.ledger.list_state_objects(filter) {
        Ok(states) => json_ok(&json!({ "states": states })),
        Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
    }
}

async fn handle_get_state(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Path(uri): Path<String>,
    Query(q): Query<StateQuery>,
) -> Response {
    let trimmed = uri.trim_start_matches('/');
    // Public head endpoint: `/v1/state/<uri>/head` or `?head=1`
    if let Some(state_uri) = trimmed.strip_suffix("/head") {
        return match st.daemon.ledger.get_state_head(state_uri) {
            Ok(Some(head)) => json_ok(&head),
            Ok(None) => error_response(
                PortusErrorCode::NotFound,
                format!("State '{state_uri}' not found."),
            ),
            Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
        };
    }
    if q.head.as_deref() == Some("1") || q.head.as_deref() == Some("true") {
        return match st.daemon.ledger.get_state_head(trimmed) {
            Ok(Some(head)) => json_ok(&head),
            Ok(None) => error_response(
                PortusErrorCode::NotFound,
                format!("State '{trimmed}' not found."),
            ),
            Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
        };
    }

    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }

    match st.daemon.ledger.get_state_object(trimmed) {
        Ok(Some(obj)) => json_ok(&obj),
        Ok(None) => match st.daemon.ledger.get_mirrored_state(trimmed) {
            Ok(Some(mirror)) => json_ok(&mirror),
            Ok(None) => error_response(
                PortusErrorCode::NotFound,
                format!("State '{trimmed}' not found."),
            ),
            Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
        },
        Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DeckQuery {
    #[serde(default)]
    human_did: Option<String>,
    #[serde(default)]
    intermediary_agent_did: Option<String>,
    #[serde(default)]
    role_uri: Option<String>,
    #[serde(default)]
    urgency: Option<String>,
}

fn parse_urgency_filter(raw: &str) -> Option<A2HUrgency> {
    match raw.to_ascii_uppercase().as_str() {
        "CRITICAL_INTERRUPT" => Some(A2HUrgency::CriticalInterrupt),
        "NEXT_BREAK" => Some(A2HUrgency::NextBreak),
        "AMBIENT_DIGEST" => Some(A2HUrgency::AmbientDigest),
        _ => None,
    }
}

fn decode_percent_uri(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
            && let Ok(val) = u8::try_from((hi << 4) | lo)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_owned())
}

async fn handle_get_deck(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(q): Query<DeckQuery>,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let urgency = match q.urgency.as_deref() {
        None => None,
        Some(raw) => {
            let Some(parsed) = parse_urgency_filter(raw) else {
                return error_response(
                    PortusErrorCode::Validation,
                    format!(
                        "Invalid urgency filter '{raw}'. Expected CRITICAL_INTERRUPT, NEXT_BREAK, or AMBIENT_DIGEST."
                    ),
                );
            };
            Some(parsed)
        }
    };
    let filter = DeckFilter {
        human_did: q.human_did,
        intermediary_agent_did: q.intermediary_agent_did,
        role_uri: q.role_uri,
        urgency,
    };
    match st.daemon.list_hydrated_deck(&filter, None) {
        Ok(cards) => json_ok(&json!({ "cards": cards })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

async fn handle_get_deck_card(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Path(uri): Path<String>,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let state_uri = decode_percent_uri(uri.trim_start_matches('/'));
    match st.daemon.get_hydrated_deck_card(&state_uri, None) {
        Ok(Some(card)) => json_ok(&card),
        Ok(None) => error_response(
            PortusErrorCode::NotFound,
            format!("Escalated Attention Deck card '{state_uri}' not found."),
        ),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

#[derive(Deserialize)]
struct DeckResolveBody {
    state_uri: String,
    human_did: String,
    action_id: String,
    #[serde(default)]
    resolves_to_intent: Option<ResolvesToIntent>,
    #[serde(default)]
    payload_override: Option<Map<String, Value>>,
    #[serde(default)]
    resolution_envelope: Option<ResolutionEnvelope>,
}

async fn handle_resolve_deck(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let Ok(req) = serde_json::from_slice::<DeckResolveBody>(&body) else {
        return error_response(PortusErrorCode::Validation, "Malformed resolve request body.");
    };

    match st.daemon.resolve_escalation(&ResolveEscalationParams {
        state_uri: req.state_uri,
        human_did: req.human_did,
        human_private_key: None,
        resolution_envelope: req.resolution_envelope,
        relayer_did: Some(st.config.node_did.clone()),
        relayer_private_key: Some(st.config.root_signing_key.clone()),
        action_id: req.action_id,
        resolves_to_intent: req.resolves_to_intent,
        payload_override: req.payload_override,
        patch_op: None,
        now_iso: None,
    }) {
        Ok(res) => json_ok(&json!({
            "resolved": true,
            "state": res.state_object,
            "quorum_met": res.quorum_met,
            "approvals_collected": res.approvals_collected,
        })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

async fn handle_list_roles(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    match st.daemon.list_roles_with_health() {
        Ok(roles) => json_ok(&json!({ "roles": roles })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AdminActionBody {
    Wrapped { admin_action: AdminAction },
    Direct(AdminAction),
}

impl AdminActionBody {
    fn into_action(self) -> AdminAction {
        match self {
            Self::Wrapped { admin_action } | Self::Direct(admin_action) => admin_action,
        }
    }
}

fn extract_request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map_or_else(
            || format!("req_{}", Utc::now().timestamp_nanos_opt().unwrap_or(0)),
            ToOwned::to_owned,
        )
}

async fn handle_put_role_humans(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Path(uri): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }

    let trimmed = uri.trim_start_matches('/');
    let Some(raw_role_uri) = trimmed.strip_suffix("/humans") else {
        return error_response(
            PortusErrorCode::NotFound,
            format!("Route '/v1/roles/{trimmed}' not found; expected '/v1/roles/<role_uri>/humans'."),
        );
    };
    let role_uri = decode_percent_uri(raw_role_uri);

    let Ok(parsed) = serde_json::from_slice::<AdminActionBody>(&body) else {
        return error_response(
            PortusErrorCode::Validation,
            "PUT /v1/roles/<role_uri>/humans requires a signed ROLE_UPDATE AdminAction JSON body.",
        );
    };
    let action = parsed.into_action();
    if action.action != AdminActionKind::RoleUpdate {
        return error_response(
            PortusErrorCode::Validation,
            "PUT /v1/roles/<role_uri>/humans requires AdminAction action='ROLE_UPDATE'.",
        );
    }
    if action.target != role_uri {
        return error_response(
            PortusErrorCode::Validation,
            format!(
                "AdminAction target '{}' does not match path role URI '{role_uri}'.",
                action.target
            ),
        );
    }

    let req_id = extract_request_id(&headers);
    match st.daemon.execute_admin_action(&action, &req_id, None) {
        Ok(res) => json_ok(&json!({
            "updated": true,
            "role": res.get("role").cloned().unwrap_or(Value::Null),
        })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

async fn handle_post_admin_action(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }

    let Ok(parsed) = serde_json::from_slice::<AdminActionBody>(&body) else {
        return error_response(
            PortusErrorCode::Validation,
            "Malformed AdminAction JSON request body.",
        );
    };
    let action = parsed.into_action();
    let req_id = extract_request_id(&headers);
    match st.daemon.execute_admin_action(&action, &req_id, None) {
        Ok(res) => json_ok(&json!({
            "executed": true,
            "result": res,
        })),
        Err(err) => error_response(err.code(), err.to_string()),
    }
}

#[derive(Deserialize)]
struct AdminAuditQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    actor_did: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

async fn handle_get_admin_audit(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(q): Query<AdminAuditQuery>,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    match st.daemon.admin_audit.list_audit(limit) {
        Ok(entries) => {
            let filtered: Vec<_> = entries
                .into_iter()
                .filter(|e| {
                    q.actor_did
                        .as_deref()
                        .is_none_or(|d| e.actor_did == d)
                        && q.action
                            .as_deref()
                            .is_none_or(|a| e.action.eq_ignore_ascii_case(a))
                })
                .collect();
            json_ok(&json!({ "entries": filtered }))
        }
        Err(e) => error_response(PortusErrorCode::Internal, e.to_string()),
    }
}

async fn handle_ui_index() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/html; charset=utf-8",
        )],
        UI_INDEX_HTML,
    )
        .into_response()
}

async fn handle_ui_styles() -> Response {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        UI_STYLES_CSS,
    )
        .into_response()
}

async fn handle_ui_script() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        UI_APP_JS,
    )
        .into_response()
}

async fn handle_bridge_status(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let snap = st
        .bridge_sync
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    json_ok(&json!({
        "enabled": st.config.bridge_email_enabled,
        "auto_upgrade_did_discovery": st.config.bridge_auto_upgrade_did_discovery,
        "trusted_bridge_dids": st.daemon.trusted_bridge_dids(),
        "last_sync_at": snap.synced_at,
        "last_ingested_packets": snap.ingested_packets,
        "last_ingested_resolutions": snap.ingested_resolutions,
    }))
}

#[derive(Deserialize)]
struct BridgeSyncBody {
    #[serde(default)]
    packets: Vec<IntentPacket>,
    #[serde(default)]
    resolutions: Vec<ResolutionEnvelope>,
}

const MAX_BRIDGE_SYNC_ITEMS: usize = 64;

#[allow(clippy::too_many_lines)]
async fn handle_bridge_sync(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Request body exceeds maximum size.");
    }
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    if !st.config.bridge_email_enabled {
        return error_response(
            PortusErrorCode::Policy,
            "Legacy bridge ingestion is disabled on this node (bridge.email_enabled=false).",
        );
    }

    let req: BridgeSyncBody = if body.is_empty() {
        BridgeSyncBody {
            packets: Vec::new(),
            resolutions: Vec::new(),
        }
    } else {
        match serde_json::from_slice::<BridgeSyncBody>(&body) {
            Ok(parsed) => parsed,
            Err(_) => {
                return error_response(
                    PortusErrorCode::Validation,
                    "Malformed bridge sync body. Expected JSON with optional 'packets' and 'resolutions' arrays.",
                );
            }
        }
    };

    if req.packets.len().saturating_add(req.resolutions.len()) > MAX_BRIDGE_SYNC_ITEMS {
        return error_response(
            PortusErrorCode::Validation,
            format!(
                "Bridge sync batch exceeds maximum of {MAX_BRIDGE_SYNC_ITEMS} items per request."
            ),
        );
    }

    let mut accepted_packets = 0_usize;
    let mut accepted_resolutions = 0_usize;
    let mut errors: Vec<Value> = Vec::new();

    for pkt in &req.packets {
        match st
            .daemon
            .process_packet(pkt, &PacketProcessingOptions::default())
        {
            Ok(_) => accepted_packets += 1,
            Err(err) => errors.push(json!({
                "kind": "packet",
                "packet_id": pkt.packet_id,
                "code": err.code().as_str(),
                "message": err.to_string(),
            })),
        }
    }

    for env in &req.resolutions {
        match st.daemon.resolve_escalation(&ResolveEscalationParams {
            state_uri: env.state_uri.clone(),
            human_did: env.human_did.clone(),
            human_private_key: None,
            resolution_envelope: Some(env.clone()),
            relayer_did: Some(st.config.node_did.clone()),
            relayer_private_key: Some(st.config.root_signing_key.clone()),
            action_id: env.action_id.clone(),
            resolves_to_intent: env.resolves_to_intent,
            payload_override: env.payload_override.clone(),
            patch_op: None,
            now_iso: None,
        }) {
            Ok(_) => accepted_resolutions += 1,
            Err(err) => errors.push(json!({
                "kind": "resolution",
                "state_uri": env.state_uri,
                "code": err.code().as_str(),
                "message": err.to_string(),
            })),
        }
    }

    let synced_at = Utc::now().to_rfc3339();
    {
        let mut snap = st
            .bridge_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        snap.synced_at = Some(synced_at.clone());
        snap.ingested_packets = accepted_packets;
        snap.ingested_resolutions = accepted_resolutions;
    }

    json_ok(&json!({
        "synced": true,
        "synced_at": synced_at,
        "accepted_packets": accepted_packets,
        "accepted_resolutions": accepted_resolutions,
        "errors": errors,
    }))
}

#[allow(clippy::too_many_lines)]
async fn handle_attention_metrics(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authorize_control_or_read(
        &headers,
        client_ip(&extensions),
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        return resp;
    }
    let all = st.daemon.ledger.list_state_objects(None).unwrap_or_default();
    let negotiating = all
        .iter()
        .filter(|s| s.status == StateObjectStatus::Negotiating)
        .count();
    let escalated = all
        .iter()
        .filter(|s| s.status == StateObjectStatus::Escalated)
        .count();
    let committed = all
        .iter()
        .filter(|s| s.status == StateObjectStatus::Committed)
        .count();
    let rejected = all
        .iter()
        .filter(|s| s.status == StateObjectStatus::Rejected)
        .count();

    let mut autonomous_committed = 0_usize;
    let mut crit_count = 0_usize;
    let mut next_count = 0_usize;
    let mut ambient_count = 0_usize;
    let mut ttl_expired_count = 0_usize;
    let mut resolve_durations: Vec<i64> = Vec::new();
    let mut breach_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for s in &all {
        let history = st
            .daemon
            .ledger
            .get_ledger_history(&s.state_uri)
            .unwrap_or_default();
        let mut had_escalation = false;
        let mut pending_escalate_ts: Option<chrono::DateTime<Utc>> = None;

        for entry in &history {
            if entry.packet.sender.capability_token == "SYSTEM_TTL_EXPIRATION" {
                ttl_expired_count += 1;
            }
            if entry.intent == portus_protocol_core::contracts::IntentVerb::Escalate {
                had_escalation = true;
                if pending_escalate_ts.is_none() {
                    pending_escalate_ts = chrono::DateTime::parse_from_rfc3339(&entry.timestamp)
                        .ok()
                        .map(|dt| dt.with_timezone(&Utc));
                }
                match entry.a2h_presentation.as_ref().map(|p| p.urgency) {
                    Some(A2HUrgency::CriticalInterrupt) => crit_count += 1,
                    Some(A2HUrgency::AmbientDigest) => ambient_count += 1,
                    Some(A2HUrgency::NextBreak) | None => next_count += 1,
                }
                if let Some(ref reasons) = entry.gatekeeper.breach_reasons {
                    for r in reasons {
                        *breach_counts.entry(r.clone()).or_insert(0) += 1;
                    }
                }
            } else if entry.intent == portus_protocol_core::contracts::IntentVerb::Resolve
                && let Some(esc_dt) = pending_escalate_ts.take()
                && let Ok(res_dt) = chrono::DateTime::parse_from_rfc3339(&entry.timestamp)
            {
                let secs = (res_dt.with_timezone(&Utc) - esc_dt).num_seconds().max(0);
                resolve_durations.push(secs);
            }
        }

        if s.status == StateObjectStatus::Committed && !had_escalation {
            autonomous_committed += 1;
        }
    }

    #[allow(clippy::cast_precision_loss)]
    let autonomy_rate_pct = if committed > 0 {
        let pct = (autonomous_committed as f64 / committed as f64) * 100.0;
        Some((pct * 10.0).round() / 10.0)
    } else {
        None
    };

    resolve_durations.sort_unstable();
    let median_time_to_resolve_seconds = if resolve_durations.is_empty() {
        None
    } else {
        let mid = resolve_durations.len() / 2;
        if resolve_durations.len() % 2 == 1 {
            Some(resolve_durations[mid])
        } else {
            Some(i64::midpoint(resolve_durations[mid - 1], resolve_durations[mid]))
        }
    };

    let mut top_reasons: Vec<(String, usize)> = breach_counts.into_iter().collect();
    top_reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_reasons.truncate(5);
    let top_breach_reasons: Vec<Value> = top_reasons
        .into_iter()
        .map(|(reason, count)| json!({ "reason": reason, "count": count }))
        .collect();

    json_ok(&json!({
        "total_states": all.len(),
        "negotiating": negotiating,
        "escalated": escalated,
        "committed": committed,
        "rejected": rejected,
        "autonomy_rate_pct": autonomy_rate_pct,
        "escalations_by_urgency": {
            "critical_interrupt": crit_count,
            "next_break": next_count,
            "ambient_digest": ambient_count,
        },
        "ttl_expired_count": ttl_expired_count,
        "median_time_to_resolve_seconds": median_time_to_resolve_seconds,
        "top_breach_reasons": top_breach_reasons,
    }))
}

#[derive(Deserialize)]
struct WsStreamQuery {
    #[serde(default)]
    events: Option<String>,
    #[serde(default)]
    role_uri: Option<String>,
    #[serde(default)]
    human_did: Option<String>,
    #[serde(default)]
    urgency: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct WsStreamFilter {
    events: Vec<String>,
    role_uri: Option<String>,
    human_did: Option<String>,
    urgency: Option<A2HUrgency>,
}

impl WsStreamFilter {
    fn matches(&self, evt: &crate::webhooks::SerializedDaemonEvent) -> bool {
        if !self.events.is_empty()
            && !self
                .events
                .iter()
                .any(|e| e == "*" || e.eq_ignore_ascii_case(evt.event_name))
        {
            return false;
        }
        if let Some(ref role) = self.role_uri
            && evt.role_uri.as_deref() != Some(role.as_str())
        {
            return false;
        }
        if let Some(ref human) = self.human_did
            && !evt.escalation_human_dids.iter().any(|d| d == human)
        {
            return false;
        }
        if let Some(urg) = self.urgency
            && evt.urgency != Some(urg)
        {
            return false;
        }
        true
    }
}

async fn handle_ws_stream(
    State(st): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(q): Query<WsStreamQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(resp) = check_csrf_origin(&headers) {
        return resp;
    }
    let peer_ip = client_ip(&extensions);
    let require_first_frame_auth = match authorize_control_or_read(
        &headers,
        peer_ip,
        st.config.allow_local_admin_unlock,
        &st.daemon,
    ) {
        Ok(_) => false,
        Err(resp) => {
            // `FINDING-HITL-01`: Browser WebSockets cannot send Authorization headers.
            // When the opt-in local Web UI is enabled on loopback, allow upgrade and require
            // a first-frame `{ "type": "auth", "token": "<ucan>" }` within 5 seconds.
            if st.config.ui_enabled && peer_ip.is_some_and(|ip| ip.is_loopback()) {
                true
            } else {
                return resp;
            }
        }
    };
    let urgency = match q.urgency.as_deref() {
        None => None,
        Some(raw) => {
            let Some(parsed) = parse_urgency_filter(raw) else {
                return error_response(
                    PortusErrorCode::Validation,
                    format!(
                        "Invalid urgency filter '{raw}'. Expected CRITICAL_INTERRUPT, NEXT_BREAK, or AMBIENT_DIGEST."
                    ),
                );
            };
            Some(parsed)
        }
    };
    let events: Vec<String> = q
        .events
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let filter = WsStreamFilter {
        events,
        role_uri: q.role_uri,
        human_did: q.human_did,
        urgency,
    };
    let daemon = st.daemon.clone();
    ws.on_upgrade(move |socket| {
        pump_events_to_ws(socket, daemon, filter, require_first_frame_auth)
    })
}

#[derive(Deserialize)]
struct WsFirstFrameAuth {
    #[serde(rename = "type")]
    msg_type: String,
    token: String,
}

async fn pump_events_to_ws(
    mut socket: WebSocket,
    daemon: StateDaemon,
    filter: WsStreamFilter,
    require_first_frame_auth: bool,
) {
    if require_first_frame_auth {
        let auth_res = tokio::time::timeout(Duration::from_secs(5), socket.recv()).await;
        let Ok(Some(Ok(Message::Text(text)))) = auth_res else {
            let _ = socket.send(Message::Close(None)).await;
            return;
        };
        let Ok(parsed) = serde_json::from_str::<WsFirstFrameAuth>(text.as_str()) else {
            let _ = socket.send(Message::Close(None)).await;
            return;
        };
        if parsed.msg_type != "auth"
            || !daemon.verify_bearer_capability(parsed.token.trim(), None).valid
        {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        let ack = json!({
            "event": "auth:ok",
            "event_version": 1,
            "timestamp": Utc::now().to_rfc3339(),
        });
        if socket.send(Message::Text(ack.to_string().into())).await.is_err() {
            return;
        }
    }

    let mut rx = daemon.events.subscribe();
    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(evt) => {
                        let serialized = crate::webhooks::serialize_daemon_event(&evt);
                        if !filter.matches(&serialized) {
                            continue;
                        }
                        if socket
                            .send(Message::Text(serialized.payload.to_string().into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
