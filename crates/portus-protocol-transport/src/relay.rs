//! Untrusted store-and-forward NAT traversal relay (`ADR-023`).
//!
//! Security invariants:
//! - Holds ZERO organization signing keys and never participates in trust decisions.
//! - Pull requests are signed by `recipient_did` with `(timestamp, nonce)`, enforced within
//!   `MAX_RELAY_PULL_CLOCK_SKEW_SECONDS` (60s) plus an in-memory nonce replay cache.
//! - `PUT /v1/relay/node` verifies the `NodeIdentityDocument` signature end-to-end before storing.
//! - Bounded TTL (`<= 86400s`) and per-recipient mailbox queue cap.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use portus_protocol_core::did::SigningKey;
use portus_protocol_core::PROTOCOL_VERSION;
use portus_protocol_core::contracts::{
    DEFAULT_RELAY_PULL_LIMIT, DEFAULT_RELAY_TTL_SECONDS, MAX_RELAY_PULL_CLOCK_SKEW_SECONDS,
    MAX_RELAY_PULL_LIMIT, MAX_RELAY_TTL_SECONDS, NodeIdentityDocument, RelayEnqueueRequest,
    RelayEnvelope, RelayEnvelopeType, RelayPullRequest, RelayPullResponse,
};
use portus_protocol_core::errors::PortusErrorCode;
use portus_protocol_core::signer::{
    NodeIdentityVerificationOptions, sign_canonical_payload, verify_canonical_payload,
    verify_node_identity_value,
};
use portus_protocol_core::validation::{
    validate_relay_enqueue_request_value, validate_relay_pull_request_value,
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::Serialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::security::{
    DEFAULT_MAX_BODY_BYTES, apply_security_headers, error_response, quota_error_response,
    validate_outbound_url,
};

const MAX_RELAY_TOTAL_ENVELOPES: usize = 50_000;
const MAX_RELAY_PUBLISHED_NODES: usize = 10_000;
const MAX_RELAY_SEEN_NONCES: usize = 100_000;
const DEFAULT_RELAY_NODE_TTL_SECONDS: i64 = 86_400;

/// Configuration for `PortusRelayServer`.
#[derive(Debug, Clone)]
pub struct PortusRelayConfig {
    pub default_ttl_seconds: u64,
    pub max_queue_per_recipient: usize,
    pub max_body_bytes: usize,
    pub per_ip_rate_limit_per_minute: u32,
}

impl Default for PortusRelayConfig {
    fn default() -> Self {
        Self {
            default_ttl_seconds: DEFAULT_RELAY_TTL_SECONDS,
            max_queue_per_recipient: 500,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            per_ip_rate_limit_per_minute: 240,
        }
    }
}

#[derive(Default)]
struct RelayStore {
    mailboxes: HashMap<String, VecDeque<RelayEnvelope>>,
    nodes: HashMap<String, (NodeIdentityDocument, DateTime<Utc>)>,
    seen_nonces: HashMap<String, DateTime<Utc>>,
}

impl RelayStore {
    fn total_envelopes(&self) -> usize {
        self.mailboxes.values().map(VecDeque::len).sum()
    }

    fn prune_expired(&mut self, now: DateTime<Utc>) {
        for queue in self.mailboxes.values_mut() {
            queue.retain(|env| {
                DateTime::parse_from_rfc3339(&env.expires_at)
                    .is_ok_and(|dt| dt.with_timezone(&Utc) > now)
            });
        }
        self.mailboxes.retain(|_, q| !q.is_empty());
        self.nodes.retain(|_, (_, exp)| *exp > now);
        self.seen_nonces.retain(|_, exp| *exp > now);
    }
}

#[derive(Clone)]
struct RelayState {
    config: Arc<PortusRelayConfig>,
    store: Arc<Mutex<RelayStore>>,
    ip_limiter: crate::security::FixedWindowRateLimiter,
}

fn json_resp<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let mut resp = (status, Json(value)).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

/// Builds the `axum::Router` for a standalone untrusted `ADR-023` store-and-forward relay.
pub fn build_relay_router(config: PortusRelayConfig) -> Router {
    let max_body = config.max_body_bytes;
    let ip_limiter = crate::security::FixedWindowRateLimiter::new(
        config.per_ip_rate_limit_per_minute,
        Duration::from_mins(1),
    );
    let state = RelayState {
        config: Arc::new(config),
        store: Arc::new(Mutex::new(RelayStore::default())),
        ip_limiter,
    };
    Router::new()
        .route("/healthz", get(handle_relay_healthz))
        .route("/v1/relay/enqueue", post(handle_relay_enqueue))
        .route("/v1/relay/pull", post(handle_relay_pull))
        .route("/v1/relay/node", put(handle_relay_put_node))
        .route("/v1/relay/node/{did}", get(handle_relay_get_node))
        .layer(axum::extract::DefaultBodyLimit::max(max_body.saturating_add(1024)))
        .with_state(state)
}

async fn handle_relay_healthz() -> Response {
    json_resp(
        StatusCode::OK,
        &json!({
            "status": "ok",
            "mode": "untrusted-relay",
            "protocol_version": PROTOCOL_VERSION,
        }),
    )
}

async fn handle_relay_enqueue(
    State(st): State<RelayState>,
    extensions: axum::http::Extensions,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = crate::security::check_csrf_origin(&headers) {
        return resp;
    }
    if let Err(retry) = st.ip_limiter.check(&relay_ip_key(&extensions)) {
        return quota_error_response("Relay per-IP rate limit exceeded.", retry);
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Relay envelope exceeds maximum size.");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return error_response(PortusErrorCode::Validation, "Invalid JSON body.");
    };
    let check = validate_relay_enqueue_request_value(&val);
    if !check.valid {
        return error_response(PortusErrorCode::Validation, check.summary());
    }
    let Ok(req) = serde_json::from_value::<RelayEnqueueRequest>(val) else {
        return error_response(PortusErrorCode::Validation, "Malformed RelayEnqueueRequest.");
    };

    let now = Utc::now();
    let ttl = req
        .ttl_seconds
        .unwrap_or(st.config.default_ttl_seconds)
        .clamp(1, MAX_RELAY_TTL_SECONDS);
    #[allow(clippy::cast_possible_wrap)]
    let expires_at = (now + ChronoDuration::seconds(ttl as i64)).to_rfc3339();
    let envelope = RelayEnvelope {
        envelope_id: format!("env_{}", Uuid::new_v4()),
        recipient_did: req.recipient_did.clone(),
        envelope_type: req.envelope_type,
        sender_did: req.sender_did,
        payload: req.payload,
        enqueued_at: now.to_rfc3339(),
        expires_at,
    };

    let Ok(mut store) = st.store.lock() else {
        return error_response(PortusErrorCode::Internal, "Relay store lock poisoned.");
    };
    store.prune_expired(now);
    if store.total_envelopes() >= MAX_RELAY_TOTAL_ENVELOPES {
        return quota_error_response("Relay global queue capacity exceeded.", 5);
    }
    let queue = store.mailboxes.entry(req.recipient_did).or_default();
    if queue.len() >= st.config.max_queue_per_recipient {
        return quota_error_response("Recipient relay mailbox queue capacity exceeded.", 5);
    }
    let env_id = envelope.envelope_id.clone();
    let exp = envelope.expires_at.clone();
    queue.push_back(envelope);

    json_resp(
        StatusCode::ACCEPTED,
        &json!({
            "enqueued": true,
            "envelope_id": env_id,
            "expires_at": exp,
        }),
    )
}

async fn handle_relay_pull(
    State(st): State<RelayState>,
    extensions: axum::http::Extensions,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = crate::security::check_csrf_origin(&headers) {
        return resp;
    }
    if let Err(retry) = st.ip_limiter.check(&relay_ip_key(&extensions)) {
        return quota_error_response("Relay per-IP rate limit exceeded.", retry);
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Pull request exceeds maximum size.");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return error_response(PortusErrorCode::Validation, "Invalid JSON body.");
    };
    let check = validate_relay_pull_request_value(&val);
    if !check.valid {
        return error_response(PortusErrorCode::Validation, check.summary());
    }
    let Ok(req) = serde_json::from_value::<RelayPullRequest>(val.clone()) else {
        return error_response(PortusErrorCode::Validation, "Malformed RelayPullRequest.");
    };

    // Enforce bounded clock skew (`<= 60s`)
    let now = Utc::now();
    let Ok(req_dt) = DateTime::parse_from_rfc3339(&req.timestamp) else {
        return error_response(PortusErrorCode::Validation, "Invalid pull timestamp.");
    };
    let skew = (now - req_dt.with_timezone(&Utc)).num_seconds().abs();
    if skew > MAX_RELAY_PULL_CLOCK_SKEW_SECONDS {
        return error_response(
            PortusErrorCode::Auth,
            format!(
                "Relay pull timestamp outside allowed {MAX_RELAY_PULL_CLOCK_SKEW_SECONDS}s clock skew window."
            ),
        );
    }

    // Verify ML-DSA-65 signature directly against recipient_did
    let mut unsigned = val;
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("signature");
    }
    if !verify_canonical_payload(&unsigned, &req.signature, &req.recipient_did) {
        return error_response(
            PortusErrorCode::Signature,
            "Relay pull signature verification failed.",
        );
    }

    let Ok(mut store) = st.store.lock() else {
        return error_response(PortusErrorCode::Internal, "Relay store lock poisoned.");
    };
    store.prune_expired(now);

    // Replay cache check on `(recipient_did, nonce)`
    let nonce_key = format!("{}:{}", req.recipient_did, req.nonce);
    if store.seen_nonces.contains_key(&nonce_key) {
        return error_response(
            PortusErrorCode::Replay,
            "Relay pull nonce replay detected.",
        );
    }
    if store.seen_nonces.len() >= MAX_RELAY_SEEN_NONCES {
        return quota_error_response("Relay replay cache capacity exceeded.", 5);
    }
    store.seen_nonces.insert(
        nonce_key,
        now + ChronoDuration::seconds(MAX_RELAY_PULL_CLOCK_SKEW_SECONDS * 2),
    );

    let limit = req
        .limit
        .unwrap_or(DEFAULT_RELAY_PULL_LIMIT)
        .clamp(1, MAX_RELAY_PULL_LIMIT) as usize;
    let ack_set: HashSet<&str> = req
        .ack_ids
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();

    let mut acked_count = 0_usize;
    let mut envelopes = Vec::new();
    let mut remaining = 0_usize;

    if let Some(queue) = store.mailboxes.get_mut(&req.recipient_did) {
        if !ack_set.is_empty() {
            let before = queue.len();
            queue.retain(|e| !ack_set.contains(e.envelope_id.as_str()));
            acked_count = before.saturating_sub(queue.len());
        }
        for env in queue.iter().take(limit) {
            envelopes.push(env.clone());
        }
        remaining = queue.len().saturating_sub(envelopes.len());
    }

    json_resp(
        StatusCode::OK,
        &RelayPullResponse {
            recipient_did: req.recipient_did,
            envelopes,
            remaining,
            acked_count,
        },
    )
}

async fn handle_relay_put_node(
    State(st): State<RelayState>,
    extensions: axum::http::Extensions,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = crate::security::check_csrf_origin(&headers) {
        return resp;
    }
    if let Err(retry) = st.ip_limiter.check(&relay_ip_key(&extensions)) {
        return quota_error_response("Relay per-IP rate limit exceeded.", retry);
    }
    if body.len() > st.config.max_body_bytes {
        return error_response(PortusErrorCode::Body, "Node identity document exceeds size cap.");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return error_response(PortusErrorCode::Validation, "Invalid JSON body.");
    };
    let verified = verify_node_identity_value(&val, &NodeIdentityVerificationOptions::default());
    if !verified.valid {
        return error_response(
            PortusErrorCode::Signature,
            verified
                .reason
                .unwrap_or_else(|| "NodeIdentityDocument verification failed.".to_owned()),
        );
    }
    let Ok(doc) = serde_json::from_value::<NodeIdentityDocument>(val) else {
        return error_response(PortusErrorCode::Validation, "Malformed NodeIdentityDocument.");
    };

    let Ok(mut store) = st.store.lock() else {
        return error_response(PortusErrorCode::Internal, "Relay store lock poisoned.");
    };
    let now = Utc::now();
    store.prune_expired(now);
    let did = doc.node_did.clone();
    if !store.nodes.contains_key(&did) && store.nodes.len() >= MAX_RELAY_PUBLISHED_NODES {
        return quota_error_response("Relay published node directory capacity exceeded.", 60);
    }
    let exp = now + ChronoDuration::seconds(DEFAULT_RELAY_NODE_TTL_SECONDS);
    store.nodes.insert(did.clone(), (doc, exp));
    json_resp(
        StatusCode::OK,
        &json!({ "published": true, "node_did": did, "expires_at": exp.to_rfc3339() }),
    )
}

async fn handle_relay_get_node(
    State(st): State<RelayState>,
    extensions: axum::http::Extensions,
    Path(did): Path<String>,
) -> Response {
    if let Err(retry) = st.ip_limiter.check(&relay_ip_key(&extensions)) {
        return quota_error_response("Relay per-IP rate limit exceeded.", retry);
    }
    let Ok(store) = st.store.lock() else {
        return error_response(PortusErrorCode::Internal, "Relay store lock poisoned.");
    };
    let now = Utc::now();
    if let Some((doc, exp)) = store.nodes.get(&did)
        && *exp > now
    {
        json_resp(StatusCode::OK, doc)
    } else {
        error_response(
            PortusErrorCode::NotFound,
            format!("Node identity '{did}' not found on relay."),
        )
    }
}

fn relay_ip_key(extensions: &axum::http::Extensions) -> String {
    extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map_or_else(|| "unknown".to_owned(), |ci| ci.0.ip().to_string())
}

/// Outbound HTTP client for talking to an untrusted `ADR-023` store-and-forward relay.
/// Enforces `PORTUS-SEC-003` SSRF rules and `redirect::Policy::none()`.
#[derive(Debug, Clone)]
pub struct PortusRelayClient {
    base_url: String,
    http: reqwest::Client,
}

impl PortusRelayClient {
    /// Creates a new `PortusRelayClient` bound to `base_url` (fails closed on private/loopback IPs).
    ///
    /// # Errors
    /// Returns an error if `base_url` fails `PORTUS-SEC-003` SSRF validation or client init fails.
    pub fn new(base_url: &str) -> Result<Self, String> {
        Self::new_with_options(base_url, false)
    }

    /// Creates a `PortusRelayClient` with configurable private/loopback IP opt-in
    /// (cloud metadata and link-local IPs remain unconditionally blocked).
    ///
    /// # Errors
    /// Returns an error if `base_url` fails `PORTUS-SEC-003` SSRF validation or client init fails.
    pub fn new_with_options(base_url: &str, allow_private_endpoints: bool) -> Result<Self, String> {
        let trimmed = base_url.trim_end_matches('/');
        validate_outbound_url(trimmed)?;
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(crate::security::SsrfSafeDnsResolver::new(
                allow_private_endpoints,
            )))
            .redirect(RedirectPolicy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("Failed to build HTTP client: {e}"))?;
        Ok(Self {
            base_url: trimmed.to_owned(),
            http,
        })
    }

    /// Enqueues an end-to-end signed envelope onto the untrusted relay.
    ///
    /// # Errors
    /// Returns an error if the HTTP request fails or the relay rejects the envelope.
    pub async fn enqueue(
        &self,
        recipient_did: &str,
        envelope_type: RelayEnvelopeType,
        sender_did: Option<String>,
        payload: Map<String, Value>,
        ttl_seconds: Option<u64>,
    ) -> Result<String, String> {
        let req = RelayEnqueueRequest {
            recipient_did: recipient_did.to_owned(),
            envelope_type,
            sender_did,
            payload,
            ttl_seconds,
        };
        let resp = self
            .http
            .post(format!("{}/v1/relay/enqueue", self.base_url))
            .json(&req)
            .send()
            .await
            .map_err(|e| format!("Relay enqueue failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Relay enqueue HTTP {status}: {text}"));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Invalid relay enqueue response: {e}"))?;
        Ok(body
            .get("envelope_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    /// Signs and sends a `RelayPullRequest` for `recipient_did`, optionally acknowledging `ack_ids`.
    ///
    /// # Errors
    /// Returns an error if signing, HTTP transport, or response parsing fails.
    pub async fn pull(
        &self,
        recipient_did: &str,
        signing_key: &SigningKey,
        limit: Option<u32>,
        ack_ids: Option<Vec<String>>,
    ) -> Result<RelayPullResponse, String> {
        let mut unsigned = RelayPullRequest {
            recipient_did: recipient_did.to_owned(),
            timestamp: Utc::now().to_rfc3339(),
            nonce: format!("nonce_{}", Uuid::new_v4()),
            limit,
            ack_ids,
            signature: String::new(),
        };
        let mut val = serde_json::to_value(&unsigned).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove("signature");
        }
        unsigned.signature =
            sign_canonical_payload(&val, signing_key).map_err(|e| e.to_string())?;

        let resp = self
            .http
            .post(format!("{}/v1/relay/pull", self.base_url))
            .json(&unsigned)
            .send()
            .await
            .map_err(|e| format!("Relay pull failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Relay pull HTTP {status}: {text}"));
        }
        resp.json::<RelayPullResponse>()
            .await
            .map_err(|e| format!("Invalid relay pull response: {e}"))
    }

    /// Publishes a signed `NodeIdentityDocument` to the relay.
    ///
    /// # Errors
    /// Returns an error if the HTTP request fails or the relay rejects the document.
    pub async fn publish_node_identity(&self, doc: &NodeIdentityDocument) -> Result<(), String> {
        let resp = self
            .http
            .put(format!("{}/v1/relay/node", self.base_url))
            .json(doc)
            .send()
            .await
            .map_err(|e| format!("Relay publish node failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Relay publish node HTTP {status}: {text}"));
        }
        Ok(())
    }

    /// Fetches and cryptographically verifies a peer's `NodeIdentityDocument` from the relay.
    ///
    /// # Errors
    /// Returns an error if the fetch fails or the document fails ML-DSA-65 verification.
    pub async fn fetch_node_identity(&self, node_did: &str) -> Result<NodeIdentityDocument, String> {
        if !portus_protocol_core::validation::is_valid_did(node_did) {
            return Err(format!("Invalid node DID '{node_did}'."));
        }
        let resp = self
            .http
            .get(format!("{}/v1/relay/node/{node_did}", self.base_url))
            .send()
            .await
            .map_err(|e| format!("Relay fetch node failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("Relay fetch node HTTP {status}: {text}"));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("Invalid NodeIdentityDocument JSON: {e}"))?;
        let verified = verify_node_identity_value(
            &val,
            &NodeIdentityVerificationOptions {
                expected_root_public_key: None,
                expected_node_did: Some(node_did),
            },
        );
        if !verified.valid {
            return Err(verified
                .reason
                .unwrap_or_else(|| "Relay returned invalid NodeIdentityDocument.".to_owned()));
        }
        serde_json::from_value(val).map_err(|e| e.to_string())
    }
}
