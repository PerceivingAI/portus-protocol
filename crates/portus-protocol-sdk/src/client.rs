//! Native Rust `PortusClient` with automatic `Authorization: Bearer` headers and `429` retry.

use std::time::Duration;

use portus_protocol_core::contracts::{
    AdminAction, IntentPacket, IntroductionToken, NodeIdentityDocument, ResolutionEnvelope,
    ResolvesToIntent,
};
use portus_protocol_core::signer::{NodeIdentityVerificationOptions, verify_node_identity_value};
use portus_protocol_core::validation::is_valid_peer_endpoint_url;
use reqwest::header::{AUTHORIZATION, RETRY_AFTER};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Method, StatusCode};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// Error returned by `PortusClient`, `AgentClient`, and `PortusRelayClient`.
#[derive(Debug, Error)]
pub enum SdkError {
    #[error("Invalid URL or SSRF blocked: {0}")]
    InvalidUrl(String),
    #[error("Network/HTTP error: {0}")]
    Network(String),
    #[error("Protocol rejection (HTTP {status}, code={code:?}): {message}")]
    Protocol {
        status: u16,
        code: Option<String>,
        message: String,
    },
    #[error("Signing or validation error: {0}")]
    Core(String),
}

/// Low-level HTTP client for a Portus node daemon.
#[derive(Clone)]
pub struct PortusClient {
    base_url: String,
    bearer_token: Option<zeroize::Zeroizing<String>>,
    max_retries_429: u32,
    http: reqwest::Client,
}

impl std::fmt::Debug for PortusClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortusClient")
            .field("base_url", &self.base_url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_retries_429", &self.max_retries_429)
            .finish_non_exhaustive()
    }
}

/// Returns `true` if a resolved `IpAddr` must be blocked by `PORTUS-SEC-003`.
/// Cloud metadata and link-local ranges are always blocked; loopback and private ranges are
/// blocked unless `allow_private_endpoints` is `true`.
#[must_use]
pub fn is_blocked_resolved_ip(ip: std::net::IpAddr, allow_private_endpoints: bool) -> bool {
    let normalized = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
    };
    match normalized {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.is_multicast()
                || o == [100, 100, 100, 200]
            {
                return true;
            }
            if !allow_private_endpoints {
                let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
                if v4.is_loopback() || v4.is_private() || is_cgnat {
                    return true;
                }
            }
            false
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if v6.is_unspecified() || v6.is_multicast() || is_link_local || is_aws_imds_v6 {
                return true;
            }
            if !allow_private_endpoints {
                let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
                if v6.is_loopback() || is_unique_local {
                    return true;
                }
            }
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SsrfSafeDnsResolver {
    allow_private_endpoints: bool,
}

impl SsrfSafeDnsResolver {
    pub(crate) const fn new(allow_private_endpoints: bool) -> Self {
        Self {
            allow_private_endpoints,
        }
    }
}

impl reqwest::dns::Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private_endpoints;
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let mut safe: Vec<std::net::SocketAddr> = Vec::new();
            for addr in addrs {
                if is_blocked_resolved_ip(addr.ip(), allow_private) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "PORTUS-SEC-003 SSRF guard blocked resolved IP '{}' for host '{}'.",
                            addr.ip(),
                            name.as_str()
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                safe.push(addr);
            }
            if safe.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{}'.", name.as_str()),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(safe.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

impl PortusClient {
    /// Creates a new `PortusClient` pointing at `base_url` with an optional UCAN bearer token.
    /// Permits loopback/LAN endpoints for local Tier-1/2 daemons while unconditionally blocking
    /// cloud metadata and link-local IPs at DNS resolution time (`PORTUS-SEC-003`).
    ///
    /// # Errors
    /// Returns `SdkError::InvalidUrl` if `base_url` fails `PORTUS-SEC-003` SSRF checks.
    pub fn new(base_url: &str, bearer_token: Option<String>) -> Result<Self, SdkError> {
        Self::new_with_options(base_url, bearer_token, true)
    }

    /// Creates a new `PortusClient` with explicit `allow_private_endpoints` control.
    ///
    /// # Errors
    /// Returns `SdkError::InvalidUrl` if `base_url` fails `PORTUS-SEC-003` SSRF checks.
    pub fn new_with_options(
        base_url: &str,
        bearer_token: Option<String>,
        allow_private_endpoints: bool,
    ) -> Result<Self, SdkError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let trimmed = base_url.trim_end_matches('/');
        if !is_valid_peer_endpoint_url(trimmed) {
            return Err(SdkError::InvalidUrl(trimmed.to_owned()));
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(SsrfSafeDnsResolver::new(
                allow_private_endpoints,
            )))
            .redirect(RedirectPolicy::none())
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| SdkError::Network(e.to_string()))?;
        Ok(Self {
            base_url: trimmed.to_owned(),
            bearer_token: bearer_token.map(zeroize::Zeroizing::new),
            max_retries_429: 2,
            http,
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub fn bearer_token(&self) -> Option<&str> {
        self.bearer_token.as_deref().map(String::as_str)
    }

    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(zeroize::Zeroizing::new(token.into()));
        self
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, SdkError> {
        let url = format!("{}{}", self.base_url, path);
        let mut attempts = 0_u32;
        loop {
            let mut req = self.http.request(method.clone(), &url);
            if let Some(ref tok) = self.bearer_token {
                req = req.header(AUTHORIZATION, format!("Bearer {}", tok.as_str()));
            }
            if let Some(b) = body {
                req = req.json(b);
            }

            let resp = req.send().await.map_err(|e| SdkError::Network(e.to_string()))?;
            let status = resp.status();
            if status == StatusCode::TOO_MANY_REQUESTS && attempts < self.max_retries_429 {
                let wait_secs = resp
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1)
                    .min(10);
                attempts += 1;
                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                continue;
            }

            let val: Value = resp
                .json()
                .await
                .unwrap_or_else(|_| json!({ "status": status.as_u16() }));
            if !status.is_success() {
                let code = val
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let message = val
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .map_or_else(|| val.to_string(), ToOwned::to_owned);
                return Err(SdkError::Protocol {
                    status: status.as_u16(),
                    code,
                    message,
                });
            }
            return Ok(val);
        }
    }

    /// Fetches and verifies the node's `NodeIdentityDocument` (`GET /v1/node`).
    ///
    /// # Errors
    /// Returns `SdkError` on network, protocol, or signature verification failure.
    pub async fn get_node(
        &self,
        expected_node_did: Option<&str>,
    ) -> Result<NodeIdentityDocument, SdkError> {
        let val = self.request_json(Method::GET, "/v1/node", None).await?;
        let check = verify_node_identity_value(
            &val,
            &NodeIdentityVerificationOptions {
                expected_root_public_key: None,
                expected_node_did,
            },
        );
        if !check.valid {
            return Err(SdkError::Core(
                check
                    .reason
                    .unwrap_or_else(|| "Invalid NodeIdentityDocument signature.".to_owned()),
            ));
        }
        serde_json::from_value(val).map_err(|e| SdkError::Core(e.to_string()))
    }

    /// Lists states (`GET /v1/state`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn list_states(&self, status: Option<&str>) -> Result<Value, SdkError> {
        let path = if let Some(s) = status {
            if !matches!(s, "NEGOTIATING" | "ESCALATED" | "COMMITTED" | "REJECTED") {
                return Err(SdkError::Core(format!("Invalid state status filter '{s}'.")));
            }
            format!("/v1/state?status={s}")
        } else {
            "/v1/state".to_owned()
        };
        self.request_json(Method::GET, &path, None).await
    }

    /// Fetches a single state object (`GET /v1/state/<uri>`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn get_state(&self, state_uri: &str) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_state_uri(state_uri) {
            return Err(SdkError::Core(format!("Invalid state URI '{state_uri}'.")));
        }
        self.request_json(Method::GET, &format!("/v1/state/{state_uri}"), None)
            .await
    }

    /// Fetches the lightweight state head (`GET /v1/state/<uri>/head`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP failure.
    pub async fn get_state_head(&self, state_uri: &str) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_state_uri(state_uri) {
            return Err(SdkError::Core(format!("Invalid state URI '{state_uri}'.")));
        }
        self.request_json(Method::GET, &format!("/v1/state/{state_uri}/head"), None)
            .await
    }

    /// Fetches the causal ledger history (`GET /v1/ledger/<uri>`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP failure.
    pub async fn get_ledger(&self, state_uri: &str) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_state_uri(state_uri) {
            return Err(SdkError::Core(format!("Invalid state URI '{state_uri}'.")));
        }
        self.request_json(Method::GET, &format!("/v1/ledger/{state_uri}"), None)
            .await
    }

    /// Lists registered schemas (`GET /v1/schemas`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP failure.
    pub async fn list_schemas(&self) -> Result<Value, SdkError> {
        self.request_json(Method::GET, "/v1/schemas", None).await
    }

    /// Fetches a schema manifest and JSON Schema definition (`GET /v1/schemas/<uri>`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or validation failure.
    pub async fn get_schema(&self, schema_uri: &str) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_schema_uri(schema_uri) {
            return Err(SdkError::Core(format!("Invalid schema URI '{schema_uri}'.")));
        }
        self.request_json(Method::GET, &format!("/v1/schemas/{schema_uri}"), None)
            .await
    }

    /// Triggers pull-based ledger synchronization from a trusted peer (`POST /v1/ledger/sync`).
    ///
    /// # Errors
    /// Returns `SdkError` on validation, HTTP, or protocol failure.
    pub async fn sync_ledger(
        &self,
        peer_did: &str,
        state_uri: &str,
        endpoint: Option<&str>,
        allow_private_endpoints: bool,
    ) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_did(peer_did) {
            return Err(SdkError::Core(format!("Invalid peer DID '{peer_did}'.")));
        }
        if !portus_protocol_core::validation::is_valid_state_uri(state_uri) {
            return Err(SdkError::Core(format!("Invalid state URI '{state_uri}'.")));
        }
        let body = json!({
            "peer_did": peer_did,
            "state_uri": state_uri,
            "endpoint": endpoint,
            "allow_private_endpoints": allow_private_endpoints,
        });
        self.request_json(Method::POST, "/v1/ledger/sync", Some(&body))
            .await
    }

    /// Lists roles (`GET /v1/roles`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn list_roles(&self) -> Result<Value, SdkError> {
        self.request_json(Method::GET, "/v1/roles", None).await
    }

    /// Fetches escalated cards on the Attention Deck (`GET /v1/deck`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn get_deck(&self) -> Result<Value, SdkError> {
        self.get_deck_filtered(None, None, None, None).await
    }

    /// Fetches hydrated Attention Deck cards (`GET /v1/deck`) with optional query filters.
    ///
    /// # Errors
    /// Returns `SdkError` on validation, HTTP, or auth failure.
    pub async fn get_deck_filtered(
        &self,
        human_did: Option<&str>,
        intermediary_agent_did: Option<&str>,
        role_uri: Option<&str>,
        urgency: Option<&str>,
    ) -> Result<Value, SdkError> {
        let mut params: Vec<(&str, &str)> = Vec::new();
        if let Some(h) = human_did {
            params.push(("human_did", h));
        }
        if let Some(i) = intermediary_agent_did {
            params.push(("intermediary_agent_did", i));
        }
        if let Some(r) = role_uri {
            params.push(("role_uri", r));
        }
        if let Some(u) = urgency {
            params.push(("urgency", u));
        }
        let path = if params.is_empty() {
            "/v1/deck".to_owned()
        } else {
            let mut url = reqwest::Url::parse("http://localhost/v1/deck")
                .map_err(|e| SdkError::Core(e.to_string()))?;
            {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in params {
                    pairs.append_pair(k, v);
                }
            }
            match url.query() {
                Some(q) => format!("/v1/deck?{q}"),
                None => "/v1/deck".to_owned(),
            }
        };
        self.request_json(Method::GET, &path, None).await
    }

    /// Fetches a single hydrated Attention Deck card (`GET /v1/deck/<state_uri>`).
    ///
    /// # Errors
    /// Returns `SdkError` on validation, HTTP, or auth failure.
    pub async fn get_deck_card(&self, state_uri: &str) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_state_uri(state_uri) {
            return Err(SdkError::Core(format!("Invalid state URI '{state_uri}'.")));
        }
        self.request_json(Method::GET, &format!("/v1/deck/{state_uri}"), None)
            .await
    }

    /// Fetches Attention Deck autonomy KPIs and escalation metrics (`GET /v1/metrics/attention`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn attention_metrics(&self) -> Result<Value, SdkError> {
        self.request_json(Method::GET, "/v1/metrics/attention", None)
            .await
    }

    /// Hot-swaps role humans/quorum/TTL via a signed `ROLE_UPDATE` `AdminAction`
    /// (`PUT /v1/roles/<role_uri>/humans`).
    ///
    /// # Errors
    /// Returns `SdkError` on validation, HTTP, or protocol rejection.
    pub async fn hot_swap_role_humans(
        &self,
        role_uri: &str,
        action: &AdminAction,
    ) -> Result<Value, SdkError> {
        if !portus_protocol_core::validation::is_valid_role_uri(role_uri) {
            return Err(SdkError::Core(format!("Invalid role URI '{role_uri}'.")));
        }
        let body = serde_json::to_value(action).map_err(|e| SdkError::Core(e.to_string()))?;
        self.request_json(
            Method::PUT,
            &format!("/v1/roles/{role_uri}/humans"),
            Some(&body),
        )
        .await
    }

    /// Submits a signed `AdminAction` (`ROLE_UPDATE`, `PEER_TRUST`, or `KEY_ROTATE`) to
    /// `POST /v1/admin/action`.
    ///
    /// # Errors
    /// Returns `SdkError` on serialization, HTTP, or protocol rejection.
    pub async fn execute_admin_action(&self, action: &AdminAction) -> Result<Value, SdkError> {
        let body = serde_json::to_value(action).map_err(|e| SdkError::Core(e.to_string()))?;
        self.request_json(Method::POST, "/v1/admin/action", Some(&body))
            .await
    }

    /// Lists admin audit records (`GET /v1/admin/audit`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn list_admin_audit(
        &self,
        limit: Option<usize>,
        actor_did: Option<&str>,
        action: Option<&str>,
    ) -> Result<Value, SdkError> {
        let mut url = reqwest::Url::parse("http://localhost/v1/admin/audit")
            .map_err(|e| SdkError::Core(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(lim) = limit {
                pairs.append_pair("limit", &lim.to_string());
            }
            if let Some(did) = actor_did {
                pairs.append_pair("actor_did", did);
            }
            if let Some(act) = action {
                pairs.append_pair("action", act);
            }
        }
        let path = match url.query() {
            Some(q) if !q.is_empty() => format!("/v1/admin/audit?{q}"),
            _ => "/v1/admin/audit".to_owned(),
        };
        self.request_json(Method::GET, &path, None).await
    }

    /// Submits a signed `IntentPacket` (`POST /v1/packets`).
    ///
    /// # Errors
    /// Returns `SdkError` on serialization, HTTP, or protocol rejection.
    pub async fn send_packet(&self, packet: &IntentPacket) -> Result<Value, SdkError> {
        let body = serde_json::to_value(packet).map_err(|e| SdkError::Core(e.to_string()))?;
        self.request_json(Method::POST, "/v1/packets", Some(&body))
            .await
    }

    /// Submits a zero-custody `ResolutionEnvelope` (`POST /v1/deck/resolve`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or protocol rejection.
    pub async fn resolve_with_envelope(
        &self,
        envelope: &ResolutionEnvelope,
        resolves_to_intent: Option<ResolvesToIntent>,
        payload_override: Option<Map<String, Value>>,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "state_uri": envelope.state_uri,
            "human_did": envelope.human_did,
            "action_id": envelope.action_id,
            "resolves_to_intent": resolves_to_intent.or(envelope.resolves_to_intent),
            "payload_override": payload_override.or_else(|| envelope.payload_override.clone()),
            "resolution_envelope": envelope,
        });
        self.request_json(Method::POST, "/v1/deck/resolve", Some(&body))
            .await
    }

    /// Submits a signed `IntroductionToken` (`POST /v1/peers/introduce`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or protocol rejection.
    pub async fn introduce_peer(
        &self,
        token: &IntroductionToken,
        endpoint: Option<&str>,
        mirror_grant: bool,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "token": token,
            "endpoint": endpoint,
            "mirror_grant": mirror_grant,
        });
        self.request_json(Method::POST, "/v1/peers/introduce", Some(&body))
            .await
    }

    /// Queries the optional legacy bridge adapter status (`GET /v1/bridge/status`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn get_bridge_status(&self) -> Result<Value, SdkError> {
        self.request_json(Method::GET, "/v1/bridge/status", None)
            .await
    }

    /// Submits signed `LEGACY_BRIDGE` packets and/or `ResolutionEnvelope`s from an external bridge
    /// adapter (`POST /v1/bridge/sync`).
    ///
    /// # Errors
    /// Returns `SdkError` on serialization, HTTP, or protocol rejection.
    pub async fn sync_bridge(
        &self,
        packets: &[IntentPacket],
        resolutions: &[ResolutionEnvelope],
    ) -> Result<Value, SdkError> {
        let body = json!({
            "packets": packets,
            "resolutions": resolutions,
        });
        self.request_json(Method::POST, "/v1/bridge/sync", Some(&body))
            .await
    }
}
