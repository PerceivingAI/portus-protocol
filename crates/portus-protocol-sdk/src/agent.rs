//! High-level `AgentClient` and `AgentInbox` built over `PortusClient` and `portus-protocol-core`.

use std::future::Future;

use chrono::Utc;
use portus_protocol_core::did::SigningKey;
use futures_util::StreamExt as _;
use portus_protocol_core::capability::{DelegateCapabilityParams, delegate_capability_token};
use portus_protocol_core::contracts::{
    CapabilityAttenuation, GatekeeperMetadata, IntentPacket, IntentVerb, NodeIdentityDocument,
    PacketPayload, PacketSender, PacketTarget, PatchOperation, ResolutionEnvelope,
    ResolvesToIntent, StateContext,
};
use portus_protocol_core::signer::{sign_intent_packet, sign_resolution_envelope};
use serde_json::{Map, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

use crate::client::{PortusClient, SdkError};

/// High-level autonomous agent client for signing and submitting Portus `IntentPacket`s.
#[derive(Clone)]
pub struct AgentClient {
    pub client: PortusClient,
    pub actor_did: String,
    pub role_uri: String,
    pub capability_token: String,
    signing_key: SigningKey,
}

impl std::fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentClient")
            .field("actor_did", &self.actor_did)
            .field("role_uri", &self.role_uri)
            .finish_non_exhaustive()
    }
}

impl AgentClient {
    #[must_use]
    pub fn new(
        client: PortusClient,
        actor_did: impl Into<String>,
        role_uri: impl Into<String>,
        capability_token: impl Into<String>,
        signing_key: SigningKey,
    ) -> Self {
        let cap = capability_token.into();
        let authed_client = client.with_bearer_token(cap.clone());
        Self {
            client: authed_client,
            actor_did: actor_did.into(),
            role_uri: role_uri.into(),
            capability_token: cap,
            signing_key,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_and_sign_packet(
        &self,
        intent: IntentVerb,
        state_uri: &str,
        target_role_uri: Option<&str>,
        parent_packet_id: Option<String>,
        state_version: u64,
        hop_count: u32,
        schema_uri: &str,
        patch_op: PatchOperation,
        data: Map<String, Value>,
    ) -> Result<IntentPacket, SdkError> {
        let unsigned = IntentPacket {
            packet_id: format!("pkt_{}", Uuid::now_v7()),
            protocol_version: "0.1.0".to_owned(),
            timestamp: Utc::now().to_rfc3339(),
            sender: PacketSender {
                actor_did: self.actor_did.clone(),
                on_behalf_of_role: self.role_uri.clone(),
                capability_token: self.capability_token.clone(),
            },
            target: PacketTarget {
                role_uri: Some(
                    target_role_uri
                        .unwrap_or(self.role_uri.as_str())
                        .to_owned(),
                ),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: state_uri.to_owned(),
                parent_packet_id,
                state_version,
                hop_count,
            },
            intent,
            resolves_to_intent: None,
            payload: PacketPayload {
                schema_uri: schema_uri.to_owned(),
                patch_op,
                data,
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: true,
                breach_reasons: None,
                trust_proof: None,
            },
            a2h_presentation: None,
            signature: String::new(),
        };
        sign_intent_packet(&unsigned, &self.signing_key).map_err(|e| SdkError::Core(e.to_string()))
    }

    /// Submits a signed `PROPOSE` packet.
    ///
    /// # Errors
    /// Returns `SdkError` on signing, network, or protocol failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn propose(
        &self,
        state_uri: &str,
        target_role_uri: Option<&str>,
        parent_packet_id: Option<String>,
        state_version: u64,
        hop_count: u32,
        schema_uri: &str,
        patch_op: PatchOperation,
        data: Map<String, Value>,
    ) -> Result<Value, SdkError> {
        let pkt = self.build_and_sign_packet(
            IntentVerb::Propose,
            state_uri,
            target_role_uri,
            parent_packet_id,
            state_version,
            hop_count,
            schema_uri,
            patch_op,
            data,
        )?;
        self.client.send_packet(&pkt).await
    }

    /// Submits a signed `COMMIT` packet.
    ///
    /// # Errors
    /// Returns `SdkError` on signing, network, or protocol failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit(
        &self,
        state_uri: &str,
        target_role_uri: Option<&str>,
        parent_packet_id: Option<String>,
        state_version: u64,
        hop_count: u32,
        schema_uri: &str,
        patch_op: PatchOperation,
        data: Map<String, Value>,
    ) -> Result<Value, SdkError> {
        let pkt = self.build_and_sign_packet(
            IntentVerb::Commit,
            state_uri,
            target_role_uri,
            parent_packet_id,
            state_version,
            hop_count,
            schema_uri,
            patch_op,
            data,
        )?;
        self.client.send_packet(&pkt).await
    }

    /// Submits a signed `REJECT` packet.
    ///
    /// # Errors
    /// Returns `SdkError` on signing, network, or protocol failure.
    pub async fn reject(
        &self,
        state_uri: &str,
        parent_packet_id: Option<String>,
        state_version: u64,
        schema_uri: &str,
    ) -> Result<Value, SdkError> {
        let pkt = self.build_and_sign_packet(
            IntentVerb::Reject,
            state_uri,
            None,
            parent_packet_id,
            state_version,
            0,
            schema_uri,
            PatchOperation::Replace,
            Map::new(),
        )?;
        self.client.send_packet(&pkt).await
    }

    /// Submits a signed `QUERY` packet.
    ///
    /// # Errors
    /// Returns `SdkError` on signing, network, or protocol failure.
    pub async fn query(
        &self,
        state_uri: &str,
        parent_packet_id: Option<String>,
        state_version: u64,
        schema_uri: &str,
    ) -> Result<Value, SdkError> {
        let pkt = self.build_and_sign_packet(
            IntentVerb::Query,
            state_uri,
            None,
            parent_packet_id,
            state_version,
            0,
            schema_uri,
            PatchOperation::Merge,
            Map::new(),
        )?;
        self.client.send_packet(&pkt).await
    }

    /// Attenuates and sub-delegates this agent's capability token to `subject_did`.
    ///
    /// # Errors
    /// Returns `SdkError::Core` if monotonic attenuation fails.
    pub fn delegate(
        &self,
        subject_did: &str,
        attenuations: Vec<CapabilityAttenuation>,
        ttl_seconds: Option<i64>,
    ) -> Result<String, SdkError> {
        delegate_capability_token(&DelegateCapabilityParams {
            parent_token: &self.capability_token,
            delegator_key: &self.signing_key,
            subject_did,
            attenuations,
            ttl_seconds,
            exp: None,
            nbf: None,
            audience: None,
            now_epoch_seconds: None,
        })
        .map_err(|e| SdkError::Core(e.to_string()))
    }

    /// Discovers and cryptographically verifies a remote peer node via `GET /v1/node`.
    ///
    /// # Errors
    /// Returns `SdkError` on SSRF, HTTP, or signature verification failure.
    pub async fn discover_peer(
        &self,
        peer_endpoint: &str,
        expected_node_did: Option<&str>,
    ) -> Result<NodeIdentityDocument, SdkError> {
        let peer_client = PortusClient::new(peer_endpoint, None)?;
        peer_client.get_node(expected_node_did).await
    }

    /// Signs and submits a zero-custody `ResolutionEnvelope` on behalf of a human signer.
    ///
    /// # Errors
    /// Returns `SdkError` on signing or protocol rejection.
    pub async fn resolve_with_envelope(
        &self,
        state_uri: &str,
        human_did: &str,
        human_key: &SigningKey,
        action_id: &str,
        resolves_to_intent: Option<ResolvesToIntent>,
        payload_override: Option<Map<String, Value>>,
    ) -> Result<Value, SdkError> {
        let env = sign_resolution_envelope(
            &ResolutionEnvelope {
                state_uri: state_uri.to_owned(),
                human_did: human_did.to_owned(),
                action_id: action_id.to_owned(),
                resolves_to_intent,
                payload_override: payload_override.clone(),
                timestamp: Utc::now().to_rfc3339(),
                signature: String::new(),
            },
            human_key,
        )
        .map_err(|e| SdkError::Core(e.to_string()))?;
        self.client
            .resolve_with_envelope(&env, resolves_to_intent, payload_override)
            .await
    }

    /// Executes an optimistic-concurrency write closure (`attempt_fn(parent_packet_id, next_version)`),
    /// automatically fetching the latest state head and rebasing on `409 PORTUS-E-CONFLICT` up to
    /// `max_retries` times.
    ///
    /// # Errors
    /// Returns `SdkError` if head lookup fails, a non-conflict error occurs, or retries are exhausted.
    pub async fn with_conflict_rebase<F, Fut>(
        &self,
        state_uri: &str,
        max_retries: u32,
        mut attempt_fn: F,
    ) -> Result<Value, SdkError>
    where
        F: FnMut(Option<String>, u64) -> Fut,
        Fut: Future<Output = Result<Value, SdkError>>,
    {
        let mut attempt = 0_u32;
        loop {
            let (parent_packet_id, next_version) = match self.client.get_state_head(state_uri).await {
                Ok(head) => {
                    let cur_ver = head
                        .get("current_version")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let last_pkt = head
                        .get("last_packet_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    (last_pkt, cur_ver.saturating_add(1))
                }
                Err(SdkError::Protocol { status: 404, .. }) => (None, 1),
                Err(e) => return Err(e),
            };

            match attempt_fn(parent_packet_id, next_version).await {
                Ok(val) => return Ok(val),
                Err(SdkError::Protocol {
                    status,
                    code,
                    message,
                }) if (status == 409 || code.as_deref() == Some("PORTUS-E-CONFLICT"))
                    && attempt < max_retries =>
                {
                    let _ = message;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Triggers pull-based ledger synchronization from a trusted peer (`POST /v1/ledger/sync`).
    ///
    /// # Errors
    /// Returns `SdkError` on validation, HTTP, or protocol failure.
    pub async fn sync_state_from_peer(
        &self,
        peer_did: &str,
        state_uri: &str,
        endpoint: Option<&str>,
        allow_private_endpoints: bool,
    ) -> Result<Value, SdkError> {
        self.client
            .sync_ledger(peer_did, state_uri, endpoint, allow_private_endpoints)
            .await
    }
}

/// Live WebSocket event stream connected to a node's `GET /v1/stream`.
pub struct AgentEventStream {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl std::fmt::Debug for AgentEventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentEventStream").finish_non_exhaustive()
    }
}

impl AgentEventStream {
    /// Reads the next parsed JSON daemon event from `/v1/stream`, ignoring pings/pongs.
    /// Returns `None` when the server closes the connection.
    pub async fn next_event(&mut self) -> Option<Result<Value, SdkError>> {
        while let Some(item) = self.ws.next().await {
            match item {
                Ok(WsMessage::Text(text)) => {
                    return Some(
                        serde_json::from_str::<Value>(text.as_str())
                            .map_err(|e| SdkError::Network(format!("Invalid WS event JSON: {e}"))),
                    );
                }
                Ok(WsMessage::Binary(bytes)) => {
                    return Some(
                        serde_json::from_slice::<Value>(&bytes)
                            .map_err(|e| SdkError::Network(format!("Invalid WS event JSON: {e}"))),
                    );
                }
                Ok(WsMessage::Close(_)) => return None,
                Ok(WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Frame(_)) => {}
                Err(e) => return Some(Err(SdkError::Network(e.to_string()))),
            }
        }
        None
    }

    /// Gracefully closes the WebSocket stream.
    ///
    /// # Errors
    /// Returns `SdkError::Network` if sending the WebSocket close frame fails.
    pub async fn close(&mut self) -> Result<(), SdkError> {
        self.ws
            .close(None)
            .await
            .map_err(|e| SdkError::Network(e.to_string()))
    }
}

/// Polling and WebSocket inbox for an agent consuming escalated and negotiating state updates.
#[derive(Debug, Clone)]
pub struct AgentInbox {
    client: PortusClient,
}

impl AgentInbox {
    #[must_use]
    pub const fn new(client: PortusClient) -> Self {
        Self { client }
    }

    /// Polls pending escalated cards on the Attention Deck (`GET /v1/deck`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn poll_deck(&self) -> Result<Value, SdkError> {
        self.client.get_deck().await
    }

    /// Polls active negotiating states (`GET /v1/state?status=NEGOTIATING`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn poll_negotiating(&self) -> Result<Value, SdkError> {
        self.client.list_states(Some("NEGOTIATING")).await
    }

    /// Connects to the daemon's real-time WebSocket event stream (`GET /v1/stream`)
    /// using the client's UCAN bearer token if configured.
    ///
    /// # Errors
    /// Returns `SdkError` if URL conversion, header construction, or WebSocket handshake fails.
    pub async fn subscribe_stream(&self) -> Result<AgentEventStream, SdkError> {
        self.subscribe_stream_filtered(None, None, None, None).await
    }

    /// Connects to `GET /v1/stream` with optional `events`, `role_uri`, `human_did`, and `urgency`
    /// query filters.
    ///
    /// # Errors
    /// Returns `SdkError` if URL conversion, header construction, or WebSocket handshake fails.
    pub async fn subscribe_stream_filtered(
        &self,
        events: Option<&[&str]>,
        role_uri: Option<&str>,
        human_did: Option<&str>,
        urgency: Option<&str>,
    ) -> Result<AgentEventStream, SdkError> {
        let base = self.client.base_url();
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}/v1/stream")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}/v1/stream")
        } else {
            return Err(SdkError::InvalidUrl(format!(
                "Cannot convert base URL '{base}' to WebSocket URL."
            )));
        };

        let mut parsed =
            reqwest::Url::parse(&ws_base).map_err(|e| SdkError::InvalidUrl(e.to_string()))?;
        {
            let mut pairs = parsed.query_pairs_mut();
            if let Some(evts) = events
                && !evts.is_empty()
            {
                pairs.append_pair("events", &evts.join(","));
            }
            if let Some(r) = role_uri {
                pairs.append_pair("role_uri", r);
            }
            if let Some(h) = human_did {
                pairs.append_pair("human_did", h);
            }
            if let Some(u) = urgency {
                pairs.append_pair("urgency", u);
            }
        }
        let ws_url = parsed.to_string();

        let mut req = ws_url
            .into_client_request()
            .map_err(|e| SdkError::InvalidUrl(e.to_string()))?;
        if let Some(tok) = self.client.bearer_token() {
            let val = HeaderValue::from_str(&format!("Bearer {tok}"))
                .map_err(|e| SdkError::Core(format!("Invalid bearer token header: {e}")))?;
            req.headers_mut().insert(AUTHORIZATION, val);
        }

        let (ws, _resp) = tokio_tungstenite::connect_async(req)
            .await
            .map_err(|e| SdkError::Network(format!("WebSocket connect error: {e}")))?;
        Ok(AgentEventStream { ws })
    }
}
