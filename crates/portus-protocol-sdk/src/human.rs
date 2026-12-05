//! Dedicated zero-custody `HumanClient` for Attention Deck review, `ResolutionEnvelope`
//! signing/submission, PTO role hot-swap, signed admin actions, and filtered live streams.

use chrono::Utc;
use portus_protocol_core::did::SigningKey;
use portus_protocol_core::contracts::{
    AdminAction, AdminActionKind, HydratedDeckCard, ResolutionEnvelope, ResolvesToIntent,
};
use portus_protocol_core::signer::{sign_admin_action, sign_resolution_envelope};
use serde_json::{Map, Value};

use crate::agent::{AgentEventStream, AgentInbox};
use crate::client::{PortusClient, SdkError};

/// Zero-custody human client for Attention Deck operations and signed administrative actions.
#[derive(Clone)]
pub struct HumanClient {
    pub client: PortusClient,
    pub human_did: String,
    signing_key: SigningKey,
}

impl std::fmt::Debug for HumanClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HumanClient")
            .field("human_did", &self.human_did)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl HumanClient {
    /// Creates a new `HumanClient` bound to `human_did` and its ML-DSA-65 `signing_key`.
    #[must_use]
    pub fn new(
        client: PortusClient,
        human_did: impl Into<String>,
        signing_key: SigningKey,
    ) -> Self {
        Self {
            client,
            human_did: human_did.into(),
            signing_key,
        }
    }

    /// Lists hydrated Attention Deck cards assigned to this human (`GET /v1/deck?human_did=...`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP, auth, or deserialization failure.
    pub async fn list_deck(
        &self,
        role_uri: Option<&str>,
        urgency: Option<&str>,
    ) -> Result<Vec<HydratedDeckCard>, SdkError> {
        self.list_deck_filtered(Some(&self.human_did), None, role_uri, urgency)
            .await
    }

    /// Lists hydrated Attention Deck cards with arbitrary query filters (`GET /v1/deck`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP, auth, or deserialization failure.
    pub async fn list_deck_filtered(
        &self,
        human_did: Option<&str>,
        intermediary_agent_did: Option<&str>,
        role_uri: Option<&str>,
        urgency: Option<&str>,
    ) -> Result<Vec<HydratedDeckCard>, SdkError> {
        let val = self
            .client
            .get_deck_filtered(human_did, intermediary_agent_did, role_uri, urgency)
            .await?;
        let cards_val = val
            .get("cards")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(cards_val).map_err(|e| SdkError::Core(e.to_string()))
    }

    /// Fetches a single hydrated Attention Deck card (`GET /v1/deck/<state_uri>`).
    ///
    /// # Errors
    /// Returns `SdkError` on validation, HTTP, or deserialization failure.
    pub async fn get_card(&self, state_uri: &str) -> Result<HydratedDeckCard, SdkError> {
        let val = self.client.get_deck_card(state_uri).await?;
        serde_json::from_value(val).map_err(|e| SdkError::Core(e.to_string()))
    }

    /// Signs a zero-custody `ResolutionEnvelope` locally without network I/O.
    ///
    /// # Errors
    /// Returns `SdkError::Core` if signing or validation fails.
    pub fn sign_resolution(
        &self,
        state_uri: &str,
        action_id: &str,
        resolves_to_intent: Option<ResolvesToIntent>,
        payload_override: Option<Map<String, Value>>,
    ) -> Result<ResolutionEnvelope, SdkError> {
        sign_resolution_envelope(
            &ResolutionEnvelope {
                state_uri: state_uri.to_owned(),
                human_did: self.human_did.clone(),
                action_id: action_id.to_owned(),
                resolves_to_intent,
                payload_override,
                timestamp: Utc::now().to_rfc3339(),
                signature: String::new(),
            },
            &self.signing_key,
        )
        .map_err(|e| SdkError::Core(e.to_string()))
    }

    /// Signs and submits a zero-custody `ResolutionEnvelope` (`POST /v1/deck/resolve`).
    ///
    /// # Errors
    /// Returns `SdkError` on signing, HTTP, or protocol rejection.
    pub async fn resolve_card(
        &self,
        state_uri: &str,
        action_id: &str,
        resolves_to_intent: Option<ResolvesToIntent>,
        payload_override: Option<Map<String, Value>>,
    ) -> Result<Value, SdkError> {
        let env = self.sign_resolution(
            state_uri,
            action_id,
            resolves_to_intent,
            payload_override.clone(),
        )?;
        self.client
            .resolve_with_envelope(&env, resolves_to_intent, payload_override)
            .await
    }

    /// Signs a `ROLE_UPDATE` `AdminAction` and hot-swaps a role's escalation humans, quorum, and
    /// optional `escalation_ttl` (`PUT /v1/roles/<role_uri>/humans`).
    ///
    /// # Errors
    /// Returns `SdkError` on signing, HTTP, or protocol rejection.
    pub async fn hot_swap_role_humans(
        &self,
        role_uri: &str,
        escalation_human_dids: Vec<String>,
        quorum_required: Option<u32>,
        escalation_ttl: Option<Option<String>>,
    ) -> Result<Value, SdkError> {
        let mut payload = Map::new();
        payload.insert(
            "escalation_human_dids".to_owned(),
            Value::Array(escalation_human_dids.into_iter().map(Value::String).collect()),
        );
        if let Some(q) = quorum_required {
            payload.insert("quorum_required".to_owned(), Value::from(q));
        }
        if let Some(ttl_opt) = escalation_ttl {
            payload.insert(
                "escalation_ttl".to_owned(),
                ttl_opt.map_or(Value::Null, Value::String),
            );
        }
        let action = sign_admin_action(
            &AdminAction {
                actor_did: self.human_did.clone(),
                action: AdminActionKind::RoleUpdate,
                target: role_uri.to_owned(),
                payload,
                timestamp: Utc::now().to_rfc3339(),
                signature: String::new(),
            },
            &self.signing_key,
        )
        .map_err(|e| SdkError::Core(e.to_string()))?;
        self.client.hot_swap_role_humans(role_uri, &action).await
    }

    /// Signs and submits an `AdminAction` (`ROLE_UPDATE`, `PEER_TRUST`, `KEY_ROTATE`) to
    /// `POST /v1/admin/action`.
    ///
    /// # Errors
    /// Returns `SdkError` on signing, HTTP, or protocol rejection.
    pub async fn execute_admin_action(
        &self,
        kind: AdminActionKind,
        target: &str,
        payload: Map<String, Value>,
    ) -> Result<Value, SdkError> {
        let action = sign_admin_action(
            &AdminAction {
                actor_did: self.human_did.clone(),
                action: kind,
                target: target.to_owned(),
                payload,
                timestamp: Utc::now().to_rfc3339(),
                signature: String::new(),
            },
            &self.signing_key,
        )
        .map_err(|e| SdkError::Core(e.to_string()))?;
        self.client.execute_admin_action(&action).await
    }

    /// Queries the node's admin audit log (`GET /v1/admin/audit`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or auth failure.
    pub async fn list_admin_audit(
        &self,
        limit: Option<usize>,
        actor_did: Option<&str>,
        action: Option<&str>,
    ) -> Result<Value, SdkError> {
        self.client
            .list_admin_audit(limit, actor_did, action)
            .await
    }

    /// Connects to the daemon's real-time WebSocket stream (`GET /v1/stream`) filtered to this
    /// human's DID and optional `events`, `role_uri`, and `urgency`.
    ///
    /// # Errors
    /// Returns `SdkError` on URL, header, or WebSocket handshake failure.
    pub async fn subscribe_stream(
        &self,
        events: Option<&[&str]>,
        role_uri: Option<&str>,
        urgency: Option<&str>,
    ) -> Result<AgentEventStream, SdkError> {
        AgentInbox::new(self.client.clone())
            .subscribe_stream_filtered(events, role_uri, Some(&self.human_did), urgency)
            .await
    }
}
