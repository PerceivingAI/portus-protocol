//! Standalone untrusted `ADR-023` relay client for `portus-protocol-sdk` (depends only on `portus-protocol-core`).

use std::time::Duration;

use chrono::Utc;
use portus_protocol_core::did::SigningKey;
use portus_protocol_core::contracts::{
    NodeIdentityDocument, RelayEnqueueRequest, RelayEnvelopeType, RelayPullRequest,
    RelayPullResponse,
};
use portus_protocol_core::signer::{
    NodeIdentityVerificationOptions, sign_canonical_payload, verify_node_identity_value,
};
use portus_protocol_core::validation::is_valid_peer_endpoint_url;
use reqwest::redirect::Policy as RedirectPolicy;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::client::SdkError;

/// SDK client for an untrusted store-and-forward `ADR-023` relay.
#[derive(Debug, Clone)]
pub struct PortusRelayClient {
    base_url: String,
    http: reqwest::Client,
}

impl PortusRelayClient {
    /// Creates a new `PortusRelayClient` with `PORTUS-SEC-003` DNS-pinning SSRF checks
    /// (blocking cloud metadata, link-local, loopback, and private ranges) and no redirects.
    ///
    /// # Errors
    /// Returns `SdkError::InvalidUrl` if `base_url` is disallowed.
    pub fn new(base_url: &str) -> Result<Self, SdkError> {
        Self::new_with_options(base_url, false)
    }

    /// Creates a `PortusRelayClient` with explicit `allow_private_endpoints` control
    /// (cloud metadata and link-local IPs remain unconditionally blocked).
    ///
    /// # Errors
    /// Returns `SdkError::InvalidUrl` if `base_url` is disallowed.
    pub fn new_with_options(
        base_url: &str,
        allow_private_endpoints: bool,
    ) -> Result<Self, SdkError> {
        let trimmed = base_url.trim_end_matches('/');
        if !is_valid_peer_endpoint_url(trimmed) {
            return Err(SdkError::InvalidUrl(trimmed.to_owned()));
        }
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(
                crate::client::SsrfSafeDnsResolver::new(allow_private_endpoints),
            ))
            .redirect(RedirectPolicy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| SdkError::Network(e.to_string()))?;
        Ok(Self {
            base_url: trimmed.to_owned(),
            http,
        })
    }

    /// Enqueues an end-to-end signed envelope on the relay.
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or relay rejection.
    pub async fn enqueue(
        &self,
        recipient_did: &str,
        envelope_type: RelayEnvelopeType,
        sender_did: Option<String>,
        payload: Map<String, Value>,
        ttl_seconds: Option<u64>,
    ) -> Result<Value, SdkError> {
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
            .map_err(|e| SdkError::Network(e.to_string()))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(parse_relay_protocol_error(status.as_u16(), &text));
        }
        serde_json::from_str::<Value>(&text).map_err(|e| SdkError::Network(e.to_string()))
    }

    /// Pulls and optionally acknowledges envelopes from the relay mailbox.
    ///
    /// # Errors
    /// Returns `SdkError` on signing, HTTP, or protocol failure.
    pub async fn pull(
        &self,
        recipient_did: &str,
        signing_key: &SigningKey,
        limit: Option<u32>,
        ack_ids: Option<Vec<String>>,
    ) -> Result<RelayPullResponse, SdkError> {
        let mut unsigned = RelayPullRequest {
            recipient_did: recipient_did.to_owned(),
            timestamp: Utc::now().to_rfc3339(),
            nonce: format!("nonce_{}", Uuid::new_v4()),
            limit,
            ack_ids,
            signature: String::new(),
        };
        let mut val = serde_json::to_value(&unsigned).map_err(|e| SdkError::Core(e.to_string()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove("signature");
        }
        unsigned.signature =
            sign_canonical_payload(&val, signing_key).map_err(|e| SdkError::Core(e.to_string()))?;

        let resp = self
            .http
            .post(format!("{}/v1/relay/pull", self.base_url))
            .json(&unsigned)
            .send()
            .await
            .map_err(|e| SdkError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(parse_relay_protocol_error(status.as_u16(), &text));
        }
        resp.json::<RelayPullResponse>()
            .await
            .map_err(|e| SdkError::Network(e.to_string()))
    }

    /// Publishes a signed `NodeIdentityDocument` to the relay (`PUT /v1/relay/node`).
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or relay rejection.
    pub async fn publish_node_identity(
        &self,
        doc: &NodeIdentityDocument,
    ) -> Result<Value, SdkError> {
        let resp = self
            .http
            .put(format!("{}/v1/relay/node", self.base_url))
            .json(doc)
            .send()
            .await
            .map_err(|e| SdkError::Network(e.to_string()))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(parse_relay_protocol_error(status.as_u16(), &text));
        }
        serde_json::from_str::<Value>(&text).map_err(|e| SdkError::Network(e.to_string()))
    }

    /// Fetches and cryptographically verifies a peer's `NodeIdentityDocument` from the relay.
    ///
    /// # Errors
    /// Returns `SdkError` on HTTP or signature verification failure.
    pub async fn fetch_node_identity(&self, node_did: &str) -> Result<NodeIdentityDocument, SdkError> {
        if !portus_protocol_core::validation::is_valid_did(node_did) {
            return Err(SdkError::Core(format!("Invalid node DID '{node_did}'.")));
        }
        let resp = self
            .http
            .get(format!("{}/v1/relay/node/{node_did}", self.base_url))
            .send()
            .await
            .map_err(|e| SdkError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(parse_relay_protocol_error(status.as_u16(), &text));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| SdkError::Network(e.to_string()))?;
        let check = verify_node_identity_value(
            &val,
            &NodeIdentityVerificationOptions {
                expected_root_public_key: None,
                expected_node_did: Some(node_did),
            },
        );
        if !check.valid {
            return Err(SdkError::Core(
                check
                    .reason
                    .unwrap_or_else(|| "Invalid NodeIdentityDocument.".to_owned()),
            ));
        }
        serde_json::from_value(val).map_err(|e| SdkError::Core(e.to_string()))
    }
}

fn parse_relay_protocol_error(status: u16, text: &str) -> SdkError {
    if let Ok(val) = serde_json::from_str::<Value>(text) {
        let code = val
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let message = val
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map_or_else(|| text.to_owned(), ToOwned::to_owned);
        SdkError::Protocol {
            status,
            code,
            message,
        }
    } else {
        SdkError::Protocol {
            status,
            code: None,
            message: text.to_owned(),
        }
    }
}
