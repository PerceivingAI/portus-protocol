//! Outbound peer HTTP client (`PORTUS-SEC-003` SSRF protection + `redirect::Policy::none()`)
//! and direct-first, relay-fallback settlement delivery.

use std::sync::Arc;
use std::time::Duration;

use portus_protocol_core::contracts::{
    IntentPacket, IntroductionToken, NodeIdentityDocument, RelayEnvelopeType,
};
use portus_protocol_core::signer::{NodeIdentityVerificationOptions, verify_node_identity_value};
use reqwest::redirect::Policy as RedirectPolicy;
use serde_json::{Value, json};

use crate::mirror::LedgerPage;
use crate::relay::PortusRelayClient;
use crate::security::{SsrfSafeDnsResolver, validate_outbound_url};

/// Outbound federation client with `PORTUS-SEC-003` DNS-pinning SSRF checks and no HTTP redirects.
#[derive(Debug, Clone)]
pub struct PortusPeerClient {
    http: reqwest::Client,
}

impl Default for PortusPeerClient {
    fn default() -> Self {
        Self::new()
    }
}

impl PortusPeerClient {
    /// Creates a new `PortusPeerClient` with `PORTUS-SEC-003` DNS-pinning SSRF protection
    /// (blocking cloud metadata, link-local, loopback, and private RFC1918 ranges),
    /// `redirect::Policy::none()`, and a 15-second timeout.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_private_endpoints(false)
    }

    /// Creates a `PortusPeerClient` with configurable private/loopback IP opt-in
    /// (cloud metadata and link-local IPs remain unconditionally blocked).
    #[must_use]
    #[allow(clippy::expect_used, clippy::missing_panics_doc)]
    pub fn new_with_private_endpoints(allow_private_endpoints: bool) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(allow_private_endpoints)))
            .redirect(RedirectPolicy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .expect("valid static reqwest client config");
        Self { http }
    }

    /// Discovers and cryptographically verifies a peer's `NodeIdentityDocument` via `GET /v1/node`.
    ///
    /// # Errors
    /// Returns an error if the endpoint fails SSRF checks, HTTP fails, or signature verification fails.
    pub async fn discover_node(
        &self,
        endpoint: &str,
        expected_node_did: Option<&str>,
    ) -> Result<NodeIdentityDocument, String> {
        let base = endpoint.trim_end_matches('/');
        validate_outbound_url(base)?;
        let resp = self
            .http
            .get(format!("{base}/v1/node"))
            .send()
            .await
            .map_err(|e| format!("discover_node HTTP error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("discover_node HTTP {}", resp.status()));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("Invalid NodeIdentityDocument JSON: {e}"))?;
        let check = verify_node_identity_value(
            &val,
            &NodeIdentityVerificationOptions {
                expected_root_public_key: None,
                expected_node_did,
            },
        );
        if !check.valid {
            return Err(check
                .reason
                .unwrap_or_else(|| "NodeIdentityDocument verification failed.".to_owned()));
        }
        serde_json::from_value(val).map_err(|e| e.to_string())
    }

    /// Submits a signed `IntentPacket` to a peer's `POST /v1/packets`.
    ///
    /// # Errors
    /// Returns an error if SSRF validation or HTTP submission fails.
    pub async fn send_packet(&self, endpoint: &str, packet: &IntentPacket) -> Result<Value, String> {
        let base = endpoint.trim_end_matches('/');
        validate_outbound_url(base)?;
        let resp = self
            .http
            .post(format!("{base}/v1/packets"))
            .json(packet)
            .send()
            .await
            .map_err(|e| format!("send_packet HTTP error: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "status": status.as_u16() }));
        if !status.is_success() {
            return Err(format!("send_packet HTTP {status}: {body}"));
        }
        Ok(body)
    }

    /// Submits a signed `IntroductionToken` to a peer's `POST /v1/peers/introduce`.
    ///
    /// # Errors
    /// Returns an error if SSRF validation or HTTP submission fails.
    pub async fn introduce_peer(
        &self,
        endpoint: &str,
        token: &IntroductionToken,
        self_endpoint: Option<&str>,
        mirror_grant: bool,
    ) -> Result<Value, String> {
        let base = endpoint.trim_end_matches('/');
        validate_outbound_url(base)?;
        let resp = self
            .http
            .post(format!("{base}/v1/peers/introduce"))
            .json(&json!({
                "token": token,
                "endpoint": self_endpoint,
                "mirror_grant": mirror_grant,
            }))
            .send()
            .await
            .map_err(|e| format!("introduce_peer HTTP error: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "status": status.as_u16() }));
        if !status.is_success() {
            return Err(format!("introduce_peer HTTP {status}: {body}"));
        }
        Ok(body)
    }

    /// Pushes a signed `LedgerPage` to a peer's `POST /v1/ledger/import`.
    ///
    /// # Errors
    /// Returns an error if SSRF validation or HTTP submission fails.
    pub async fn push_ledger_page(
        &self,
        endpoint: &str,
        page: &LedgerPage,
    ) -> Result<Value, String> {
        let base = endpoint.trim_end_matches('/');
        validate_outbound_url(base)?;
        let resp = self
            .http
            .post(format!("{base}/v1/ledger/import"))
            .json(page)
            .send()
            .await
            .map_err(|e| format!("push_ledger_page HTTP error: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "status": status.as_u16() }));
        if !status.is_success() {
            return Err(format!("push_ledger_page HTTP {status}: {body}"));
        }
        Ok(body)
    }

    /// Pulls a signed `LedgerPage` for `state_uri` from a remote peer (`GET /v1/ledger/{uri}?format=page`).
    ///
    /// # Errors
    /// Returns an error if the endpoint or URI fails validation, HTTP fails, or JSON parsing fails.
    pub async fn fetch_ledger_page(
        &self,
        endpoint: &str,
        state_uri: &str,
    ) -> Result<LedgerPage, String> {
        let base = endpoint.trim_end_matches('/');
        validate_outbound_url(base)?;
        if !portus_protocol_core::validation::is_valid_state_uri(state_uri) {
            return Err(format!("Invalid state_uri '{state_uri}'."));
        }
        let resp = self
            .http
            .get(format!("{base}/v1/ledger/{state_uri}?format=page"))
            .send()
            .await
            .map_err(|e| {
                let detail = std::error::Error::source(&e)
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default();
                format!("fetch_ledger_page HTTP error: {e}{detail}")
            })?;
        if !resp.status().is_success() {
            return Err(format!("fetch_ledger_page HTTP {}", resp.status()));
        }
        resp.json::<LedgerPage>()
            .await
            .map_err(|e| format!("Invalid LedgerPage JSON: {e}"))
    }

    /// Direct-first, relay-fallback delivery of a signed `LedgerPage` (`ADR-023`).
    ///
    /// # Errors
    /// Returns an error if both direct delivery and relay fallback fail.
    pub async fn deliver_settlement_page(
        &self,
        direct_endpoint: Option<&str>,
        relay: Option<&PortusRelayClient>,
        recipient_did: &str,
        page: &LedgerPage,
    ) -> Result<&'static str, String> {
        if let Some(ep) = direct_endpoint
            && self.push_ledger_page(ep, page).await.is_ok()
        {
            return Ok("direct");
        }
        if let Some(relay_client) = relay {
            let payload_val = serde_json::to_value(page).map_err(|e| e.to_string())?;
            let payload_map = payload_val
                .as_object()
                .cloned()
                .ok_or_else(|| "LedgerPage must serialize to object".to_owned())?;
            relay_client
                .enqueue(
                    recipient_did,
                    RelayEnvelopeType::MirrorPage,
                    Some(page.peer_did.clone()),
                    payload_map,
                    None,
                )
                .await?;
            return Ok("relay");
        }
        Err("Direct delivery failed and no relay client is configured.".to_owned())
    }
}
