//! Enriched event serialization (normative `event_version: 1` dual-shape envelope) and
//! opt-in, SSRF-safe (`PORTUS-SEC-003`) outbound notification webhook dispatcher.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use portus_protocol_core::did::SigningKey;
use portus_protocol_core::canonical::canonicalize_json;
use portus_protocol_core::contracts::A2HUrgency;
use portus_protocol_core::signer::sign_canonical_payload;
use portus_protocol_daemon::{DaemonEvent, StateDaemon, WebhookConfig};
use reqwest::redirect::Policy as RedirectPolicy;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::security::{SsrfSafeDnsResolver, validate_outbound_url};

const DEFAULT_WEBHOOK_EVENTS: [&str; 3] = [
    "packet:escalated",
    "state:quorum_progress",
    "packet:rejected",
];

/// Metadata extracted alongside a serialized daemon event for WebSocket & webhook filtering.
#[derive(Debug, Clone)]
pub struct SerializedDaemonEvent {
    pub event_name: &'static str,
    pub role_uri: Option<String>,
    pub urgency: Option<A2HUrgency>,
    pub escalation_human_dids: Vec<String>,
    pub payload: Value,
}

fn urgency_wire_str(u: A2HUrgency) -> &'static str {
    match u {
        A2HUrgency::CriticalInterrupt => "CRITICAL_INTERRUPT",
        A2HUrgency::NextBreak => "NEXT_BREAK",
        A2HUrgency::AmbientDigest => "AMBIENT_DIGEST",
    }
}

/// Serializes a `DaemonEvent` into the normative `event_version: 1` envelope (`spec/portus-0.1.0.md`)
/// while retaining top-level `state_uri`, `packet_id`, and `status` fields for backwards
/// compatibility with existing consumers (Option A dual shape).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn serialize_daemon_event(evt: &DaemonEvent) -> SerializedDaemonEvent {
    let timestamp = Utc::now().to_rfc3339();
    match evt {
        DaemonEvent::PacketPropose {
            state_object,
            packet,
            role,
            ..
        } => {
            let urgency = packet.a2h_presentation.as_ref().map(|p| p.urgency);
            let payload = json!({
                "event": "packet:propose",
                "event_version": 1,
                "timestamp": timestamp,
                "state_uri": state_object.state_uri,
                "packet_id": packet.packet_id,
                "status": state_object.status,
                "data": {
                    "state_uri": state_object.state_uri,
                    "packet_id": packet.packet_id,
                    "status": state_object.status,
                    "role_uri": role.role_uri,
                    "sender_did": packet.sender.actor_did,
                    "schema_uri": packet.payload.schema_uri,
                    "state_version": state_object.current_version,
                },
            });
            SerializedDaemonEvent {
                event_name: "packet:propose",
                role_uri: Some(role.role_uri.clone()),
                urgency,
                escalation_human_dids: role.escalation_human_dids.clone(),
                payload,
            }
        }
        DaemonEvent::PacketCommitted {
            state_object,
            packet,
            role,
            ..
        } => {
            let payload = json!({
                "event": "packet:committed",
                "event_version": 1,
                "timestamp": timestamp,
                "state_uri": state_object.state_uri,
                "packet_id": packet.packet_id,
                "status": state_object.status,
                "data": {
                    "state_uri": state_object.state_uri,
                    "packet_id": packet.packet_id,
                    "status": state_object.status,
                    "role_uri": role.role_uri,
                    "sender_did": packet.sender.actor_did,
                    "schema_uri": packet.payload.schema_uri,
                    "state_version": state_object.current_version,
                },
            });
            SerializedDaemonEvent {
                event_name: "packet:committed",
                role_uri: Some(role.role_uri.clone()),
                urgency: None,
                escalation_human_dids: role.escalation_human_dids.clone(),
                payload,
            }
        }
        DaemonEvent::PacketEscalated {
            state_object,
            packet,
            role,
            ..
        } => {
            let urgency = packet.a2h_presentation.as_ref().map(|p| p.urgency);
            let headline = packet
                .a2h_presentation
                .as_ref()
                .map(|p| p.headline.as_str());
            let breach_reasons = packet
                .gatekeeper
                .breach_reasons
                .clone()
                .unwrap_or_default();
            let payload = json!({
                "event": "packet:escalated",
                "event_version": 1,
                "timestamp": timestamp,
                "state_uri": state_object.state_uri,
                "packet_id": packet.packet_id,
                "status": state_object.status,
                "data": {
                    "state_uri": state_object.state_uri,
                    "packet_id": packet.packet_id,
                    "status": state_object.status,
                    "role_uri": role.role_uri,
                    "sender_did": packet.sender.actor_did,
                    "schema_uri": packet.payload.schema_uri,
                    "urgency": urgency.map(urgency_wire_str),
                    "headline": headline,
                    "breach_reasons": breach_reasons,
                    "escalation_human_dids": role.escalation_human_dids,
                    "quorum_required": role.quorum_required,
                    "a2h_presentation": packet.a2h_presentation,
                },
            });
            SerializedDaemonEvent {
                event_name: "packet:escalated",
                role_uri: Some(role.role_uri.clone()),
                urgency,
                escalation_human_dids: role.escalation_human_dids.clone(),
                payload,
            }
        }
        DaemonEvent::PacketRejected {
            state_object,
            packet,
            role,
            ..
        } => {
            let breach_reasons = packet
                .gatekeeper
                .breach_reasons
                .clone()
                .unwrap_or_default();
            let payload = json!({
                "event": "packet:rejected",
                "event_version": 1,
                "timestamp": timestamp,
                "state_uri": state_object.state_uri,
                "packet_id": packet.packet_id,
                "status": state_object.status,
                "data": {
                    "state_uri": state_object.state_uri,
                    "packet_id": packet.packet_id,
                    "status": state_object.status,
                    "role_uri": role.role_uri,
                    "sender_did": packet.sender.actor_did,
                    "breach_reasons": breach_reasons,
                    "escalation_human_dids": role.escalation_human_dids,
                },
            });
            SerializedDaemonEvent {
                event_name: "packet:rejected",
                role_uri: Some(role.role_uri.clone()),
                urgency: None,
                escalation_human_dids: role.escalation_human_dids.clone(),
                payload,
            }
        }
        DaemonEvent::StateResolved {
            state_object,
            packet,
            role,
            ..
        } => {
            let payload = json!({
                "event": "state:resolved",
                "event_version": 1,
                "timestamp": timestamp,
                "state_uri": state_object.state_uri,
                "packet_id": packet.packet_id,
                "status": state_object.status,
                "data": {
                    "state_uri": state_object.state_uri,
                    "packet_id": packet.packet_id,
                    "status": state_object.status,
                    "role_uri": role.role_uri,
                    "resolves_to_intent": packet.resolves_to_intent,
                    "escalation_human_dids": role.escalation_human_dids,
                },
            });
            SerializedDaemonEvent {
                event_name: "state:resolved",
                role_uri: Some(role.role_uri.clone()),
                urgency: None,
                escalation_human_dids: role.escalation_human_dids.clone(),
                payload,
            }
        }
        DaemonEvent::QuorumProgress {
            state_uri,
            role_uri,
            quorum_required,
            approvals_collected,
            approved_by_dids,
            latest_signer_did,
        } => {
            let payload = json!({
                "event": "state:quorum_progress",
                "event_version": 1,
                "timestamp": timestamp,
                "state_uri": state_uri,
                "role_uri": role_uri,
                "quorum_required": quorum_required,
                "approvals_collected": approvals_collected,
                "data": {
                    "state_uri": state_uri,
                    "role_uri": role_uri,
                    "quorum_required": quorum_required,
                    "approvals_collected": approvals_collected,
                    "approved_by_dids": approved_by_dids,
                    "latest_signer_did": latest_signer_did,
                },
            });
            SerializedDaemonEvent {
                event_name: "state:quorum_progress",
                role_uri: Some(role_uri.clone()),
                urgency: None,
                escalation_human_dids: approved_by_dids.clone(),
                payload,
            }
        }
        DaemonEvent::RoleUpdated { role } => {
            let payload = json!({
                "event": "role:updated",
                "event_version": 1,
                "timestamp": timestamp,
                "role_uri": role.role_uri,
                "data": {
                    "role_uri": role.role_uri,
                    "escalation_human_dids": role.escalation_human_dids,
                    "quorum_required": role.quorum_required,
                    "escalation_ttl": role.policy.escalation_ttl,
                },
            });
            SerializedDaemonEvent {
                event_name: "role:updated",
                role_uri: Some(role.role_uri.clone()),
                urgency: None,
                escalation_human_dids: role.escalation_human_dids.clone(),
                payload,
            }
        }
    }
}

/// Computes lowercase hex RFC 2104 HMAC-SHA256 using `sha2::Sha256` with `Zeroizing` key blocks.
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = zeroize::Zeroizing::new([0_u8; BLOCK_SIZE]);
    if secret.len() > BLOCK_SIZE {
        let digest = Sha256::digest(secret);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = zeroize::Zeroizing::new([0x36_u8; BLOCK_SIZE]);
    let mut opad = zeroize::Zeroizing::new([0x5c_u8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn webhook_matches(wh: &WebhookConfig, evt: &SerializedDaemonEvent) -> bool {
    let event_ok = if wh.events.is_empty() {
        DEFAULT_WEBHOOK_EVENTS.contains(&evt.event_name)
    } else {
        wh.events
            .iter()
            .any(|e| e == "*" || e.eq_ignore_ascii_case(evt.event_name))
    };
    if !event_ok {
        return false;
    }
    if wh.urgencies.is_empty() {
        return true;
    }
    evt.urgency.is_some_and(|u| {
        let wire = urgency_wire_str(u);
        wh.urgencies
            .iter()
            .any(|f| f == "*" || f.eq_ignore_ascii_case(wire))
    })
}

#[allow(clippy::too_many_lines)]
async fn deliver_webhook_once(
    wh: WebhookConfig,
    node_did: String,
    root_signing_key: SigningKey,
    event_name: &'static str,
    payload: Value,
    logger: Option<crate::logging::StructuredLogger>,
    metrics: Option<Arc<crate::metrics::TransportMetrics>>,
) {
    if validate_outbound_url(&wh.url).is_err() {
        if let Some(m) = &metrics {
            m.inc_webhook_failed();
        }
        if let Some(log) = logger {
            log.warn(
                "webhook:blocked_ssrf",
                &json!({ "url": wh.url, "event": event_name }),
            );
        }
        return;
    }
    let Ok(canonical_body) = canonicalize_json(&payload) else {
        if let Some(m) = &metrics {
            m.inc_webhook_failed();
        }
        return;
    };
    let Ok(ml_dsa_sig) = sign_canonical_payload(&payload, &root_signing_key) else {
        if let Some(m) = &metrics {
            m.inc_webhook_failed();
        }
        return;
    };
    let hmac_header = wh
        .secret_env
        .as_deref()
        .and_then(|env_name| std::env::var(env_name).ok())
        .map(zeroize::Zeroizing::new)
        .filter(|s| !s.is_empty())
        .map(|secret| format!("sha256={}", hmac_sha256_hex(secret.as_bytes(), canonical_body.as_bytes())));

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let timeout = Duration::from_secs(wh.timeout_seconds.clamp(1, 30));
    let Ok(http) = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(wh.allow_private_endpoints)))
        .redirect(RedirectPolicy::none())
        .timeout(timeout)
        .build()
    else {
        if let Some(m) = &metrics {
            m.inc_webhook_failed();
        }
        return;
    };

    let max_attempts = wh.max_attempts.clamp(1, 5);
    let mut backoff_ms = 200_u64;
    let mut last_error = String::new();
    for attempt in 0..max_attempts {
        let mut req = http
            .post(&wh.url)
            .header("content-type", "application/json")
            .header("x-portus-node-did", &node_did)
            .header("x-portus-event", event_name)
            .header("x-portus-signature", &ml_dsa_sig)
            .body(canonical_body.clone());
        if let Some(ref hmac_sig) = hmac_header {
            req = req.header("x-portus-signature-256", hmac_sig);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Some(m) = &metrics {
                    m.inc_webhook_ok();
                }
                return;
            }
            Ok(resp) if resp.status().is_client_error() && resp.status() != reqwest::StatusCode::TOO_MANY_REQUESTS => {
                if let Some(m) = &metrics {
                    m.inc_webhook_failed();
                }
                if let Some(log) = logger {
                    log.warn(
                        "webhook:rejected",
                        &json!({
                            "url": wh.url,
                            "event": event_name,
                            "status": resp.status().as_u16(),
                        }),
                    );
                }
                return;
            }
            Ok(resp) => {
                last_error = format!("HTTP {}", resp.status().as_u16());
                if attempt + 1 < max_attempts {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = backoff_ms.saturating_mul(2);
                }
            }
            Err(err) => {
                last_error = err.to_string();
                if attempt + 1 < max_attempts {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = backoff_ms.saturating_mul(2);
                }
            }
        }
    }
    if let Some(m) = &metrics {
        m.inc_webhook_failed();
    }
    if let Some(log) = logger {
        log.warn(
            "webhook:failed",
            &json!({
                "url": wh.url,
                "event": event_name,
                "attempts": max_attempts,
                "error": last_error,
            }),
        );
    }
}

const MAX_CONCURRENT_WEBHOOK_DELIVERIES: usize = 32;

/// Spawns a non-blocking background webhook dispatcher subscribed to `daemon.events`.
/// Returns `None` when `webhooks` is empty (zero runtime overhead when disabled).
#[must_use]
pub fn spawn_webhook_dispatcher(
    daemon: &StateDaemon,
    node_did: String,
    root_signing_key: SigningKey,
    webhooks: Vec<WebhookConfig>,
) -> Option<tokio::task::JoinHandle<()>> {
    spawn_webhook_dispatcher_with_observability(
        daemon,
        node_did,
        root_signing_key,
        webhooks,
        None,
        None,
    )
}

/// Spawns a non-blocking background webhook dispatcher with an optional `StructuredLogger`
/// for reporting SSRF blocks, 4xx rejections, and retry-exhausted delivery failures.
#[must_use]
pub fn spawn_webhook_dispatcher_with_logger(
    daemon: &StateDaemon,
    node_did: String,
    root_signing_key: SigningKey,
    webhooks: Vec<WebhookConfig>,
    logger: Option<crate::logging::StructuredLogger>,
) -> Option<tokio::task::JoinHandle<()>> {
    spawn_webhook_dispatcher_with_observability(
        daemon,
        node_did,
        root_signing_key,
        webhooks,
        logger,
        None,
    )
}

/// Spawns a non-blocking background webhook dispatcher with optional structured logging
/// and atomic `TransportMetrics` counters for Prometheus exposition.
#[must_use]
pub fn spawn_webhook_dispatcher_with_observability(
    daemon: &StateDaemon,
    node_did: String,
    root_signing_key: SigningKey,
    webhooks: Vec<WebhookConfig>,
    logger: Option<crate::logging::StructuredLogger>,
    metrics: Option<Arc<crate::metrics::TransportMetrics>>,
) -> Option<tokio::task::JoinHandle<()>> {
    if webhooks.is_empty() {
        return None;
    }
    let mut rx = daemon.events.subscribe();
    let concurrency = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_WEBHOOK_DELIVERIES));
    let handle = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    let serialized = serialize_daemon_event(&evt);
                    for wh in &webhooks {
                        if webhook_matches(wh, &serialized) {
                            let Ok(permit) = concurrency.clone().try_acquire_owned() else {
                                if let Some(m) = &metrics {
                                    m.inc_webhook_failed();
                                }
                                if let Some(log) = logger {
                                    log.warn(
                                        "webhook:concurrency_shed",
                                        &json!({ "url": wh.url, "event": serialized.event_name }),
                                    );
                                }
                                continue;
                            };
                            let wh_clone = wh.clone();
                            let did_clone = node_did.clone();
                            let key_clone = root_signing_key.clone();
                            let evt_name = serialized.event_name;
                            let payload = serialized.payload.clone();
                            let metrics_clone = metrics.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                deliver_webhook_once(
                                    wh_clone,
                                    did_clone,
                                    key_clone,
                                    evt_name,
                                    payload,
                                    logger,
                                    metrics_clone,
                                )
                                .await;
                            });
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    Some(handle)
}

#[cfg(test)]
mod tests {
    use super::hmac_sha256_hex;

    #[test]
    fn rfc4231_hmac_sha256_test_vector_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
