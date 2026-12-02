//! HTTP REST + `WebSocket` server, federation mirroring, peer client, and untrusted `ADR-023` relay.

pub mod logging;
pub mod metrics;
pub mod mirror;
pub mod peer_client;
pub mod relay;
pub mod security;
pub mod server;
pub mod webhooks;

pub use logging::{LogFormat, LogLevel, StructuredLogger, redact_secrets, spawn_event_logger};
pub use metrics::{
    AttentionMetricsSnapshot, PROMETHEUS_CONTENT_TYPE, TransportMetrics, WsConnectionGuard,
    compute_attention_metrics, render_prometheus_metrics,
};
pub use mirror::{
    LedgerPage, import_committed_mirror_page, import_proposal_page, replay_ledger_packets,
    sign_ledger_page, verify_ledger_page_signature,
};
pub use peer_client::PortusPeerClient;
pub use portus_protocol_core::PROTOCOL_VERSION;
pub use relay::{PortusRelayClient, PortusRelayConfig, build_relay_router};
pub use security::{
    DEFAULT_MAX_BODY_BYTES, FixedWindowRateLimiter, apply_security_headers,
    authorize_control_or_read, check_csrf_origin, error_response, extract_bearer_token,
    quota_error_response, validate_outbound_url,
};
pub use server::{PortusServerConfig, build_node_router, build_signed_node_identity};
pub use webhooks::{
    SerializedDaemonEvent, hmac_sha256_hex, serialize_daemon_event, spawn_webhook_dispatcher,
    spawn_webhook_dispatcher_with_logger, spawn_webhook_dispatcher_with_observability,
};

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn transport_uses_core_protocol_version() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }
}
