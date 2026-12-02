//! Zero-dependency Prometheus text exposition (`0.0.4`) and bounded transport counters.
//!
//! All labels are strictly bounded enumerations (never `state_uri`, `packet_id`,
//! `role_uri`, or `did:key`) to prevent high-cardinality memory exhaustion.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use portus_protocol_core::contracts::{A2HUrgency, IntentVerb};
use portus_protocol_daemon::{RoleHealthStatus, StateDaemon};
use portus_protocol_storage::StateObjectStatus;

/// Content-Type header for Prometheus text exposition format `0.0.4`.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// In-memory atomic counters for transport-layer runtime events not persisted in SQLite.
#[derive(Debug, Default)]
pub struct TransportMetrics {
    http_rate_limited_total: AtomicU64,
    webhook_deliveries_ok_total: AtomicU64,
    webhook_deliveries_failed_total: AtomicU64,
    ws_active_connections: AtomicU64,
}

impl TransportMetrics {
    /// Creates a new zero-initialized `TransportMetrics` instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments the HTTP `429` rate-limit counter.
    pub fn inc_http_rate_limited(&self) {
        self.http_rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the successful outbound webhook delivery counter.
    pub fn inc_webhook_ok(&self) {
        self.webhook_deliveries_ok_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the failed/rejected/shed outbound webhook delivery counter.
    pub fn inc_webhook_failed(&self) {
        self.webhook_deliveries_failed_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Tracks an active `/v1/stream` `WebSocket` connection with an RAII drop guard.
    #[must_use]
    pub fn track_ws_connection(self: &Arc<Self>) -> WsConnectionGuard {
        self.ws_active_connections.fetch_add(1, Ordering::Relaxed);
        WsConnectionGuard {
            metrics: Arc::clone(self),
        }
    }

    /// Returns total HTTP `429` rate-limited responses served since startup.
    #[must_use]
    pub fn http_rate_limited_total(&self) -> u64 {
        self.http_rate_limited_total.load(Ordering::Relaxed)
    }

    /// Returns total successful outbound webhook deliveries since startup.
    #[must_use]
    pub fn webhook_deliveries_ok_total(&self) -> u64 {
        self.webhook_deliveries_ok_total.load(Ordering::Relaxed)
    }

    /// Returns total failed outbound webhook deliveries since startup.
    #[must_use]
    pub fn webhook_deliveries_failed_total(&self) -> u64 {
        self.webhook_deliveries_failed_total.load(Ordering::Relaxed)
    }

    /// Returns current active `/v1/stream` `WebSocket` connections.
    #[must_use]
    pub fn ws_active_connections(&self) -> u64 {
        self.ws_active_connections.load(Ordering::Relaxed)
    }
}

/// RAII guard that decrements `portus_ws_active_connections` when dropped.
#[derive(Debug)]
pub struct WsConnectionGuard {
    metrics: Arc<TransportMetrics>,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.metrics
            .ws_active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Shared snapshot of daemon attention/autonomy KPIs consumed by both
/// `GET /v1/metrics/attention` (JSON) and `GET /metrics` (Prometheus text).
#[derive(Debug, Clone)]
pub struct AttentionMetricsSnapshot {
    pub total_states: usize,
    pub negotiating: usize,
    pub escalated: usize,
    pub committed: usize,
    pub rejected: usize,
    pub autonomy_rate_pct: Option<f64>,
    pub escalations_critical_interrupt: usize,
    pub escalations_next_break: usize,
    pub escalations_ambient_digest: usize,
    pub pending_critical_interrupt: usize,
    pub pending_next_break: usize,
    pub pending_ambient_digest: usize,
    pub ttl_expired_count: usize,
    pub median_time_to_resolve_seconds: Option<i64>,
    pub top_breach_reasons: Vec<(String, usize)>,
}

/// Computes attention/autonomy KPIs from the daemon's SQLite ledger.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compute_attention_metrics(daemon: &StateDaemon) -> AttentionMetricsSnapshot {
    let all = daemon.ledger.list_state_objects(None).unwrap_or_default();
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
    let mut pending_crit = 0_usize;
    let mut pending_next = 0_usize;
    let mut pending_ambient = 0_usize;
    let mut ttl_expired_count = 0_usize;
    let mut resolve_durations: Vec<i64> = Vec::new();
    let mut breach_counts: BTreeMap<String, usize> = BTreeMap::new();

    for s in &all {
        let history = daemon
            .ledger
            .get_ledger_history(&s.state_uri)
            .unwrap_or_default();
        let mut had_escalation = false;
        let mut pending_escalate_ts: Option<chrono::DateTime<Utc>> = None;
        let mut latest_escalation_urgency: Option<A2HUrgency> = None;

        for entry in &history {
            if entry.packet.sender.capability_token == "SYSTEM_TTL_EXPIRATION" {
                ttl_expired_count += 1;
            }
            if entry.intent == IntentVerb::Escalate {
                had_escalation = true;
                if pending_escalate_ts.is_none() {
                    pending_escalate_ts = chrono::DateTime::parse_from_rfc3339(&entry.timestamp)
                        .ok()
                        .map(|dt| dt.with_timezone(&Utc));
                }
                let urg = entry
                    .a2h_presentation
                    .as_ref()
                    .map_or(A2HUrgency::NextBreak, |p| p.urgency);
                latest_escalation_urgency = Some(urg);
                match urg {
                    A2HUrgency::CriticalInterrupt => crit_count += 1,
                    A2HUrgency::AmbientDigest => ambient_count += 1,
                    A2HUrgency::NextBreak => next_count += 1,
                }
                if let Some(ref reasons) = entry.gatekeeper.breach_reasons {
                    for r in reasons {
                        *breach_counts.entry(r.clone()).or_insert(0) += 1;
                    }
                }
            } else if entry.intent == IntentVerb::Resolve
                && let Some(esc_dt) = pending_escalate_ts.take()
                && let Ok(res_dt) = chrono::DateTime::parse_from_rfc3339(&entry.timestamp)
            {
                let secs = (res_dt.with_timezone(&Utc) - esc_dt).num_seconds().max(0);
                resolve_durations.push(secs);
            }
        }

        if s.status == StateObjectStatus::Escalated {
            match latest_escalation_urgency.unwrap_or(A2HUrgency::NextBreak) {
                A2HUrgency::CriticalInterrupt => pending_crit += 1,
                A2HUrgency::AmbientDigest => pending_ambient += 1,
                A2HUrgency::NextBreak => pending_next += 1,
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
            Some(i64::midpoint(
                resolve_durations[mid - 1],
                resolve_durations[mid],
            ))
        }
    };

    let mut top_reasons: Vec<(String, usize)> = breach_counts.into_iter().collect();
    top_reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_reasons.truncate(5);

    AttentionMetricsSnapshot {
        total_states: all.len(),
        negotiating,
        escalated,
        committed,
        rejected,
        autonomy_rate_pct,
        escalations_critical_interrupt: crit_count,
        escalations_next_break: next_count,
        escalations_ambient_digest: ambient_count,
        pending_critical_interrupt: pending_crit,
        pending_next_break: pending_next,
        pending_ambient_digest: pending_ambient,
        ttl_expired_count,
        median_time_to_resolve_seconds,
        top_breach_reasons: top_reasons,
    }
}

/// Renders node and transport metrics in Prometheus text exposition format `0.0.4`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_prometheus_metrics(daemon: &StateDaemon, transport: &TransportMetrics) -> String {
    let snap = compute_attention_metrics(daemon);

    let mut roles_healthy = 0_usize;
    let mut roles_needs_rotation = 0_usize;
    let mut roles_quorum_unreachable = 0_usize;
    if let Ok(roles) = daemon.list_roles_with_health() {
        for r in roles {
            match r.health.status {
                RoleHealthStatus::Healthy => roles_healthy += 1,
                RoleHealthStatus::NeedsRotation => roles_needs_rotation += 1,
                RoleHealthStatus::QuorumUnreachable => roles_quorum_unreachable += 1,
            }
        }
    }

    let mut out = String::with_capacity(1536);

    let _ = writeln!(
        out,
        "# HELP portus_states_total Total state objects by lifecycle status."
    );
    let _ = writeln!(out, "# TYPE portus_states_total gauge");
    let _ = writeln!(
        out,
        "portus_states_total{{status=\"NEGOTIATING\"}} {}",
        snap.negotiating
    );
    let _ = writeln!(
        out,
        "portus_states_total{{status=\"ESCALATED\"}} {}",
        snap.escalated
    );
    let _ = writeln!(
        out,
        "portus_states_total{{status=\"COMMITTED\"}} {}",
        snap.committed
    );
    let _ = writeln!(
        out,
        "portus_states_total{{status=\"REJECTED\"}} {}",
        snap.rejected
    );

    let _ = writeln!(
        out,
        "# HELP portus_escalations_pending Currently pending escalated state objects by urgency."
    );
    let _ = writeln!(out, "# TYPE portus_escalations_pending gauge");
    let _ = writeln!(
        out,
        "portus_escalations_pending{{urgency=\"CRITICAL_INTERRUPT\"}} {}",
        snap.pending_critical_interrupt
    );
    let _ = writeln!(
        out,
        "portus_escalations_pending{{urgency=\"NEXT_BREAK\"}} {}",
        snap.pending_next_break
    );
    let _ = writeln!(
        out,
        "portus_escalations_pending{{urgency=\"AMBIENT_DIGEST\"}} {}",
        snap.pending_ambient_digest
    );

    let _ = writeln!(
        out,
        "# HELP portus_ttl_expired_total Total escalated states auto-expired by escalation TTL."
    );
    let _ = writeln!(out, "# TYPE portus_ttl_expired_total counter");
    let _ = writeln!(out, "portus_ttl_expired_total {}", snap.ttl_expired_count);

    let _ = writeln!(
        out,
        "# HELP portus_autonomy_rate_pct Percentage of committed states resolved without human escalation."
    );
    let _ = writeln!(out, "# TYPE portus_autonomy_rate_pct gauge");
    if let Some(pct) = snap.autonomy_rate_pct {
        let _ = writeln!(out, "portus_autonomy_rate_pct {pct}");
    }

    let _ = writeln!(
        out,
        "# HELP portus_median_time_to_resolve_seconds Median human resolution time in seconds."
    );
    let _ = writeln!(out, "# TYPE portus_median_time_to_resolve_seconds gauge");
    if let Some(secs) = snap.median_time_to_resolve_seconds {
        let _ = writeln!(out, "portus_median_time_to_resolve_seconds {secs}");
    }

    let _ = writeln!(
        out,
        "# HELP portus_roles_health_total Total roles grouped by derived operational health status."
    );
    let _ = writeln!(out, "# TYPE portus_roles_health_total gauge");
    let _ = writeln!(
        out,
        "portus_roles_health_total{{status=\"HEALTHY\"}} {roles_healthy}"
    );
    let _ = writeln!(
        out,
        "portus_roles_health_total{{status=\"NEEDS_ROTATION\"}} {roles_needs_rotation}"
    );
    let _ = writeln!(
        out,
        "portus_roles_health_total{{status=\"QUORUM_UNREACHABLE\"}} {roles_quorum_unreachable}"
    );

    let _ = writeln!(
        out,
        "# HELP portus_http_rate_limited_total Total HTTP requests rejected with 429 rate limit."
    );
    let _ = writeln!(out, "# TYPE portus_http_rate_limited_total counter");
    let _ = writeln!(
        out,
        "portus_http_rate_limited_total {}",
        transport.http_rate_limited_total()
    );

    let _ = writeln!(
        out,
        "# HELP portus_webhook_deliveries_total Total outbound webhook delivery outcomes."
    );
    let _ = writeln!(out, "# TYPE portus_webhook_deliveries_total counter");
    let _ = writeln!(
        out,
        "portus_webhook_deliveries_total{{result=\"ok\"}} {}",
        transport.webhook_deliveries_ok_total()
    );
    let _ = writeln!(
        out,
        "portus_webhook_deliveries_total{{result=\"failed\"}} {}",
        transport.webhook_deliveries_failed_total()
    );

    let _ = writeln!(
        out,
        "# HELP portus_ws_active_connections Current active WebSocket /v1/stream connections."
    );
    let _ = writeln!(out, "# TYPE portus_ws_active_connections gauge");
    let _ = writeln!(
        out,
        "portus_ws_active_connections {}",
        transport.ws_active_connections()
    );

    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use portus_protocol_daemon::{StateDaemon, StateDaemonOptions};
    use portus_protocol_storage::DatabaseManager;

    use super::{TransportMetrics, render_prometheus_metrics};

    #[test]
    fn transport_metrics_tracks_counters_and_raii_ws_guard() {
        let m = Arc::new(TransportMetrics::new());
        assert_eq!(m.http_rate_limited_total(), 0);
        assert_eq!(m.webhook_deliveries_ok_total(), 0);
        assert_eq!(m.webhook_deliveries_failed_total(), 0);
        assert_eq!(m.ws_active_connections(), 0);

        m.inc_http_rate_limited();
        m.inc_webhook_ok();
        m.inc_webhook_ok();
        m.inc_webhook_failed();
        {
            let _g1 = m.track_ws_connection();
            let _g2 = m.track_ws_connection();
            assert_eq!(m.ws_active_connections(), 2);
        }
        assert_eq!(m.ws_active_connections(), 0);
        assert_eq!(m.http_rate_limited_total(), 1);
        assert_eq!(m.webhook_deliveries_ok_total(), 2);
        assert_eq!(m.webhook_deliveries_failed_total(), 1);
    }

    #[test]
    fn prometheus_exposition_renders_bounded_metrics_without_high_cardinality_labels()
    -> Result<(), portus_protocol_storage::StorageError> {
        let db = DatabaseManager::open_in_memory()?;
        let daemon = StateDaemon::new(db, StateDaemonOptions::default());
        let transport = Arc::new(TransportMetrics::new());
        transport.inc_http_rate_limited();
        transport.inc_webhook_ok();
        let _ws = transport.track_ws_connection();

        let body = render_prometheus_metrics(&daemon, &transport);
        assert!(body.contains("# TYPE portus_states_total gauge"));
        assert!(body.contains("portus_states_total{status=\"ESCALATED\"} 0"));
        assert!(body.contains("portus_escalations_pending{urgency=\"CRITICAL_INTERRUPT\"} 0"));
        assert!(body.contains("portus_ttl_expired_total 0"));
        assert!(body.contains("portus_roles_health_total{status=\"HEALTHY\"} 0"));
        assert!(body.contains("portus_http_rate_limited_total 1"));
        assert!(body.contains("portus_webhook_deliveries_total{result=\"ok\"} 1"));
        assert!(body.contains("portus_webhook_deliveries_total{result=\"failed\"} 0"));
        assert!(body.contains("portus_ws_active_connections 1"));
        // Uninitialized gauges omit sample lines so alerts don't false-fire on empty nodes.
        assert!(!body.contains("\nportus_autonomy_rate_pct "));
        assert!(!body.contains("\nportus_median_time_to_resolve_seconds "));
        // Guardrail: never emit high-cardinality identifiers.
        assert!(!body.contains("state_uri="));
        assert!(!body.contains("packet_id="));
        assert!(!body.contains("did:key:"));
        Ok(())
    }
}
