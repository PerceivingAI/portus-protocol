//! Zero-dependency structured operational logger writing strictly to `stderr`
//! (preserving pure JSON-on-stdout for agents) with recursive secret-key redaction.

use std::io::Write as _;

use chrono::Utc;
use portus_protocol_daemon::{DaemonEvent, StateDaemon};
use serde_json::{Map, Value, json};

/// Operational log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

impl LogFormat {
    /// Parses `"json"` or `"text"` (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "text" => Some(Self::Text),
            _ => None,
        }
    }
}

/// Operational log severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    #[default]
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    /// Parses `"off"`, `"error"`, `"warn"`, `"info"`, or `"debug"` (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("private_key")
        || lower.contains("seed_hex")
        || lower.contains("passphrase")
        || lower.contains("secret")
        || lower.contains("authorization")
        || lower.contains("bearer_token")
        || lower == "token"
}

/// Recursively replaces values under sensitive keys with `"[REDACTED]"` as defense-in-depth.
#[must_use]
pub fn redact_secrets(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    clean.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    clean.insert(k.clone(), redact_secrets(v));
                }
            }
            Value::Object(clean)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_secrets).collect()),
        other => other.clone(),
    }
}

/// Lightweight, zero-dependency structured logger targeting `stderr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StructuredLogger {
    pub format: LogFormat,
    pub level: LogLevel,
}

impl StructuredLogger {
    #[must_use]
    pub const fn new(format: LogFormat, level: LogLevel) -> Self {
        Self { format, level }
    }

    #[must_use]
    pub const fn is_enabled(&self, level: LogLevel) -> bool {
        (self.level as u8) != 0 && (level as u8) <= (self.level as u8)
    }

    /// Formats a single log line (without trailing newline) if `level` is enabled.
    #[must_use]
    pub fn format_entry(&self, level: LogLevel, event: &str, fields: &Value) -> Option<String> {
        if !self.is_enabled(level) {
            return None;
        }
        let ts = Utc::now().to_rfc3339();
        let safe_fields = redact_secrets(fields);
        match self.format {
            LogFormat::Json => {
                let line = json!({
                    "ts": ts,
                    "level": level.as_str(),
                    "event": event,
                    "fields": safe_fields,
                });
                Some(line.to_string())
            }
            LogFormat::Text => {
                let mut parts = vec![ts, level.as_str().to_owned(), event.to_owned()];
                if let Some(obj) = safe_fields.as_object() {
                    for (k, v) in obj {
                        let rendered = v.as_str().map_or_else(|| v.to_string(), ToOwned::to_owned);
                        parts.push(format!("{k}={rendered}"));
                    }
                }
                Some(parts.join(" "))
            }
        }
    }

    /// Writes a structured log entry strictly to `stderr` (never `stdout`).
    pub fn log(&self, level: LogLevel, event: &str, fields: &Value) {
        if let Some(line) = self.format_entry(level, event, fields) {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "{line}");
        }
    }

    pub fn info(&self, event: &str, fields: &Value) {
        self.log(LogLevel::Info, event, fields);
    }

    pub fn warn(&self, event: &str, fields: &Value) {
        self.log(LogLevel::Warn, event, fields);
    }

    pub fn error(&self, event: &str, fields: &Value) {
        self.log(LogLevel::Error, event, fields);
    }
}

/// Subscribes to `daemon.events` and emits structured operational logs to `stderr`.
/// Returns `None` when `logger.level == LogLevel::Off`.
#[must_use]
pub fn spawn_event_logger(
    daemon: &StateDaemon,
    logger: StructuredLogger,
) -> Option<tokio::task::JoinHandle<()>> {
    if logger.level == LogLevel::Off {
        return None;
    }
    let mut rx = daemon.events.subscribe();
    let handle = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    let level = match &evt {
                        DaemonEvent::PacketEscalated { .. } => LogLevel::Warn,
                        DaemonEvent::PacketRejected { packet, .. }
                            if packet.sender.capability_token == "SYSTEM_TTL_EXPIRATION" =>
                        {
                            LogLevel::Warn
                        }
                        _ => LogLevel::Info,
                    };
                    let serialized = crate::webhooks::serialize_daemon_event(&evt);
                    let fields = serialized
                        .payload
                        .get("data")
                        .cloned()
                        .unwrap_or_else(|| serialized.payload.clone());
                    logger.log(level, serialized.event_name, &fields);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    logger.warn("logger:lagged", &json!({ "skipped_events": skipped }));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    Some(handle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn structured_logger_formats_json_and_text_and_redacts_secrets() {
        let json_logger = StructuredLogger::new(LogFormat::Json, LogLevel::Info);
        let entry = json_logger
            .format_entry(
                LogLevel::Info,
                "daemon:started",
                &json!({
                    "port": 8787,
                    "passphrase": "super-secret-password",
                    "nested": {
                        "private_key_hex": "deadbeef",
                        "safe": "ok"
                    }
                }),
            )
            .unwrap();
        let parsed: Value = serde_json::from_str(&entry).unwrap();
        assert_eq!(parsed.get("level").and_then(Value::as_str), Some("INFO"));
        assert_eq!(
            parsed.get("event").and_then(Value::as_str),
            Some("daemon:started")
        );
        assert_eq!(
            parsed.pointer("/fields/passphrase").and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            parsed
                .pointer("/fields/nested/private_key_hex")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            parsed.pointer("/fields/nested/safe").and_then(Value::as_str),
            Some("ok")
        );

        // Level filtering: Debug suppressed at Info level; Off suppresses everything
        assert!(
            json_logger
                .format_entry(LogLevel::Debug, "dbg", &json!({}))
                .is_none()
        );
        let off_logger = StructuredLogger::new(LogFormat::Json, LogLevel::Off);
        assert!(
            off_logger
                .format_entry(LogLevel::Error, "err", &json!({}))
                .is_none()
        );

        // Text format renders readable key=value pairs with redaction
        let text_logger = StructuredLogger::new(LogFormat::Text, LogLevel::Warn);
        let text_line = text_logger
            .format_entry(
                LogLevel::Warn,
                "webhook:failed",
                &json!({ "url": "https://example.test", "secret": "leak" }),
            )
            .unwrap();
        assert!(text_line.contains("WARN webhook:failed"));
        assert!(text_line.contains("secret=[REDACTED]"));
        assert!(!text_line.contains("leak"));
    }
}
