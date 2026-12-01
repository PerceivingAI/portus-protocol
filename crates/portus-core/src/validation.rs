//! Strict runtime URI, duration, endpoint, and wire contract validators (zero I/O).

use std::collections::HashSet;
use std::sync::OnceLock;
use regex::Regex;
use serde_json::Value;

use crate::cel::validate_cel_expression;
use crate::contracts::{
    IntentVerb, MAX_RELAY_PULL_LIMIT, MAX_RELAY_TTL_SECONDS, ResolvesToIntent,
};
use crate::errors::CoreError;
use crate::json_schema::validate_builtin_core_payload;

/// Maximum escalation TTL in seconds (10 years).
pub const MAX_ESCALATION_TTL_SECONDS: u64 = 315_360_000;

/// Single field validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub field: String,
    pub message: String,
}

impl ValidationIssue {
    #[must_use]
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Outcome of validating a wire structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationResult {
    pub valid: bool,
    pub errors: Vec<ValidationIssue>,
}

impl ValidationResult {
    #[must_use]
    pub fn ok() -> Self {
        Self {
            valid: true,
            errors: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_errors(errors: Vec<ValidationIssue>) -> Self {
        Self {
            valid: errors.is_empty(),
            errors,
        }
    }

    #[must_use]
    pub fn single_error(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            valid: false,
            errors: vec![ValidationIssue::new(field, message)],
        }
    }

    #[must_use]
    pub fn summary(&self) -> String {
        self.errors
            .iter()
            .map(|e| format!("{}: {}", e.field, e.message))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Returns true iff `s` is non-empty after trimming whitespace.
#[must_use]
pub fn is_non_empty_string(s: &str) -> bool {
    !s.trim().is_empty()
}

/// Validates an ISO-8601 / RFC 3339 timestamp string (also accepting `YYYY-MM-DD` date strings
/// as used in `due_date`).
#[must_use]
pub fn is_valid_iso_timestamp(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if chrono::DateTime::parse_from_rfc3339(trimmed).is_ok() {
        return true;
    }
    chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").is_ok()
}

/// Validates a canonical `did:key:z...` URI.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_valid_did(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let re = RE.get_or_init(|| {
        Regex::new(r"^did:key:z[1-9A-HJ-NP-Za-km-z]{32,128}$").expect("valid static regex")
    });
    re.is_match(value)
}

/// Validates a canonical `org://<org>` URI.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_valid_org_uri(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let re =
        RE.get_or_init(|| Regex::new(r"^org://[a-z0-9][a-z0-9-_]{0,62}$").expect("valid regex"));
    re.is_match(value)
}

/// Validates a canonical `role://<org>/<role>` URI.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_valid_role_uri(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let re = RE.get_or_init(|| {
        Regex::new(r"^role://([a-z0-9][a-z0-9-_]{0,62})/([a-z0-9][a-z0-9-_]{0,62})$")
            .expect("valid regex")
    });
    re.is_match(value)
}

/// Validates a concrete `state://<org>/<domain>/<id>` URI.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_valid_state_uri(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^state://([a-z0-9][a-z0-9-_]{0,62})/([a-z0-9][a-z0-9-_]{0,62})/([a-zA-Z0-9][a-zA-Z0-9-_.:]{0,127})$",
        )
        .expect("valid regex")
    });
    re.is_match(value)
}

/// Validates a concrete `state://` URI or wildcard `state://` pattern.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_valid_state_pattern(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    if is_valid_state_uri(value) {
        return true;
    }
    #[allow(clippy::expect_used)]
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^state://([a-z0-9][a-z0-9-_]{0,62}|\*)/([a-z0-9][a-z0-9-_]{0,62}|\*)(/([a-zA-Z0-9-_.:*]+))?$",
        )
        .expect("valid regex")
    });
    re.is_match(value)
}

/// Validates a canonical `schema://<ns>/<name>/v<N>` URI.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_valid_schema_uri(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let re = RE.get_or_init(|| {
        Regex::new(r"^schema://([a-z0-9][a-z0-9-_]{0,62})/([a-z0-9][a-z0-9-_]{0,62})/v([1-9][0-9]*)$")
            .expect("valid regex")
    });
    re.is_match(value)
}

/// Extracts `org://<org>` from a valid `role://<org>/<role>` URI.
#[must_use]
pub fn extract_org_from_role_uri(role_uri: &str) -> Option<String> {
    if !is_valid_role_uri(role_uri) {
        return None;
    }
    let rest = role_uri.strip_prefix("role://")?;
    let org = rest.split('/').next()?;
    Some(format!("org://{org}"))
}

/// Extracts `org://<org>` from a valid `state://<org>/<domain>/<id>` URI.
#[must_use]
pub fn extract_org_from_state_uri(state_uri: &str) -> Option<String> {
    if !is_valid_state_uri(state_uri) {
        return None;
    }
    let rest = state_uri.strip_prefix("state://")?;
    let org = rest.split('/').next()?;
    Some(format!("org://{org}"))
}

/// Parses a human-friendly duration string (`"30m"`, `"4h"`, `"24h"`, `"7d"`, `"1h30m"`)
/// into `Ok(Some(seconds))`, `Ok(None)` for `"never"`/`"none"`/`"0"`/empty, or `Err(CoreError::Validation)` if malformed.
///
/// # Errors
/// Returns `CoreError::Validation` if the duration string is malformed or exceeds `MAX_ESCALATION_TTL_SECONDS`.
#[allow(clippy::missing_panics_doc)]
pub fn parse_duration_to_seconds(value: &str) -> Result<Option<u64>, CoreError> {
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = value.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || matches!(trimmed.as_str(), "never" | "none" | "no limit" | "0")
    {
        return Ok(None);
    }

    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed
            .parse::<u64>()
            .map_err(|_| CoreError::Validation("Invalid duration.".to_owned()))?;
        if secs > MAX_ESCALATION_TTL_SECONDS {
            return Err(CoreError::Validation("Duration exceeds maximum.".to_owned()));
        }
        return Ok(if secs == 0 { None } else { Some(secs) });
    }

    #[allow(clippy::expect_used)]
    let re = TOKEN_RE.get_or_init(|| Regex::new(r"(\d+)\s*([dhms])").expect("valid regex"));

    let stripped = re.replace_all(&trimmed, "");
    if !stripped.trim().is_empty() {
        return Err(CoreError::Validation("Invalid duration format.".to_owned()));
    }

    let mut total: u64 = 0;
    let mut matched = false;
    for cap in re.captures_iter(&trimmed) {
        matched = true;
        let amount = cap[1]
            .parse::<u64>()
            .map_err(|_| CoreError::Validation("Invalid duration amount.".to_owned()))?;
        let mult: u64 = match &cap[2] {
            "d" => 86_400,
            "h" => 3_600,
            "m" => 60,
            _ => 1,
        };
        let added = amount
            .checked_mul(mult)
            .ok_or_else(|| CoreError::Validation("Duration overflow.".to_owned()))?;
        total = total
            .checked_add(added)
            .ok_or_else(|| CoreError::Validation("Duration overflow.".to_owned()))?;
    }

    if !matched || total == 0 || total > MAX_ESCALATION_TTL_SECONDS {
        return Err(CoreError::Validation("Duration out of bounds.".to_owned()));
    }
    Ok(Some(total))
}

/// Formats a duration in seconds into a human-friendly string (`"24h"`, `"1h 30m"`, `"45m"`).
#[must_use]
pub fn format_duration_human(seconds: Option<u64>) -> String {
    let Some(secs) = seconds.filter(|&s| s > 0) else {
        return "No Limit".to_owned();
    };
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if rem > 0 && parts.is_empty() {
        parts.push(format!("{rem}s"));
    }
    parts.join(" ")
}

/// Validates a peer endpoint URL (`PORTUS-SEC-003` static host/scheme checks).
#[must_use]
pub fn is_valid_peer_endpoint_url(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.contains('#')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once(']') else {
            return false;
        };
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        inside
    } else {
        let (h, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(p) = port_opt
            && (p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        h
    };
    if host.is_empty() || host.contains('%') {
        return false;
    }
    let host_lower = host.to_ascii_lowercase();
    let host_no_dot = host_lower.trim_end_matches('.');
    if host_no_dot.is_empty() {
        return false;
    }
    if matches!(
        host_no_dot,
        "metadata.google.internal" | "metadata.goog" | "169.254.169.254" | "100.100.100.200"
    ) {
        return false;
    }
    // Reject non-standard integer / hex / octal IPv4 literals (e.g. `2852039166`, `0xa9fea9fe`, `0251.254.169.254`)
    if is_ambiguous_numeric_ipv4(host_no_dot) {
        return false;
    }
    if let Some(octets) = parse_ipv4_pure(host_no_dot) {
        return !is_blocked_metadata_ipv4(octets);
    }
    if host_no_dot.contains(':') {
        let Some(segs) = parse_ipv6_pure(host_no_dot) else {
            return false;
        };
        return !is_blocked_metadata_ipv6(segs);
    }
    true
}

fn is_blocked_metadata_ipv4(o: [u8; 4]) -> bool {
    // Link-local / AWS+GCP+Azure IMDS (169.254.0.0/16) and Alibaba IMDS (100.100.100.200)
    (o[0] == 169 && o[1] == 254) || o == [100, 100, 100, 200]
}

fn is_blocked_metadata_ipv6(s: [u16; 8]) -> bool {
    // Link-local fe80::/10
    if (s[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS IPv6 IMDS fd00:ec2::254
    if s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return true;
    }
    // IPv4-mapped IPv6 ::ffff:a.b.c.d
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        let v4 = [
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ];
        return is_blocked_metadata_ipv4(v4);
    }
    false
}

fn is_ambiguous_numeric_ipv4(host: &str) -> bool {
    if host.contains(':') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let all_numeric_like = parts.iter().all(|p| {
        !p.is_empty()
            && (p.bytes().all(|b| b.is_ascii_digit())
                || p.strip_prefix("0x")
                    .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if !all_numeric_like {
        return false;
    }
    // Standard dotted-quad decimal without leading zeroes is handled by parse_ipv4_pure
    if parts.len() == 4
        && parts.iter().all(|p| {
            p.bytes().all(|b| b.is_ascii_digit()) && (p.len() == 1 || !p.starts_with('0'))
        })
    {
        return false;
    }
    true
}

fn parse_ipv4_pure(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0_u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv6_pure(s: &str) -> Option<[u16; 8]> {
    // Handle optional embedded IPv4 suffix (e.g. ::ffff:169.254.169.254)
    let last_colon = s.rfind(':')?;
    let (v6_part, v4_tail) = {
        let tail = &s[last_colon + 1..];
        if tail.contains('.') {
            let v4 = parse_ipv4_pure(tail)?;
            let hi = (u16::from(v4[0]) << 8) | u16::from(v4[1]);
            let lo = (u16::from(v4[2]) << 8) | u16::from(v4[3]);
            let prefix = if last_colon > 0 && s.as_bytes()[last_colon - 1] == b':' {
                &s[..=last_colon]
            } else {
                &s[..last_colon]
            };
            (prefix, Some([hi, lo]))
        } else {
            (s, None)
        }
    };

    let target_len = if v4_tail.is_some() { 6 } else { 8 };
    let mut groups: Vec<u16> = Vec::with_capacity(8);

    if let Some((left, right)) = v6_part.split_once("::") {
        if right.contains("::") {
            return None;
        }
        let left_parts: Vec<&str> = if left.is_empty() {
            Vec::new()
        } else {
            left.split(':').collect()
        };
        let right_parts: Vec<&str> = if right.is_empty() {
            Vec::new()
        } else {
            right.split(':').collect()
        };
        if left_parts.len() + right_parts.len() > target_len {
            return None;
        }
        for p in &left_parts {
            if p.is_empty() || p.len() > 4 {
                return None;
            }
            groups.push(u16::from_str_radix(p, 16).ok()?);
        }
        let zeros = target_len - left_parts.len() - right_parts.len();
        groups.extend(std::iter::repeat_n(0_u16, zeros));
        for p in &right_parts {
            if p.is_empty() || p.len() > 4 {
                return None;
            }
            groups.push(u16::from_str_radix(p, 16).ok()?);
        }
    } else {
        let parts: Vec<&str> = v6_part.split(':').collect();
        if parts.len() != target_len {
            return None;
        }
        for p in parts {
            if p.is_empty() || p.len() > 4 {
                return None;
            }
            groups.push(u16::from_str_radix(p, 16).ok()?);
        }
    }

    if let Some([hi, lo]) = v4_tail {
        groups.push(hi);
        groups.push(lo);
    }
    groups.try_into().ok()
}

/// Validates an `ActorNode` JSON object.
#[must_use]
pub fn validate_actor_node_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "ActorNode must be an object.");
    };
    let mut errors = Vec::new();
    if !obj.get("did").and_then(Value::as_str).is_some_and(is_valid_did) {
        errors.push(ValidationIssue::new(
            "did",
            "Invalid DID format; expected did:key:z...",
        ));
    }
    if !obj
        .get("actor_type")
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t, "HUMAN" | "AGENT"))
    {
        errors.push(ValidationIssue::new(
            "actor_type",
            "actor_type must be 'HUMAN' or 'AGENT'.",
        ));
    }
    for field in ["display_name", "public_key_ed25519", "routing_endpoint"] {
        if !obj
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(is_non_empty_string)
        {
            errors.push(ValidationIssue::new(
                field,
                format!("{field} must be a non-empty string."),
            ));
        }
    }
    for field in ["is_local", "active"] {
        if !obj.get(field).is_some_and(Value::is_boolean) {
            errors.push(ValidationIssue::new(
                field,
                format!("{field} must be a boolean."),
            ));
        }
    }
    if !obj
        .get("created_at")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "created_at",
            "created_at must be a valid ISO-8601 timestamp.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates a `RoleContract` JSON value.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_role_contract_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "RoleContract must be an object.");
    };
    let mut errors = Vec::new();

    let role_uri = obj.get("role_uri").and_then(Value::as_str);
    let org_ns = obj.get("org_namespace").and_then(Value::as_str);

    if !role_uri.is_some_and(is_valid_role_uri) {
        errors.push(ValidationIssue::new(
            "role_uri",
            "Invalid role_uri; expected role://<org>/<role>.",
        ));
    }
    if !org_ns.is_some_and(is_valid_org_uri) {
        errors.push(ValidationIssue::new(
            "org_namespace",
            "Invalid org_namespace; expected org://<org>.",
        ));
    }
    if let (Some(r), Some(o)) = (role_uri, org_ns)
        && is_valid_role_uri(r)
        && is_valid_org_uri(o)
        && extract_org_from_role_uri(r).as_deref() != Some(o)
    {
        errors.push(ValidationIssue::new(
            "org_namespace",
            format!("role_uri ({r}) org prefix does not match org_namespace ({o})."),
        ));
    }
    if !obj
        .get("primary_agent_did")
        .and_then(Value::as_str)
        .is_some_and(is_valid_did)
    {
        errors.push(ValidationIssue::new(
            "primary_agent_did",
            "primary_agent_did must be a valid did:key.",
        ));
    }

    let esc_dids = obj.get("escalation_human_dids").and_then(Value::as_array);
    let esc_count = match esc_dids {
        Some(arr)
            if !arr.is_empty() && arr.iter().all(|v| v.as_str().is_some_and(is_valid_did)) =>
        {
            let uniq: HashSet<&str> = arr.iter().filter_map(Value::as_str).collect();
            if uniq.len() != arr.len() {
                errors.push(ValidationIssue::new(
                    "escalation_human_dids",
                    "escalation_human_dids must not contain duplicate DIDs.",
                ));
            }
            Some(arr.len() as u64)
        }
        _ => {
            errors.push(ValidationIssue::new(
                "escalation_human_dids",
                "escalation_human_dids must be a non-empty array of valid DIDs.",
            ));
            None
        }
    };

    match obj.get("quorum_required").and_then(Value::as_u64) {
        Some(q) if q >= 1 => {
            if let Some(cnt) = esc_count
                && q > cnt
            {
                errors.push(ValidationIssue::new(
                    "quorum_required",
                    format!(
                        "quorum_required ({q}) cannot exceed escalation_human_dids count ({cnt})."
                    ),
                ));
            }
        }
        _ => {
            errors.push(ValidationIssue::new(
                "quorum_required",
                "quorum_required must be an integer >= 1.",
            ));
        }
    }

    if let Some(policy) = obj.get("policy").and_then(Value::as_object) {
        let valid_ns = policy
            .get("allowed_namespaces")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr
                        .iter()
                        .all(|v| v.as_str().is_some_and(is_valid_state_pattern))
            });
        if !valid_ns {
            errors.push(ValidationIssue::new(
                "policy.allowed_namespaces",
                "policy.allowed_namespaces must be a non-empty array of valid state:// patterns.",
            ));
        }
        let valid_intents = policy
            .get("allowed_intents")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr
                        .iter()
                        .all(|v| v.as_str().and_then(IntentVerb::from_wire).is_some())
            });
        if !valid_intents {
            errors.push(ValidationIssue::new(
                "policy.allowed_intents",
                "policy.allowed_intents must be a non-empty array of valid IntentVerbs.",
            ));
        }
        if let Some(v) = policy.get("max_autonomous_spend_usd")
            && !v.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
        {
            errors.push(ValidationIssue::new(
                "policy.max_autonomous_spend_usd",
                "max_autonomous_spend_usd must be a non-negative number.",
            ));
        }
        if let Some(v) = policy.get("max_schedule_shift_minutes")
            && !v.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
        {
            errors.push(ValidationIssue::new(
                "policy.max_schedule_shift_minutes",
                "max_schedule_shift_minutes must be a non-negative number.",
            ));
        }
        if let Some(v) = policy.get("max_autonomous_hops")
            && v.as_u64().is_none_or(|n| n < 1)
        {
            errors.push(ValidationIssue::new(
                "policy.max_autonomous_hops",
                "max_autonomous_hops must be a positive integer.",
            ));
        }
        if !policy
            .get("require_human_on_external_commit")
            .is_some_and(Value::is_boolean)
        {
            errors.push(ValidationIssue::new(
                "policy.require_human_on_external_commit",
                "require_human_on_external_commit must be a boolean.",
            ));
        }
        if let Some(cel) = policy.get("custom_cel_expression") {
            match cel.as_str() {
                Some(expr) => {
                    let check = validate_cel_expression(expr);
                    if !check.valid {
                        errors.push(ValidationIssue::new(
                            "policy.custom_cel_expression",
                            check
                                .error
                                .unwrap_or_else(|| "Invalid CEL expression.".to_owned()),
                        ));
                    }
                }
                None => {
                    errors.push(ValidationIssue::new(
                        "policy.custom_cel_expression",
                        "custom_cel_expression must be a non-empty string.",
                    ));
                }
            }
        }
        if let Some(did) = policy.get("intermediary_agent_did")
            && !did.as_str().is_some_and(is_valid_did)
        {
            errors.push(ValidationIssue::new(
                "policy.intermediary_agent_did",
                "intermediary_agent_did must be a valid did:key when provided.",
            ));
        }
        if let Some(adv) = policy.get("advertise")
            && !adv.is_boolean()
        {
            errors.push(ValidationIssue::new(
                "policy.advertise",
                "advertise must be a boolean when provided.",
            ));
        }
        if let Some(ttl) = policy.get("escalation_ttl")
            && ttl
                .as_str()
                .is_none_or(|s| parse_duration_to_seconds(s).is_err())
        {
            errors.push(ValidationIssue::new(
                "policy.escalation_ttl",
                "escalation_ttl must be a valid duration string (e.g. '30m', '4h', '24h', '7d').",
            ));
        }
        if let Some(ttl_s) = policy.get("escalation_ttl_seconds")
            && !ttl_s
                .as_u64()
                .is_some_and(|n| (1..=MAX_ESCALATION_TTL_SECONDS).contains(&n))
        {
            errors.push(ValidationIssue::new(
                "policy.escalation_ttl_seconds",
                format!(
                    "escalation_ttl_seconds must be an integer between 1 and {MAX_ESCALATION_TTL_SECONDS}."
                ),
            ));
        }
    } else {
        errors.push(ValidationIssue::new("policy", "policy must be an object."));
    }

    if !obj
        .get("updated_at")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "updated_at",
            "updated_at must be a valid ISO-8601 timestamp.",
        ));
    }
    if !obj
        .get("org_root_signature")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "org_root_signature",
            "org_root_signature must be a non-empty string.",
        ));
    }

    ValidationResult::from_errors(errors)
}

/// Validates a `CapabilityClaim` JSON value.
#[must_use]
pub fn validate_capability_claim_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "CapabilityClaim must be an object.");
    };
    let mut errors = Vec::new();
    if !obj.get("iss").and_then(Value::as_str).is_some_and(is_valid_did) {
        errors.push(ValidationIssue::new("iss", "iss must be a valid did:key."));
    }
    if !obj.get("sub").and_then(Value::as_str).is_some_and(is_valid_did) {
        errors.push(ValidationIssue::new("sub", "sub must be a valid did:key."));
    }
    if !obj
        .get("aud")
        .and_then(Value::as_str)
        .is_some_and(|a| a == "*" || is_valid_did(a))
    {
        errors.push(ValidationIssue::new(
            "aud",
            "aud must be '*' or a valid did:key.",
        ));
    }
    if !obj
        .get("role_uri")
        .and_then(Value::as_str)
        .is_some_and(is_valid_role_uri)
    {
        errors.push(ValidationIssue::new(
            "role_uri",
            "role_uri must be a valid role:// URI.",
        ));
    }

    match obj.get("att").and_then(Value::as_array) {
        Some(att) if !att.is_empty() => {
            for (idx, item) in att.iter().enumerate() {
                let Some(m) = item.as_object() else {
                    errors.push(ValidationIssue::new(
                        format!("att[{idx}]"),
                        "Attenuation entry must be an object.",
                    ));
                    continue;
                };
                if !m
                    .get("with")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_state_pattern)
                {
                    errors.push(ValidationIssue::new(
                        format!("att[{idx}].with"),
                        "with must be a valid state:// URI or pattern.",
                    ));
                }
                if !m.get("can").and_then(Value::as_str).is_some_and(|c| {
                    c == "*" || IntentVerb::from_wire(c).is_some()
                }) {
                    errors.push(ValidationIssue::new(
                        format!("att[{idx}].can"),
                        "can must be '*' or a valid IntentVerb.",
                    ));
                }
            }
        }
        _ => {
            errors.push(ValidationIssue::new(
                "att",
                "att must be a non-empty array of attenuations.",
            ));
        }
    }

    if !obj.get("exp").is_some_and(Value::is_i64) {
        errors.push(ValidationIssue::new(
            "exp",
            "exp must be an integer Unix epoch timestamp.",
        ));
    }
    if let Some(nbf) = obj.get("nbf")
        && !nbf.is_i64()
    {
        errors.push(ValidationIssue::new(
            "nbf",
            "nbf must be an integer Unix epoch timestamp.",
        ));
    }
    if !obj
        .get("sig")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "sig",
            "sig must be a non-empty signature string.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates an `IntentPacket` JSON value.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_intent_packet_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "IntentPacket must be an object.");
    };
    let mut errors = Vec::new();

    if !obj
        .get("packet_id")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "packet_id",
            "packet_id must be a non-empty string.",
        ));
    }
    if obj.get("protocol_version").and_then(Value::as_str) != Some("0.1.0") {
        errors.push(ValidationIssue::new(
            "protocol_version",
            "protocol_version must be '0.1.0'.",
        ));
    }
    if !obj
        .get("timestamp")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "timestamp",
            "timestamp must be a valid ISO-8601 timestamp.",
        ));
    }

    // 1. Sender
    if let Some(sender) = obj.get("sender").and_then(Value::as_object) {
        if !sender
            .get("actor_did")
            .and_then(Value::as_str)
            .is_some_and(is_valid_did)
        {
            errors.push(ValidationIssue::new(
                "sender.actor_did",
                "sender.actor_did must be a valid did:key.",
            ));
        }
        if !sender
            .get("on_behalf_of_role")
            .and_then(Value::as_str)
            .is_some_and(is_valid_role_uri)
        {
            errors.push(ValidationIssue::new(
                "sender.on_behalf_of_role",
                "sender.on_behalf_of_role must be a valid role:// URI.",
            ));
        }
        if !sender
            .get("capability_token")
            .and_then(Value::as_str)
            .is_some_and(is_non_empty_string)
        {
            errors.push(ValidationIssue::new(
                "sender.capability_token",
                "sender.capability_token must be a non-empty string.",
            ));
        }
    } else {
        errors.push(ValidationIssue::new("sender", "sender must be an object."));
    }

    // 2. Target
    if let Some(target) = obj.get("target").and_then(Value::as_object) {
        let role_uri = target.get("role_uri");
        let actor_did = target.get("actor_did");
        if role_uri.is_none() && actor_did.is_none() {
            errors.push(ValidationIssue::new(
                "target",
                "target must specify at least role_uri or actor_did.",
            ));
        }
        if let Some(r) = role_uri
            && !r.as_str().is_some_and(is_valid_role_uri)
        {
            errors.push(ValidationIssue::new(
                "target.role_uri",
                "target.role_uri must be a valid role:// URI.",
            ));
        }
        if let Some(d) = actor_did
            && !d.as_str().is_some_and(is_valid_did)
        {
            errors.push(ValidationIssue::new(
                "target.actor_did",
                "target.actor_did must be a valid did:key.",
            ));
        }
    } else {
        errors.push(ValidationIssue::new("target", "target must be an object."));
    }

    // 3. State Context
    if let Some(sc) = obj.get("state_context").and_then(Value::as_object) {
        if !sc
            .get("state_uri")
            .and_then(Value::as_str)
            .is_some_and(is_valid_state_uri)
        {
            errors.push(ValidationIssue::new(
                "state_context.state_uri",
                "state_context.state_uri must be a valid state://<org>/<domain>/<id> URI.",
            ));
        }
        match sc.get("parent_packet_id") {
            Some(Value::Null) => {}
            Some(Value::String(s)) if is_non_empty_string(s) => {}
            _ => {
                errors.push(ValidationIssue::new(
                    "state_context.parent_packet_id",
                    "parent_packet_id must be null or a non-empty string.",
                ));
            }
        }
        if sc
            .get("state_version")
            .and_then(Value::as_u64)
            .is_none_or(|v| v < 1)
        {
            errors.push(ValidationIssue::new(
                "state_context.state_version",
                "state_version must be an integer >= 1.",
            ));
        }
        if sc.get("hop_count").and_then(Value::as_u64).is_none() {
            errors.push(ValidationIssue::new(
                "state_context.hop_count",
                "hop_count must be a non-negative integer.",
            ));
        }
    } else {
        errors.push(ValidationIssue::new(
            "state_context",
            "state_context must be an object.",
        ));
    }

    // 4. Intent & resolves_to_intent
    let intent_str = obj.get("intent").and_then(Value::as_str);
    let intent_verb = intent_str.and_then(IntentVerb::from_wire);
    if intent_verb.is_none() {
        errors.push(ValidationIssue::new(
            "intent",
            "intent must be one of: PROPOSE, COMMIT, ESCALATE, RESOLVE, REJECT, QUERY.",
        ));
    }
    if let Some(rti) = obj.get("resolves_to_intent") {
        if rti
            .as_str()
            .and_then(ResolvesToIntent::from_wire)
            .is_none()
        {
            errors.push(ValidationIssue::new(
                "resolves_to_intent",
                "resolves_to_intent must be 'COMMIT', 'PROPOSE', or 'REJECT'.",
            ));
        } else if intent_verb != Some(IntentVerb::Resolve) {
            errors.push(ValidationIssue::new(
                "resolves_to_intent",
                "resolves_to_intent is only permitted on RESOLVE packets.",
            ));
        }
    }

    // 5. Payload
    if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
        let schema_uri = payload.get("schema_uri").and_then(Value::as_str);
        if !schema_uri.is_some_and(is_valid_schema_uri) {
            errors.push(ValidationIssue::new(
                "payload.schema_uri",
                "payload.schema_uri must be a valid schema://<ns>/<name>/v<N> URI.",
            ));
        }
        if !payload
            .get("patch_op")
            .and_then(Value::as_str)
            .is_some_and(|op| matches!(op, "MERGE" | "REPLACE" | "APPEND"))
        {
            errors.push(ValidationIssue::new(
                "payload.patch_op",
                "payload.patch_op must be 'MERGE', 'REPLACE', or 'APPEND'.",
            ));
        }
        if let Some(data) = payload.get("data").filter(|v| v.is_object()) {
            if !matches!(intent_verb, Some(IntentVerb::Query | IntentVerb::Reject))
                && let Some(uri) = schema_uri
                && let Some(res) = validate_builtin_core_payload(uri, data)
            {
                errors.extend(res.errors);
            }
        } else {
            errors.push(ValidationIssue::new(
                "payload.data",
                "payload.data must be an object.",
            ));
        }
    } else {
        errors.push(ValidationIssue::new("payload", "payload must be an object."));
    }

    // 6. Gatekeeper
    if let Some(gk) = obj.get("gatekeeper").and_then(Value::as_object) {
        if !gk.get("within_role_policy").is_some_and(Value::is_boolean) {
            errors.push(ValidationIssue::new(
                "gatekeeper.within_role_policy",
                "gatekeeper.within_role_policy must be a boolean.",
            ));
        }
        if let Some(br) = gk.get("breach_reasons") {
            let ok = br.as_array().is_some_and(|a| {
                a.iter()
                    .all(|v| v.as_str().is_some_and(is_non_empty_string))
            });
            if !ok {
                errors.push(ValidationIssue::new(
                    "gatekeeper.breach_reasons",
                    "breach_reasons must be an array of non-empty strings.",
                ));
            }
        }
        if let Some(tp) = gk.get("trust_proof") {
            let ok = tp
                .as_object()
                .and_then(|m| m.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| {
                    matches!(
                        t,
                        "ORG_INTERNAL" | "KNOWN_PEER" | "INTRO_TOKEN" | "LEGACY_BRIDGE"
                    )
                });
            if !ok {
                errors.push(ValidationIssue::new(
                    "gatekeeper.trust_proof.type",
                    "trust_proof.type must be one of: ORG_INTERNAL, KNOWN_PEER, INTRO_TOKEN, LEGACY_BRIDGE.",
                ));
            }
        }
    } else {
        errors.push(ValidationIssue::new(
            "gatekeeper",
            "gatekeeper must be an object.",
        ));
    }

    // 7. Optional a2h_presentation
    if let Some(a2h) = obj.get("a2h_presentation") {
        if let Some(m) = a2h.as_object() {
            if !m.get("urgency").and_then(Value::as_str).is_some_and(|u| {
                matches!(u, "CRITICAL_INTERRUPT" | "NEXT_BREAK" | "AMBIENT_DIGEST")
            }) {
                errors.push(ValidationIssue::new(
                    "a2h_presentation.urgency",
                    "urgency must be one of: CRITICAL_INTERRUPT, NEXT_BREAK, AMBIENT_DIGEST.",
                ));
            }
            if !m
                .get("headline")
                .and_then(Value::as_str)
                .is_some_and(|h| is_non_empty_string(h) && h.chars().count() <= 160)
            {
                errors.push(ValidationIssue::new(
                    "a2h_presentation.headline",
                    "headline must be a non-empty string <= 160 characters.",
                ));
            }
            if let Some(ctrls) = m.get("decision_controls") {
                if let Some(arr) = ctrls.as_array() {
                    for (idx, ctrl) in arr.iter().enumerate() {
                        let ok = ctrl.as_object().is_some_and(|cm| {
                            cm.get("action_id")
                                .and_then(Value::as_str)
                                .is_some_and(is_non_empty_string)
                                && cm
                                    .get("label")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_non_empty_string)
                                && cm
                                    .get("resolves_to_intent")
                                    .and_then(Value::as_str)
                                    .and_then(ResolvesToIntent::from_wire)
                                    .is_some()
                        });
                        if !ok {
                            errors.push(ValidationIssue::new(
                                format!("a2h_presentation.decision_controls[{idx}]"),
                                "Each decision control must specify action_id, label, and resolves_to_intent ('COMMIT' | 'PROPOSE' | 'REJECT').",
                            ));
                        }
                    }
                } else {
                    errors.push(ValidationIssue::new(
                        "a2h_presentation.decision_controls",
                        "decision_controls must be an array.",
                    ));
                }
            }
        } else {
            errors.push(ValidationIssue::new(
                "a2h_presentation",
                "a2h_presentation must be an object.",
            ));
        }
    }

    // 8. Signature
    if !obj
        .get("signature")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "signature",
            "signature must be a non-empty string.",
        ));
    }

    ValidationResult::from_errors(errors)
}

/// Validates a `ResolutionEnvelope` JSON value.
#[must_use]
pub fn validate_resolution_envelope_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "ResolutionEnvelope must be an object.");
    };
    let mut errors = Vec::new();
    if !obj
        .get("state_uri")
        .and_then(Value::as_str)
        .is_some_and(is_valid_state_uri)
    {
        errors.push(ValidationIssue::new(
            "state_uri",
            "state_uri must be a valid state:// URI.",
        ));
    }
    if !obj
        .get("human_did")
        .and_then(Value::as_str)
        .is_some_and(is_valid_did)
    {
        errors.push(ValidationIssue::new(
            "human_did",
            "human_did must be a valid did:key.",
        ));
    }
    if !obj
        .get("action_id")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "action_id",
            "action_id must be a non-empty string.",
        ));
    }
    if let Some(rti) = obj.get("resolves_to_intent")
        && rti.as_str().and_then(ResolvesToIntent::from_wire).is_none()
    {
        errors.push(ValidationIssue::new(
            "resolves_to_intent",
            "resolves_to_intent must be 'COMMIT', 'PROPOSE', or 'REJECT' when provided.",
        ));
    }
    if let Some(po) = obj.get("payload_override")
        && !po.is_object()
    {
        errors.push(ValidationIssue::new(
            "payload_override",
            "payload_override must be an object when provided.",
        ));
    }
    if !obj
        .get("timestamp")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "timestamp",
            "timestamp must be a valid ISO-8601 timestamp.",
        ));
    }
    if !obj
        .get("signature")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "signature",
            "signature must be a non-empty string.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates an `AdminAction` JSON value.
#[must_use]
pub fn validate_admin_action_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "AdminAction must be an object.");
    };
    let mut errors = Vec::new();
    if !obj
        .get("actor_did")
        .and_then(Value::as_str)
        .is_some_and(is_valid_did)
    {
        errors.push(ValidationIssue::new(
            "actor_did",
            "actor_did must be a valid did:key.",
        ));
    }
    if !obj
        .get("action")
        .and_then(Value::as_str)
        .is_some_and(|a| matches!(a, "ROLE_UPDATE" | "PEER_TRUST" | "KEY_ROTATE"))
    {
        errors.push(ValidationIssue::new(
            "action",
            "action must be ROLE_UPDATE, PEER_TRUST, or KEY_ROTATE.",
        ));
    }
    if obj
        .get("target")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        errors.push(ValidationIssue::new(
            "target",
            "target must be a non-empty string.",
        ));
    }
    if !obj.get("payload").is_some_and(Value::is_object) {
        errors.push(ValidationIssue::new("payload", "payload must be an object."));
    }
    if !obj
        .get("timestamp")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "timestamp",
            "timestamp must be a valid ISO-8601 timestamp.",
        ));
    }
    if !obj
        .get("signature")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "signature",
            "signature must be a non-empty string.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates an `IntroductionToken` JSON value.
#[must_use]
pub fn validate_introduction_token_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "IntroductionToken must be an object.");
    };
    let mut errors = Vec::new();
    for field in ["iss", "sub", "aud"] {
        if !obj.get(field).and_then(Value::as_str).is_some_and(is_valid_did) {
            errors.push(ValidationIssue::new(
                field,
                format!("{field} must be a valid did:key."),
            ));
        }
    }
    if !obj
        .get("org_namespace")
        .and_then(Value::as_str)
        .is_some_and(is_valid_org_uri)
    {
        errors.push(ValidationIssue::new(
            "org_namespace",
            "org_namespace must be a valid org:// URI.",
        ));
    }
    let valid_roles = obj
        .get("role_uris")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            !arr.is_empty() && arr.iter().all(|v| v.as_str().is_some_and(is_valid_role_uri))
        });
    if !valid_roles {
        errors.push(ValidationIssue::new(
            "role_uris",
            "role_uris must be a non-empty array of role:// URIs.",
        ));
    }
    if !obj.get("exp").is_some_and(Value::is_i64) {
        errors.push(ValidationIssue::new(
            "exp",
            "exp must be an integer Unix epoch.",
        ));
    }
    if let Some(nbf) = obj.get("nbf")
        && !nbf.is_i64()
    {
        errors.push(ValidationIssue::new(
            "nbf",
            "nbf must be an integer Unix epoch.",
        ));
    }
    if let Some(prf) = obj.get("prf")
        && !prf
            .as_array()
            .is_some_and(|arr| arr.iter().all(Value::is_string))
    {
        errors.push(ValidationIssue::new(
            "prf",
            "prf must be an array of parent token hashes.",
        ));
    }
    if !obj
        .get("sig")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "sig",
            "sig must be a non-empty string.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates a `RelayEnqueueRequest` JSON value (`ADR-023`).
#[must_use]
pub fn validate_relay_enqueue_request_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "RelayEnqueueRequest must be an object.");
    };
    let mut errors = Vec::new();
    if !obj
        .get("recipient_did")
        .and_then(Value::as_str)
        .is_some_and(is_valid_did)
    {
        errors.push(ValidationIssue::new(
            "recipient_did",
            "recipient_did must be a valid did:key.",
        ));
    }
    if !obj
        .get("envelope_type")
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t, "PACKET" | "MIRROR_PAGE" | "INTRODUCTION"))
    {
        errors.push(ValidationIssue::new(
            "envelope_type",
            "envelope_type must be one of: PACKET, MIRROR_PAGE, INTRODUCTION.",
        ));
    }
    if let Some(sd) = obj.get("sender_did")
        && !sd.as_str().is_some_and(is_valid_did)
    {
        errors.push(ValidationIssue::new(
            "sender_did",
            "sender_did must be a valid did:key when provided.",
        ));
    }
    if !obj.get("payload").is_some_and(Value::is_object) {
        errors.push(ValidationIssue::new(
            "payload",
            "payload must be a JSON object.",
        ));
    }
    if let Some(ttl) = obj.get("ttl_seconds")
        && !ttl
            .as_u64()
            .is_some_and(|v| (1..=MAX_RELAY_TTL_SECONDS).contains(&v))
    {
        errors.push(ValidationIssue::new(
            "ttl_seconds",
            format!("ttl_seconds must be an integer between 1 and {MAX_RELAY_TTL_SECONDS}."),
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates a `RelayPullRequest` JSON value (`ADR-023`).
#[must_use]
pub fn validate_relay_pull_request_value(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error("root", "RelayPullRequest must be an object.");
    };
    let mut errors = Vec::new();
    if !obj
        .get("recipient_did")
        .and_then(Value::as_str)
        .is_some_and(is_valid_did)
    {
        errors.push(ValidationIssue::new(
            "recipient_did",
            "recipient_did must be a valid did:key.",
        ));
    }
    if !obj
        .get("timestamp")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "timestamp",
            "timestamp must be a valid ISO-8601 timestamp.",
        ));
    }
    if !obj
        .get("nonce")
        .and_then(Value::as_str)
        .is_some_and(|n| n.trim().len() >= 8 && n.len() <= 128)
    {
        errors.push(ValidationIssue::new(
            "nonce",
            "nonce must be a string between 8 and 128 characters.",
        ));
    }
    if let Some(limit) = obj.get("limit")
        && !limit
            .as_u64()
            .is_some_and(|l| l >= 1 && l <= u64::from(MAX_RELAY_PULL_LIMIT))
    {
        errors.push(ValidationIssue::new(
            "limit",
            format!("limit must be an integer between 1 and {MAX_RELAY_PULL_LIMIT}."),
        ));
    }
    if let Some(acks) = obj.get("ack_ids") {
        let ok = acks.as_array().is_some_and(|arr| {
            arr.len() <= MAX_RELAY_PULL_LIMIT as usize
                && arr.iter().all(|id| {
                    id.as_str()
                        .is_some_and(|s| is_non_empty_string(s) && s.len() <= 128)
                })
        });
        if !ok {
            errors.push(ValidationIssue::new(
                "ack_ids",
                format!(
                    "ack_ids must be an array of up to {MAX_RELAY_PULL_LIMIT} non-empty envelope IDs."
                ),
            ));
        }
    }
    if !obj
        .get("signature")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "signature",
            "signature must be a non-empty base64url Ed25519 signature.",
        ));
    }
    ValidationResult::from_errors(errors)
}
