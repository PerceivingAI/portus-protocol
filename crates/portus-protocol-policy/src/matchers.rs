//! Deterministic URI wildcard & namespace matcher for `RolePolicy.allowed_namespaces`.

use portus_protocol_core::validation::{is_valid_state_pattern, is_valid_state_uri};

/// Matches a single path segment against a `*`-wildcard glob segment without regex overhead.
fn match_segment_glob(segment: &str, pattern: &str) -> bool {
    if pattern == "*" || segment == pattern {
        return true;
    }
    if !pattern.contains('*') {
        return false;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut cursor = segment;

    // First segment must be an exact prefix.
    if let Some(first) = parts.first() {
        let Some(rest) = cursor.strip_prefix(first) else {
            return false;
        };
        cursor = rest;
    }
    // Last segment must be an exact suffix.
    if parts.len() > 1
        && let Some(last) = parts.last()
    {
        let Some(rest) = cursor.strip_suffix(last) else {
            return false;
        };
        cursor = rest;
    }
    // Intermediate parts must appear in order.
    for mid in &parts[1..parts.len().saturating_sub(1)] {
        if mid.is_empty() {
            continue;
        }
        let Some(idx) = cursor.find(mid) else {
            return false;
        };
        cursor = &cursor[idx + mid.len()..];
    }
    true
}

/// Checks whether a concrete `state://` URI matches a single `state://` glob or exact pattern.
#[must_use]
pub fn match_single_namespace_pattern(state_uri: &str, pattern: &str) -> bool {
    if !is_valid_state_uri(state_uri) || !is_valid_state_pattern(pattern) {
        return false;
    }
    if state_uri == pattern {
        return true;
    }
    if !pattern.contains('*') {
        return false;
    }

    let Some(uri_rest) = state_uri.strip_prefix("state://") else {
        return false;
    };
    let Some(pat_rest) = pattern.strip_prefix("state://") else {
        return false;
    };

    let uri_parts: Vec<&str> = uri_rest.split('/').collect();
    let pat_parts: Vec<&str> = pat_rest.split('/').collect();

    // 2-part org-wide wildcard `state://<org>/*` matches any 3-part state URI under `<org>`.
    if pat_parts.len() == 2 && pat_parts[1] == "*" {
        return uri_parts
            .first()
            .is_some_and(|u0| match_segment_glob(u0, pat_parts[0]));
    }

    if uri_parts.len() != 3 || pat_parts.len() != 3 {
        return false;
    }

    match_segment_glob(uri_parts[0], pat_parts[0])
        && match_segment_glob(uri_parts[1], pat_parts[1])
        && match_segment_glob(uri_parts[2], pat_parts[2])
}

/// Evaluates whether `state_uri` matches at least one pattern in `allowed_patterns`.
#[must_use]
pub fn match_namespace_pattern(state_uri: &str, allowed_patterns: &[String]) -> bool {
    if !is_valid_state_uri(state_uri) {
        return false;
    }
    allowed_patterns
        .iter()
        .any(|p| match_single_namespace_pattern(state_uri, p))
}
