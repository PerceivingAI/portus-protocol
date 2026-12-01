//! Transport security helpers: response headers, CSRF origin checks, rate limiters,
//! loopback/UCAN bearer authentication, and SSRF endpoint checks.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use portus_protocol_core::errors::PortusErrorCode;
use portus_protocol_core::validation::is_valid_peer_endpoint_url;
use portus_protocol_daemon::StateDaemon;
use serde_json::json;

/// Default maximum HTTP request body size (256 KiB, `PORTUS-SEC-004`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

/// Standard error JSON response carrying a normative `PortusErrorCode`.
#[must_use]
pub fn error_response(code: PortusErrorCode, message: impl Into<String>) -> Response {
    let status = StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = json!({
        "error": {
            "code": code.as_str(),
            "message": message.into(),
        }
    });
    let mut resp = (status, axum::Json(body)).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

/// Rate-limited `429 PORTUS-E-QUOTA` response including `Retry-After`.
#[must_use]
pub fn quota_error_response(message: impl Into<String>, retry_after_secs: u64) -> Response {
    let mut resp = error_response(PortusErrorCode::Quota, message);
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

/// Applies strict security headers to every HTTP response.
pub fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
}

/// Verifies `Origin` header on state-changing requests to prevent cross-site CSRF (`PORTUS-E-ORIGIN`).
/// Non-browser clients omitting `Origin` are permitted; browser `Origin` headers must match `Host`
/// or be an explicit loopback origin.
///
/// # Errors
/// Returns a `403 PORTUS-E-ORIGIN` HTTP response if the `Origin` header is disallowed.
#[allow(clippy::result_large_err)]
pub fn check_csrf_origin(headers: &HeaderMap) -> Result<(), Response> {
    let Some(origin_val) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    let Ok(origin) = origin_val.to_str() else {
        return Err(error_response(
            PortusErrorCode::Origin,
            "Malformed Origin header.",
        ));
    };
    let origin_host = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("");
    if origin_host.is_empty() || origin_host.contains(['/', '?', '#', '@', '\\']) {
        return Err(error_response(
            PortusErrorCode::Origin,
            format!("Malformed Origin header '{origin}'."),
        ));
    }
    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let is_same_host = !host_header.is_empty() && origin_host.eq_ignore_ascii_case(host_header);
    let is_loopback_origin = is_exact_loopback_host_port(origin_host);

    if is_same_host || is_loopback_origin {
        Ok(())
    } else {
        Err(error_response(
            PortusErrorCode::Origin,
            format!("Cross-origin request from '{origin}' rejected."),
        ))
    }
}

fn is_exact_loopback_host_port(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt
        && (p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1"
}

const MAX_RATE_LIMITER_BUCKETS: usize = 65_536;

/// Fixed-window in-memory rate limiter keyed by IP, actor DID, or verified peer DID.
#[derive(Debug, Clone)]
pub struct FixedWindowRateLimiter {
    max_requests: u32,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

impl FixedWindowRateLimiter {
    #[must_use]
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            max_requests,
            window,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attempts to consume 1 token for `key`. Returns `Ok(())` if allowed, or `Err(retry_after_secs)`.
    ///
    /// # Errors
    /// Returns the number of seconds until the current rate-limit window resets.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        if self.max_requests == 0 {
            return Ok(());
        }
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if map.len() >= MAX_RATE_LIMITER_BUCKETS && !map.contains_key(key) {
            map.retain(|_, (_, started)| now.duration_since(*started) < self.window);
            if map.len() >= MAX_RATE_LIMITER_BUCKETS {
                return Err(self.window.as_secs().max(1));
            }
        }
        let entry = map.entry(key.to_owned()).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            *entry = (1, now);
            return Ok(());
        }
        if entry.0 >= self.max_requests {
            let elapsed = now.duration_since(entry.1);
            let remaining = self.window.saturating_sub(elapsed).as_secs().max(1);
            return Err(remaining);
        }
        entry.0 += 1;
        Ok(())
    }
}

/// Extracts `Authorization: Bearer <token>` if present.
#[must_use]
pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// Enforces `FINDING-01` / `FINDING-04` authentication on control/read/WS routes:
/// - If `Authorization: Bearer <capability_token>` is present, validates the UCAN chain against `daemon`.
/// - Otherwise, permits access ONLY when `allow_local_admin_unlock` is `true` AND the caller IP is loopback.
///
/// # Errors
/// Returns an HTTP `401 PORTUS-E-AUTH` or `403 PORTUS-E-CAPABILITY` response if unauthorized.
#[allow(clippy::result_large_err)]
pub fn authorize_control_or_read(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    allow_local_admin_unlock: bool,
    daemon: &StateDaemon,
) -> Result<Option<String>, Response> {
    if let Some(token) = extract_bearer_token(headers) {
        let auth = daemon.verify_bearer_capability(token, None);
        if auth.valid {
            return Ok(auth.actor_did);
        }
        return Err(error_response(
            PortusErrorCode::Capability,
            auth.reason
                .unwrap_or_else(|| "Bearer capability token rejected.".to_owned()),
        ));
    }

    if allow_local_admin_unlock
        && peer_ip.is_some_and(|ip| ip.is_loopback())
        && !has_proxy_forwarding_headers(headers)
    {
        return Ok(None);
    }

    Err(error_response(
        PortusErrorCode::Auth,
        "Authorization: Bearer <capability_token> is required.",
    ))
}

fn has_proxy_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("forwarded")
        || headers.contains_key("x-real-ip")
}

/// Validates an outbound peer/relay URL against `PORTUS-SEC-003` SSRF rules.
///
/// # Errors
/// Returns a descriptive error message if the URL is disallowed.
pub fn validate_outbound_url(url: &str) -> Result<(), String> {
    if !is_valid_peer_endpoint_url(url) {
        return Err(format!(
            "Blocked outbound URL '{url}' by PORTUS-SEC-003 SSRF policy."
        ));
    }
    Ok(())
}

/// Returns `true` if a resolved `IpAddr` must be blocked by `PORTUS-SEC-003`.
///
/// Cloud metadata and link-local addresses (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`,
/// `fd00:ec2::254`, unspecified, broadcast, multicast, and IPv4-mapped IPv6 equivalents) are
/// **always** blocked. Loopback and RFC1918/ULA/CGNAT private ranges are blocked unless
/// `allow_private_endpoints` is explicitly `true`.
#[must_use]
pub fn is_blocked_resolved_ip(ip: IpAddr, allow_private_endpoints: bool) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match normalized {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.is_multicast()
                || o == [100, 100, 100, 200]
            {
                return true;
            }
            if !allow_private_endpoints {
                let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
                if v4.is_loopback() || v4.is_private() || is_cgnat {
                    return true;
                }
            }
            false
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if v6.is_unspecified() || v6.is_multicast() || is_link_local || is_aws_imds_v6 {
                return true;
            }
            if !allow_private_endpoints {
                let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
                if v6.is_loopback() || is_unique_local {
                    return true;
                }
            }
            false
        }
    }
}

/// DNS-pinning `reqwest::dns::Resolve` implementation that prevents DNS rebinding (`PORTUS-SEC-003`).
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeDnsResolver {
    pub allow_private_endpoints: bool,
}

impl SsrfSafeDnsResolver {
    #[must_use]
    pub const fn new(allow_private_endpoints: bool) -> Self {
        Self {
            allow_private_endpoints,
        }
    }
}

impl reqwest::dns::Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private_endpoints;
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let mut safe: Vec<std::net::SocketAddr> = Vec::new();
            for addr in addrs {
                if is_blocked_resolved_ip(addr.ip(), allow_private) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "PORTUS-SEC-003 SSRF guard blocked resolved IP '{}' for host '{}'.",
                            addr.ip(),
                            name.as_str()
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                safe.push(addr);
            }
            if safe.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{}'.", name.as_str()),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(safe.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ssrf_resolver_blocks_metadata_always_and_gates_private_ranges() {
        for ip in [
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
            IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
            IpAddr::V6("::ffff:100.100.100.200".parse().unwrap()),
        ] {
            assert!(is_blocked_resolved_ip(ip, false), "should block {ip}");
            assert!(is_blocked_resolved_ip(ip, true), "should always block {ip}");
        }

        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        ] {
            assert!(is_blocked_resolved_ip(ip, false), "should block private {ip}");
            assert!(!is_blocked_resolved_ip(ip, true), "should allow private {ip} when opted in");
        }

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        assert!(!is_blocked_resolved_ip(public_ip, false));
        assert!(!is_blocked_resolved_ip(public_ip, true));
    }

    #[test]
    fn proxy_forwarding_headers_detected_for_local_admin_unlock_guard() {
        let clean = HeaderMap::new();
        assert!(!has_proxy_forwarding_headers(&clean));

        for hdr in ["x-forwarded-for", "forwarded", "x-real-ip"] {
            let mut map = HeaderMap::new();
            map.insert(
                header::HeaderName::from_static(hdr),
                HeaderValue::from_static("203.0.113.5"),
            );
            assert!(
                has_proxy_forwarding_headers(&map),
                "expected proxy header '{hdr}' to be detected"
            );
        }
    }
}
