//! Stable Portus Protocol `v0.1.0` wire error codes and core error types.

use std::fmt;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// All 19 normative Portus Protocol `v0.1.0` wire error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PortusErrorCode {
    #[serde(rename = "PORTUS-E-VALIDATION")]
    Validation,
    #[serde(rename = "PORTUS-E-AUTH")]
    Auth,
    #[serde(rename = "PORTUS-E-CAPABILITY")]
    Capability,
    #[serde(rename = "PORTUS-E-POLICY")]
    Policy,
    #[serde(rename = "PORTUS-E-CONFLICT")]
    Conflict,
    #[serde(rename = "PORTUS-E-REPLAY")]
    Replay,
    #[serde(rename = "PORTUS-E-QUERY")]
    Query,
    #[serde(rename = "PORTUS-E-ROLE")]
    Role,
    #[serde(rename = "PORTUS-E-REVOKED")]
    Revoked,
    #[serde(rename = "PORTUS-E-TTL")]
    Ttl,
    #[serde(rename = "PORTUS-E-QUORUM")]
    Quorum,
    #[serde(rename = "PORTUS-E-BODY")]
    Body,
    #[serde(rename = "PORTUS-E-ORIGIN")]
    Origin,
    #[serde(rename = "PORTUS-E-NOT_FOUND")]
    NotFound,
    #[serde(rename = "PORTUS-E-SCHEMA")]
    Schema,
    #[serde(rename = "PORTUS-E-SIGNATURE")]
    Signature,
    #[serde(rename = "PORTUS-E-TRUST")]
    Trust,
    #[serde(rename = "PORTUS-E-QUOTA")]
    Quota,
    #[serde(rename = "PORTUS-E-INTERNAL")]
    Internal,
}

impl PortusErrorCode {
    /// Returns the normative string representation of this error code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "PORTUS-E-VALIDATION",
            Self::Auth => "PORTUS-E-AUTH",
            Self::Capability => "PORTUS-E-CAPABILITY",
            Self::Policy => "PORTUS-E-POLICY",
            Self::Conflict => "PORTUS-E-CONFLICT",
            Self::Replay => "PORTUS-E-REPLAY",
            Self::Query => "PORTUS-E-QUERY",
            Self::Role => "PORTUS-E-ROLE",
            Self::Revoked => "PORTUS-E-REVOKED",
            Self::Ttl => "PORTUS-E-TTL",
            Self::Quorum => "PORTUS-E-QUORUM",
            Self::Body => "PORTUS-E-BODY",
            Self::Origin => "PORTUS-E-ORIGIN",
            Self::NotFound => "PORTUS-E-NOT_FOUND",
            Self::Schema => "PORTUS-E-SCHEMA",
            Self::Signature => "PORTUS-E-SIGNATURE",
            Self::Trust => "PORTUS-E-TRUST",
            Self::Quota => "PORTUS-E-QUOTA",
            Self::Internal => "PORTUS-E-INTERNAL",
        }
    }

    /// Maps each normative error code to its standard HTTP status code.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Validation | Self::Query | Self::Schema => 400,
            Self::Auth | Self::Signature => 401,
            Self::Capability
            | Self::Policy
            | Self::Revoked
            | Self::Origin
            | Self::Trust => 403,
            Self::Role | Self::NotFound => 404,
            Self::Conflict | Self::Replay | Self::Quorum | Self::Ttl => 409,
            Self::Body => 413,
            Self::Quota => 429,
            Self::Internal => 500,
        }
    }
}

impl fmt::Display for PortusErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed wire-level Portus error carrying a normative `PortusErrorCode`.
#[derive(Debug, Clone, Error)]
#[error("{code}: {message}")]
pub struct PortusError {
    pub code: PortusErrorCode,
    pub message: String,
}

impl PortusError {
    #[must_use]
    pub fn new(code: PortusErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Core primitive error type for JCS canonicalization, DID/key operations, and signing.
#[derive(Debug, Clone, Error)]
pub enum CoreError {
    #[error("{0}")]
    Canonicalization(String),
    #[error("{0}")]
    Base58(String),
    #[error("{0}")]
    Base64Url(String),
    #[error("{0}")]
    Did(String),
    #[error("{0}")]
    Key(String),
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Capability(String),
    #[error("{0}")]
    Cel(String),
}
