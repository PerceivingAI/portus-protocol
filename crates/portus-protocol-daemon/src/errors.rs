//! Typed daemon errors mapped deterministically to normative `PortusErrorCode` and HTTP status codes.

use portus_protocol_core::errors::PortusErrorCode;
use portus_protocol_storage::StorageError;
use thiserror::Error;

/// Unified error type returned by `StateDaemon` operations.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Signature(String),
    #[error("{0}")]
    Authentication(String),
    #[error("{0}")]
    Capability(String),
    #[error("{0}")]
    Revoked(String),
    #[error("{0}")]
    Policy(String),
    #[error("{0}")]
    Trust(String),
    #[error("{0}")]
    RoleNotFound(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Replay(String),
    #[error("{0}")]
    Quorum(String),
    #[error("Escalation on '{state_uri}' expired at {expires_at} and was cancelled (REJECTED). Please submit a new PROPOSE.")]
    EscalationExpired {
        state_uri: String,
        expires_at: String,
    },
    #[error("{0}")]
    Query(String),
    #[error("Storage error: {0}")]
    Storage(StorageError),
    #[error("{0}")]
    Internal(String),
}

impl DaemonError {
    /// Returns the normative `PortusErrorCode` for this error.
    #[must_use]
    pub const fn code(&self) -> PortusErrorCode {
        match self {
            Self::Validation(_) => PortusErrorCode::Validation,
            Self::Signature(_) => PortusErrorCode::Signature,
            Self::Authentication(_) => PortusErrorCode::Auth,
            Self::Capability(_) => PortusErrorCode::Capability,
            Self::Revoked(_) => PortusErrorCode::Revoked,
            Self::Policy(_) => PortusErrorCode::Policy,
            Self::Trust(_) => PortusErrorCode::Trust,
            Self::RoleNotFound(_) => PortusErrorCode::Role,
            Self::NotFound(_) => PortusErrorCode::NotFound,
            Self::Conflict(_)
            | Self::Storage(
                StorageError::OptimisticConcurrency { .. }
                | StorageError::CausalParentMismatch { .. }
                | StorageError::Conflict(_),
            ) => PortusErrorCode::Conflict,
            Self::Replay(_) => PortusErrorCode::Replay,
            Self::Quorum(_) => PortusErrorCode::Quorum,
            Self::EscalationExpired { .. } => PortusErrorCode::Ttl,
            Self::Query(_) | Self::Storage(StorageError::Query(_)) => PortusErrorCode::Query,
            Self::Storage(_) | Self::Internal(_) => PortusErrorCode::Internal,
        }
    }

    /// Returns the normative HTTP status code for this error.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        self.code().http_status()
    }
}

impl From<StorageError> for DaemonError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::OptimisticConcurrency { .. } | StorageError::CausalParentMismatch { .. } => {
                Self::Conflict(err.to_string())
            }
            StorageError::Replay(msg) => Self::Replay(msg),
            StorageError::Query(msg) => Self::Query(msg),
            other => Self::Storage(other),
        }
    }
}
