//! Pure Portus `v0.1.0` wire protocol primitives (zero I/O).

pub mod canonical;
pub mod capability;
pub mod cel;
pub mod contracts;
pub mod did;
pub mod errors;
pub mod json_schema;
pub mod signer;
pub mod validation;

/// Normative Portus wire protocol version implemented by this workspace.
pub const PROTOCOL_VERSION: &str = "0.1.0";

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn protocol_version_matches_spec() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }
}
