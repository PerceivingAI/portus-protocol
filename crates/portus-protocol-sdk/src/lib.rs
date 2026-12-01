//! Native Rust SDK (`PortusClient`, `AgentClient`, `AgentInbox`, `PortusRelayClient`).

pub mod agent;
pub mod client;
pub mod relay;

pub use agent::{AgentClient, AgentEventStream, AgentInbox};
pub use client::{PortusClient, SdkError};
pub use portus_protocol_core::PROTOCOL_VERSION;
pub use relay::PortusRelayClient;

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn sdk_uses_core_protocol_version() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }
}
