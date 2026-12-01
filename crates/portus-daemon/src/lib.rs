//! `StateDaemon` composition root, staged packet pipeline, escalation/quorum, and admin audit.

pub mod config;
pub mod daemon;
pub mod errors;
pub mod events;

pub use config::{
    ActorConfig, BootstrappedNode, FederationSection, NodeSection, PortusNodeConfig, RoleConfig,
    ServerSection, StorageSection, bootstrap_node, load_node_config,
};
pub use daemon::{
    BearerCapabilityAuthResult, PacketProcessingOptions, ProcessPacketResult,
    ResolveEscalationParams, StateDaemon, StateDaemonOptions,
};
pub use errors::DaemonError;
pub use events::{DaemonEvent, DaemonEventBus};
pub use portus_core::PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn daemon_uses_core_protocol_version() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }
}
