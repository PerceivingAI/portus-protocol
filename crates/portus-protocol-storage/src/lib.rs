//! Bundled `SQLite` WAL persistence, encrypted `FileKeyring`, and repositories for Portus.

pub mod db;
pub mod keyring;
pub mod ledger;
pub mod repos;

pub use db::{DatabaseManager, StorageError};
pub use keyring::{FileKeyring, KeyKind, KeyRecord};
pub use ledger::{
    EscalationCycleInfo, IntentLedgerEntry, MirroredStateRecord, QuorumApprovalRecord,
    QuorumTxAction, StateHead, StateLedgerRepository, StateObjectRecord, StateObjectStatus,
    apply_state_patch, compute_state_digest,
};
pub use portus_protocol_core::PROTOCOL_VERSION;
pub use repos::{
    ActorRepository, AdminAuditRecord, AdminAuditRepository, CustomSchemaRecord,
    IdentityRepository, KeyHistoryRecord, PeerTrustRecord, PeerTrustRepository, RoleRepository,
    SchemaRepository, StoredRevocation,
};

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn storage_uses_core_protocol_version() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }
}
