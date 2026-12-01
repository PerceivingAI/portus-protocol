//! Typed async broadcast event bus (`tokio::sync::broadcast`).

use portus_protocol_core::contracts::{IntentPacket, RoleContract};
use portus_protocol_storage::{IntentLedgerEntry, StateObjectRecord};
use tokio::sync::broadcast;

/// Strongly typed events emitted by `StateDaemon`.
#[derive(Debug, Clone)]
pub enum DaemonEvent {
    PacketPropose {
        packet: Box<IntentPacket>,
        state_object: Box<StateObjectRecord>,
        ledger_entry: Box<IntentLedgerEntry>,
        role: Box<RoleContract>,
    },
    PacketCommitted {
        packet: Box<IntentPacket>,
        state_object: Box<StateObjectRecord>,
        ledger_entry: Box<IntentLedgerEntry>,
        role: Box<RoleContract>,
    },
    PacketEscalated {
        packet: Box<IntentPacket>,
        state_object: Box<StateObjectRecord>,
        ledger_entry: Box<IntentLedgerEntry>,
        role: Box<RoleContract>,
    },
    PacketRejected {
        packet: Box<IntentPacket>,
        state_object: Box<StateObjectRecord>,
        ledger_entry: Box<IntentLedgerEntry>,
        role: Box<RoleContract>,
    },
    StateResolved {
        packet: Box<IntentPacket>,
        state_object: Box<StateObjectRecord>,
        ledger_entry: Box<IntentLedgerEntry>,
        role: Box<RoleContract>,
    },
    QuorumProgress {
        state_uri: String,
        role_uri: String,
        quorum_required: u32,
        approvals_collected: usize,
        approved_by_dids: Vec<String>,
        latest_signer_did: String,
    },
    RoleUpdated {
        role: Box<RoleContract>,
    },
}

/// Async broadcast event bus backed by `tokio::sync::broadcast`.
#[derive(Debug, Clone)]
pub struct DaemonEventBus {
    tx: broadcast::Sender<DaemonEvent>,
}

impl Default for DaemonEventBus {
    fn default() -> Self {
        Self::new(256)
    }
}

impl DaemonEventBus {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Publishes an event to all active subscribers (no-op if none are listening).
    pub fn emit(&self, event: DaemonEvent) {
        let _ = self.tx.send(event);
    }

    /// Subscribes to future daemon events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<DaemonEvent> {
        self.tx.subscribe()
    }
}
