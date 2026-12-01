//! Read-only policy simulator (`portus policy simulate`).

use portus_protocol_core::contracts::{IntentPacket, RoleContract, RolePolicy};
use serde::{Deserialize, Serialize};

use crate::evaluator::{PolicyEvaluationContext, evaluate_packet_against_role_policy};

/// Binary autonomous-vs-escalated policy decision outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PolicyDecision {
    Commit,
    Escalate,
}

/// Minimal ledger entry projection consumed by the read-only policy simulator.
#[derive(Debug, Clone)]
pub struct PolicySimulationEntry {
    pub packet: IntentPacket,
    pub prior_within_role_policy: bool,
}

/// Single packet whose decision changed under the candidate `RolePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySimulationChange {
    pub packet_id: String,
    pub state_uri: String,
    pub state_version: u64,
    pub before: PolicyDecision,
    pub after: PolicyDecision,
    pub breach_reasons: Vec<String>,
}

/// Aggregate result of replaying recorded ledger packets against a candidate `RolePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySimulationResult {
    pub role_uri: String,
    pub total_packets: usize,
    pub unchanged: usize,
    pub changed: usize,
    pub commit_to_escalate: usize,
    pub escalate_to_commit: usize,
    pub changes: Vec<PolicySimulationChange>,
}

/// Replays recorded ledger packets through `candidate_policy` without mutating any state.
#[must_use]
pub fn simulate_policy_against_ledger(
    role: &RoleContract,
    candidate_policy: RolePolicy,
    entries: &[PolicySimulationEntry],
) -> PolicySimulationResult {
    let mut candidate_role = role.clone();
    candidate_role.policy = candidate_policy;

    let mut changes = Vec::new();
    let mut unchanged = 0_usize;
    let ctx = PolicyEvaluationContext::default();

    for entry in entries {
        let before = if entry.prior_within_role_policy {
            PolicyDecision::Commit
        } else {
            PolicyDecision::Escalate
        };
        let eval = evaluate_packet_against_role_policy(&entry.packet, &candidate_role, &ctx);
        let after = if eval.within_bounds {
            PolicyDecision::Commit
        } else {
            PolicyDecision::Escalate
        };
        if before == after {
            unchanged += 1;
            continue;
        }
        changes.push(PolicySimulationChange {
            packet_id: entry.packet.packet_id.clone(),
            state_uri: entry.packet.state_context.state_uri.clone(),
            state_version: entry.packet.state_context.state_version,
            before,
            after,
            breach_reasons: eval.breach_reasons,
        });
    }

    let commit_to_escalate = changes
        .iter()
        .filter(|c| c.before == PolicyDecision::Commit && c.after == PolicyDecision::Escalate)
        .count();
    let escalate_to_commit = changes
        .iter()
        .filter(|c| c.before == PolicyDecision::Escalate && c.after == PolicyDecision::Commit)
        .count();

    PolicySimulationResult {
        role_uri: role.role_uri.clone(),
        total_packets: changes.len() + unchanged,
        unchanged,
        changed: changes.len(),
        commit_to_escalate,
        escalate_to_commit,
        changes,
    }
}
