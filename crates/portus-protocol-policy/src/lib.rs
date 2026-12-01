//! Deterministic 7-rule Portus policy gatekeeper and simulator.

pub mod a2h;
pub mod evaluator;
pub mod matchers;
pub mod simulator;

pub use a2h::{clamp_headline, format_usd, synthesize_escalation_card};
pub use evaluator::{
    CapabilityNarrowBounds, DEFAULT_MAX_AUTONOMOUS_HOPS, PolicyEvaluationContext,
    PolicyEvaluationResult, evaluate_packet_against_role_policy, is_external_counterparty_for_role,
};
pub use matchers::{match_namespace_pattern, match_single_namespace_pattern};
pub use portus_protocol_core::PROTOCOL_VERSION;
pub use simulator::{
    PolicyDecision, PolicySimulationChange, PolicySimulationEntry, PolicySimulationResult,
    simulate_policy_against_ledger,
};

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn policy_uses_core_protocol_version() {
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }
}
