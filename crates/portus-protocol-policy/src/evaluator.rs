//! Deterministic 7-rule Portus policy gatekeeper (zero LLM involvement).

use portus_protocol_core::cel::{build_cel_activation_context, evaluate_cel_expression};
use portus_protocol_core::contracts::{
    A2HPresentationSpec, IntentPacket, IntentVerb, RoleContract, SCHEMA_DELIVERABLE_HANDOFF,
    SCHEMA_FINANCIAL_COMMITMENT, SCHEMA_SCHEDULE_SLOT, SCHEMA_TASK_NEGOTIATION, TrustProofType,
};
use portus_protocol_core::validation::{extract_org_from_role_uri, extract_org_from_state_uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::a2h::synthesize_escalation_card;
use crate::matchers::match_namespace_pattern;

/// Default autonomous hop-count circuit breaker limit when not overridden by `RolePolicy`.
pub const DEFAULT_MAX_AUTONOMOUS_HOPS: u32 = 6;

/// Narrow quantitative bounds extracted from a verified UCAN capability attenuation (`nb`).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityNarrowBounds {
    #[serde(default)]
    pub max_amount_usd: Option<f64>,
    #[serde(default)]
    pub max_shift_minutes: Option<f64>,
}

/// Contextual options passed by the daemon or conformance runner into policy evaluation.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyEvaluationContext {
    #[serde(rename = "isExternalCounterparty", default)]
    pub is_external_counterparty: Option<bool>,
    #[serde(rename = "capabilityNarrowBounds", default)]
    pub capability_narrow_bounds: Option<CapabilityNarrowBounds>,
    #[serde(rename = "verifiedResolutionHumanDid", default)]
    pub verified_resolution_human_did: Option<String>,
}

/// Outcome of evaluating an `IntentPacket` against a `RoleContract`.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyEvaluationResult {
    pub within_bounds: bool,
    pub enforced_intent: IntentVerb,
    pub breach_reasons: Vec<String>,
    pub a2h_presentation: Option<A2HPresentationSpec>,
    pub enforced_packet: IntentPacket,
}

/// Determines whether `packet` involves an external counterparty relative to `role`.
#[must_use]
pub fn is_external_counterparty_for_role(
    packet: &IntentPacket,
    role: &RoleContract,
    context: &PolicyEvaluationContext,
) -> bool {
    if let Some(explicit) = context.is_external_counterparty {
        return explicit;
    }
    if let Some(tp) = &packet.gatekeeper.trust_proof
        && matches!(
            tp.proof_type,
            TrustProofType::KnownPeer | TrustProofType::IntroToken | TrustProofType::LegacyBridge
        )
    {
        return true;
    }
    if let Some(sender_org) = extract_org_from_role_uri(&packet.sender.on_behalf_of_role)
        && sender_org != role.org_namespace
    {
        return true;
    }
    if let Some(target_role) = &packet.target.role_uri
        && let Some(target_org) = extract_org_from_role_uri(target_role)
        && target_org != role.org_namespace
    {
        return true;
    }
    if let Some(state_org) = extract_org_from_state_uri(&packet.state_context.state_uri)
        && state_org != role.org_namespace
    {
        return true;
    }
    false
}

fn format_number_compact(n: f64) -> String {
    if n.fract() == 0.0 && n.is_finite() {
        #[allow(clippy::cast_possible_truncation)]
        let i = n as i64;
        i.to_string()
    } else {
        n.to_string()
    }
}

fn evaluate_quantitative_breaches(
    packet: &IntentPacket,
    role: &RoleContract,
    bounds: &CapabilityNarrowBounds,
) -> Vec<String> {
    let mut breaches = Vec::new();
    let role_spend = role
        .policy
        .max_autonomous_spend_usd
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let effective_spend = bounds.max_amount_usd.map_or(role_spend, |b| {
        if b.is_finite() && b >= 0.0 {
            role_spend.min(b)
        } else {
            0.0
        }
    });

    let role_shift = role
        .policy
        .max_schedule_shift_minutes
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let effective_shift = bounds.max_shift_minutes.map_or(role_shift, |b| {
        if b.is_finite() && b >= 0.0 {
            role_shift.min(b)
        } else {
            0.0
        }
    });

    match packet.payload.schema_uri.as_str() {
        SCHEMA_FINANCIAL_COMMITMENT => {
            if let Some(amount) = packet
                .payload
                .data
                .get("amount_usd_equivalent")
                .and_then(Value::as_f64)
                && (!amount.is_finite() || amount < 0.0 || amount > effective_spend)
            {
                breaches.push(format!(
                    "Financial commitment (${amount:.2}) exceeds autonomous spend limit (${effective_spend:.2})."
                ));
            }
        }
        SCHEMA_SCHEDULE_SLOT => {
            if let Some(shift) = packet
                .payload
                .data
                .get("shift_from_previous_minutes")
                .and_then(Value::as_f64)
                && (!shift.is_finite() || shift.abs() > effective_shift)
            {
                breaches.push(format!(
                    "Schedule shift ({} minutes) exceeds autonomous shift tolerance ({} minutes).",
                    format_number_compact(shift.abs()),
                    format_number_compact(effective_shift)
                ));
            }
        }
        SCHEMA_DELIVERABLE_HANDOFF => {
            if let Some(scope_delta) = packet
                .payload
                .data
                .get("scope_delta_usd")
                .and_then(Value::as_f64)
                && (!scope_delta.is_finite() || scope_delta < 0.0 || scope_delta.abs() > effective_spend)
            {
                breaches.push(format!(
                    "Deliverable scope delta (${scope_delta:.2}) exceeds autonomous spend limit (${effective_spend:.2})."
                ));
            }
            if let Some(deadline_delta) = packet
                .payload
                .data
                .get("deadline_delta_minutes")
                .and_then(Value::as_f64)
                && (!deadline_delta.is_finite() || deadline_delta.abs() > effective_shift)
            {
                breaches.push(format!(
                    "Deliverable deadline shift ({} minutes) exceeds autonomous shift tolerance ({} minutes).",
                    format_number_compact(deadline_delta.abs()),
                    format_number_compact(effective_shift)
                ));
            }
        }
        SCHEMA_TASK_NEGOTIATION => {
            if let Some(cost) = packet
                .payload
                .data
                .get("estimated_cost_usd")
                .and_then(Value::as_f64)
                && (!cost.is_finite() || cost < 0.0 || cost > effective_spend)
            {
                breaches.push(format!(
                    "Task estimated cost (${cost:.2}) exceeds autonomous spend limit (${effective_spend:.2})."
                ));
            }
        }
        _ => {}
    }
    breaches
}

/// Evaluates an `IntentPacket` deterministically against a `RoleContract` using the ordered
/// 7-rule gatekeeper:
/// 1. Human `RESOLVE` bypass / explicit `ESCALATE`
/// 2. Hop-count circuit breaker
/// 3. Namespace glob authorization
/// 4. Allowed intent verb check
/// 5. External commit guardrail
/// 6. Quantitative schema thresholds intersected with UCAN `nb` narrow bounds
/// 7. Deterministic CEL evaluation (`custom_cel_expression`)
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn evaluate_packet_against_role_policy(
    packet: &IntentPacket,
    role: &RoleContract,
    context: &PolicyEvaluationContext,
) -> PolicyEvaluationResult {
    let mut breaches: Vec<String> = Vec::new();

    // Rule 1 (order 10): Human RESOLVE bypass & explicit ESCALATE
    if packet.intent == IntentVerb::Resolve {
        let sender_is_human = role
            .escalation_human_dids
            .iter()
            .any(|d| d == &packet.sender.actor_did);
        let verified_human = context
            .verified_resolution_human_did
            .as_ref()
            .is_some_and(|did| role.escalation_human_dids.iter().any(|d| d == did));

        if sender_is_human || verified_human {
            let mut enforced = packet.clone();
            enforced.gatekeeper.within_role_policy = true;
            enforced.gatekeeper.breach_reasons = None;
            return PolicyEvaluationResult {
                within_bounds: true,
                enforced_intent: IntentVerb::Resolve,
                breach_reasons: Vec::new(),
                a2h_presentation: packet.a2h_presentation.clone(),
                enforced_packet: enforced,
            };
        }

        breaches.push(format!(
            "Actor ({}) is not an authorized escalation human for {}.",
            packet.sender.actor_did, role.role_uri
        ));
        return build_escalate_result(packet, role, breaches);
    }

    if packet.intent == IntentVerb::Escalate {
        let reasons = packet
            .gatekeeper
            .breach_reasons
            .as_ref()
            .filter(|r| !r.is_empty())
            .cloned()
            .unwrap_or_else(|| vec!["Explicit escalation requested by agent.".to_owned()]);
        return build_escalate_result(packet, role, reasons);
    }

    // Rule 2 (order 20): Hop-count circuit breaker
    let max_hops = role
        .policy
        .max_autonomous_hops
        .unwrap_or(DEFAULT_MAX_AUTONOMOUS_HOPS);
    if packet.state_context.hop_count > max_hops {
        breaches.push(format!(
            "Negotiation exceeded max autonomous hop count ({} > {max_hops}).",
            packet.state_context.hop_count
        ));
    }

    // Rule 3 (order 30): Namespace glob authorization
    if !match_namespace_pattern(
        &packet.state_context.state_uri,
        &role.policy.allowed_namespaces,
    ) {
        breaches.push(format!(
            "Unauthorized namespace: state '{}' is outside allowed namespaces for {}.",
            packet.state_context.state_uri, role.role_uri
        ));
    }

    // Rule 4 (order 40): Allowed intent verb check
    if !role.policy.allowed_intents.contains(&packet.intent) {
        breaches.push(format!(
            "Intent verb '{}' is not permitted by role policy for {}.",
            packet.intent, role.role_uri
        ));
    }

    // Rule 5 (order 50): External commit guardrail
    if packet.intent == IntentVerb::Commit
        && role.policy.require_human_on_external_commit
        && is_external_counterparty_for_role(packet, role, context)
    {
        breaches.push(format!(
            "External counterparty COMMIT requires human approval under {} policy.",
            role.role_uri
        ));
    }

    // Rule 6 (order 60): Quantitative schema thresholds intersected with UCAN `nb` bounds
    if matches!(packet.intent, IntentVerb::Propose | IntentVerb::Commit) {
        let bounds = context
            .capability_narrow_bounds
            .clone()
            .unwrap_or_default();
        breaches.extend(evaluate_quantitative_breaches(packet, role, &bounds));
    }

    // Rule 7 (order 70): Deterministic CEL evaluation
    if matches!(packet.intent, IntentVerb::Propose | IntentVerb::Commit)
        && let Some(expr) = role
            .policy
            .custom_cel_expression
            .as_deref()
            .filter(|e| !e.trim().is_empty())
    {
        let outcome = match build_cel_activation_context(packet, role) {
            Ok(ctx) => evaluate_cel_expression(expr, &ctx),
            Err(err) => portus_protocol_core::cel::CelEvaluationResult {
                passed: false,
                result_value: None,
                error: Some(err.to_string()),
            },
        };
        if !outcome.passed {
            let detail = outcome
                .error
                .map_or_else(String::new, |e| format!(" ({e})"));
            breaches.push(format!("Custom CEL policy violation [{expr}]{detail}."));
        }
    }

    if breaches.is_empty() {
        let mut enforced = packet.clone();
        enforced.gatekeeper.within_role_policy = true;
        enforced.gatekeeper.breach_reasons = None;
        PolicyEvaluationResult {
            within_bounds: true,
            enforced_intent: packet.intent,
            breach_reasons: Vec::new(),
            a2h_presentation: packet.a2h_presentation.clone(),
            enforced_packet: enforced,
        }
    } else {
        build_escalate_result(packet, role, breaches)
    }
}

fn build_escalate_result(
    packet: &IntentPacket,
    role: &RoleContract,
    breaches: Vec<String>,
) -> PolicyEvaluationResult {
    let a2h = synthesize_escalation_card(packet, role, &breaches);
    let mut enforced = packet.clone();
    enforced.intent = IntentVerb::Escalate;
    enforced.resolves_to_intent = None;
    enforced.gatekeeper.within_role_policy = false;
    enforced.gatekeeper.breach_reasons = Some(breaches.clone());
    enforced.a2h_presentation = Some(a2h.clone());

    PolicyEvaluationResult {
        within_bounds: false,
        enforced_intent: IntentVerb::Escalate,
        breach_reasons: breaches,
        a2h_presentation: Some(a2h),
        enforced_packet: enforced,
    }
}
