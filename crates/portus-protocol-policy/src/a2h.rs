//! Deterministic A2H decision card synthesizer (zero LLM involvement).

use portus_protocol_core::contracts::{
    A2HDecisionControl, A2HPresentationSpec, A2HUrgency, IntentPacket, IntentVerb,
    ResolvesToIntent, RoleContract, SCHEMA_DELIVERABLE_HANDOFF, SCHEMA_FINANCIAL_COMMITMENT,
    SCHEMA_SCHEDULE_SLOT, SCHEMA_TASK_NEGOTIATION,
};
use serde_json::{Map, Number, Value};

/// Formats a USD amount matching `en-US` integer grouping (`$1,450`) or 2-decimal float (`$14.50`).
#[must_use]
pub fn format_usd(amount: f64) -> String {
    if amount.fract() == 0.0 && amount.is_finite() {
        let negative = amount.is_sign_negative() && amount != 0.0;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let abs_int = amount.abs().round() as u64;
        let digits = abs_int.to_string();
        let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
        for (idx, ch) in digits.chars().rev().enumerate() {
            if idx > 0 && idx % 3 == 0 {
                grouped.push(',');
            }
            grouped.push(ch);
        }
        let formatted: String = grouped.chars().rev().collect();
        if negative {
            format!("$-{formatted}")
        } else {
            format!("${formatted}")
        }
    } else {
        format!("${amount:.2}")
    }
}

/// Normalizes whitespace and clamps an A2H headline to at most 160 characters.
#[must_use]
pub fn clamp_headline(text: &str) -> String {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.chars().count() <= 160 {
        return normalized;
    }
    let truncated: String = normalized.chars().take(157).collect();
    format!("{truncated}...")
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

fn classify_urgency(
    packet: &IntentPacket,
    role: &RoleContract,
    breach_reasons: &[String],
) -> A2HUrgency {
    if packet
        .a2h_presentation
        .as_ref()
        .is_some_and(|p| p.urgency == A2HUrgency::CriticalInterrupt)
    {
        return A2HUrgency::CriticalInterrupt;
    }

    let reason_text = breach_reasons.join(" ").to_ascii_lowercase();
    if reason_text.contains("hop count")
        || reason_text.contains("unauthorized namespace")
        || reason_text.contains("not permitted by role")
    {
        return A2HUrgency::CriticalInterrupt;
    }

    if packet.payload.schema_uri == SCHEMA_FINANCIAL_COMMITMENT {
        let amount = packet
            .payload
            .data
            .get("amount_usd_equivalent")
            .and_then(Value::as_f64);
        let limit = role.policy.max_autonomous_spend_usd.unwrap_or(0.0);
        if let Some(amt) = amount
            && limit > 0.0
            && amt >= limit * 2.0
        {
            return A2HUrgency::CriticalInterrupt;
        }
    }

    if packet.payload.schema_uri == SCHEMA_TASK_NEGOTIATION {
        let cost = packet
            .payload
            .data
            .get("estimated_cost_usd")
            .and_then(Value::as_f64);
        let limit = role.policy.max_autonomous_spend_usd.unwrap_or(0.0);
        if let Some(c) = cost
            && limit > 0.0
            && c >= limit * 2.0
        {
            return A2HUrgency::CriticalInterrupt;
        }
    }

    if packet.intent == IntentVerb::Escalate
        && packet
            .a2h_presentation
            .as_ref()
            .is_some_and(|p| p.urgency == A2HUrgency::AmbientDigest)
    {
        return A2HUrgency::AmbientDigest;
    }

    A2HUrgency::NextBreak
}

#[allow(clippy::too_many_lines)]
fn schema_headline(
    packet: &IntentPacket,
    role: &RoleContract,
    breach_reasons: &[String],
) -> String {
    let primary_reason = breach_reasons
        .first()
        .cloned()
        .unwrap_or_else(|| format!("Action requires human approval for {}.", role.role_uri));

    match packet.payload.schema_uri.as_str() {
        SCHEMA_FINANCIAL_COMMITMENT => {
            let amount = packet
                .payload
                .data
                .get("amount_usd_equivalent")
                .and_then(Value::as_f64);
            let vendor = packet
                .payload
                .data
                .get("vendor_or_counterparty")
                .and_then(Value::as_str)
                .unwrap_or("Counterparty");
            let limit = role.policy.max_autonomous_spend_usd.unwrap_or(0.0);
            if let Some(amt) = amount {
                if amt > limit {
                    return clamp_headline(&format!(
                        "{vendor} commitment ({}) exceeds {} autonomous limit ({}) by {}.",
                        format_usd(amt),
                        role.role_uri,
                        format_usd(limit),
                        format_usd(amt - limit)
                    ));
                }
                return clamp_headline(&format!(
                    "{vendor} commitment ({}): {primary_reason}",
                    format_usd(amt)
                ));
            }
            clamp_headline(&primary_reason)
        }
        SCHEMA_SCHEDULE_SLOT => {
            let title = packet
                .payload
                .data
                .get("event_title")
                .and_then(Value::as_str)
                .unwrap_or("Schedule Slot");
            let shift = packet
                .payload
                .data
                .get("shift_from_previous_minutes")
                .and_then(Value::as_f64);
            let limit = role.policy.max_schedule_shift_minutes.unwrap_or(0.0);
            if let Some(sh) = shift
                && sh.abs() > limit
            {
                return clamp_headline(&format!(
                    "\"{title}\" shifts schedule by {}m (role tolerance: {}m).",
                    format_number_compact(sh.abs()),
                    format_number_compact(limit)
                ));
            }
            clamp_headline(&format!("\"{title}\": {primary_reason}"))
        }
        SCHEMA_DELIVERABLE_HANDOFF => {
            let title = packet
                .payload
                .data
                .get("title")
                .and_then(Value::as_str)
                .or_else(|| {
                    packet
                        .payload
                        .data
                        .get("milestone_id")
                        .and_then(Value::as_str)
                })
                .unwrap_or("Deliverable");
            clamp_headline(&format!("Deliverable \"{title}\": {primary_reason}"))
        }
        SCHEMA_TASK_NEGOTIATION => {
            let title = packet
                .payload
                .data
                .get("task_title")
                .and_then(Value::as_str)
                .or_else(|| packet.payload.data.get("title").and_then(Value::as_str))
                .or_else(|| packet.payload.data.get("task_id").and_then(Value::as_str))
                .unwrap_or("Task");
            let cost = packet
                .payload
                .data
                .get("estimated_cost_usd")
                .and_then(Value::as_f64);
            let limit = role.policy.max_autonomous_spend_usd.unwrap_or(0.0);
            if let Some(c) = cost {
                if c > limit {
                    return clamp_headline(&format!(
                        "Task \"{title}\" ({}) exceeds {} autonomous limit ({}) by {}.",
                        format_usd(c),
                        role.role_uri,
                        format_usd(limit),
                        format_usd(c - limit)
                    ));
                }
                return clamp_headline(&format!(
                    "Task \"{title}\" ({}): {primary_reason}",
                    format_usd(c)
                ));
            }
            clamp_headline(&format!("Task \"{title}\": {primary_reason}"))
        }
        _ => clamp_headline(&primary_reason),
    }
}

#[allow(clippy::too_many_lines)]
fn schema_decision_controls(
    packet: &IntentPacket,
    role: &RoleContract,
) -> Vec<A2HDecisionControl> {
    match packet.payload.schema_uri.as_str() {
        SCHEMA_FINANCIAL_COMMITMENT => {
            let amount = packet
                .payload
                .data
                .get("amount_usd_equivalent")
                .and_then(Value::as_f64);
            let limit = role.policy.max_autonomous_spend_usd;
            let mut controls = vec![A2HDecisionControl {
                action_id: "APPROVE_ONCE".to_owned(),
                label: amount.map_or_else(
                    || "Approve Override".to_owned(),
                    |a| format!("Approve {} Override", format_usd(a)),
                ),
                resolves_to_intent: ResolvesToIntent::Commit,
                preset_payload_override: None,
            }];
            if let (Some(lim), Some(amt)) = (limit, amount)
                && lim > 0.0
                && amt > lim
            {
                let mut preset = Map::new();
                if let Some(num) = Number::from_f64(lim) {
                    preset.insert("amount_usd_equivalent".to_owned(), Value::Number(num));
                }
                #[allow(clippy::cast_possible_truncation)]
                let rounded = lim.round() as i64;
                controls.push(A2HDecisionControl {
                    action_id: format!("COUNTER_{rounded}"),
                    label: format!("Counter at {} Cap", format_usd(lim)),
                    resolves_to_intent: ResolvesToIntent::Propose,
                    preset_payload_override: Some(preset),
                });
            }
            controls.push(A2HDecisionControl {
                action_id: "REJECT_PROPOSAL".to_owned(),
                label: "Reject Commitment".to_owned(),
                resolves_to_intent: ResolvesToIntent::Reject,
                preset_payload_override: None,
            });
            controls
        }
        SCHEMA_SCHEDULE_SLOT => {
            let shift = packet
                .payload
                .data
                .get("shift_from_previous_minutes")
                .and_then(Value::as_f64);
            let max_shift = role.policy.max_schedule_shift_minutes;
            let mut controls = vec![A2HDecisionControl {
                action_id: "APPROVE_ONCE".to_owned(),
                label: shift.map_or_else(
                    || "Approve Schedule Slot".to_owned(),
                    |s| format!("Approve {}m Shift", format_number_compact(s.abs())),
                ),
                resolves_to_intent: ResolvesToIntent::Commit,
                preset_payload_override: None,
            }];
            if let (Some(max_s), Some(sh)) = (max_shift, shift)
                && max_s > 0.0
                && sh.abs() > max_s
            {
                let clamped = if sh < 0.0 { -max_s } else { max_s };
                let mut preset = Map::new();
                if let Some(num) = Number::from_f64(clamped) {
                    preset.insert("shift_from_previous_minutes".to_owned(), Value::Number(num));
                }
                controls.push(A2HDecisionControl {
                    action_id: format!("COUNTER_SHIFT_{}M", format_number_compact(max_s)),
                    label: format!("Counter within {}m Shift", format_number_compact(max_s)),
                    resolves_to_intent: ResolvesToIntent::Propose,
                    preset_payload_override: Some(preset),
                });
            }
            controls.push(A2HDecisionControl {
                action_id: "REJECT_PROPOSAL".to_owned(),
                label: "Reject Slot".to_owned(),
                resolves_to_intent: ResolvesToIntent::Reject,
                preset_payload_override: None,
            });
            controls
        }
        SCHEMA_DELIVERABLE_HANDOFF => {
            let mut preset = Map::new();
            preset.insert(
                "acceptance_status".to_owned(),
                Value::String("REVISION_REQUESTED".to_owned()),
            );
            if let Some(max_spend) = role.policy.max_autonomous_spend_usd
                && let Some(num) = Number::from_f64(max_spend)
            {
                preset.insert("scope_delta_usd".to_owned(), Value::Number(num));
            }
            if let Some(max_shift) = role.policy.max_schedule_shift_minutes
                && let Some(num) = Number::from_f64(max_shift)
            {
                preset.insert("deadline_delta_minutes".to_owned(), Value::Number(num));
            }
            vec![
                A2HDecisionControl {
                    action_id: "APPROVE_ONCE".to_owned(),
                    label: "Approve Deliverable Override".to_owned(),
                    resolves_to_intent: ResolvesToIntent::Commit,
                    preset_payload_override: None,
                },
                A2HDecisionControl {
                    action_id: "COUNTER_WITHIN_POLICY".to_owned(),
                    label: "Request Revision within Policy Bounds".to_owned(),
                    resolves_to_intent: ResolvesToIntent::Propose,
                    preset_payload_override: Some(preset),
                },
                A2HDecisionControl {
                    action_id: "REJECT_PROPOSAL".to_owned(),
                    label: "Reject Deliverable".to_owned(),
                    resolves_to_intent: ResolvesToIntent::Reject,
                    preset_payload_override: None,
                },
            ]
        }
        SCHEMA_TASK_NEGOTIATION => {
            let cost = packet
                .payload
                .data
                .get("estimated_cost_usd")
                .and_then(Value::as_f64);
            let limit = role.policy.max_autonomous_spend_usd;
            let mut controls = vec![A2HDecisionControl {
                action_id: "APPROVE_ONCE".to_owned(),
                label: cost.map_or_else(
                    || "Approve Task Override".to_owned(),
                    |c| format!("Approve {} Task", format_usd(c)),
                ),
                resolves_to_intent: ResolvesToIntent::Commit,
                preset_payload_override: None,
            }];
            if let (Some(lim), Some(c)) = (limit, cost)
                && lim > 0.0
                && c > lim
            {
                let mut preset = Map::new();
                if let Some(num) = Number::from_f64(lim) {
                    preset.insert("estimated_cost_usd".to_owned(), Value::Number(num));
                }
                #[allow(clippy::cast_possible_truncation)]
                let rounded = lim.round() as i64;
                controls.push(A2HDecisionControl {
                    action_id: format!("COUNTER_{rounded}"),
                    label: format!("Counter at {} Budget Cap", format_usd(lim)),
                    resolves_to_intent: ResolvesToIntent::Propose,
                    preset_payload_override: Some(preset),
                });
            }
            controls.push(A2HDecisionControl {
                action_id: "REJECT_PROPOSAL".to_owned(),
                label: "Reject Task".to_owned(),
                resolves_to_intent: ResolvesToIntent::Reject,
                preset_payload_override: None,
            });
            controls
        }
        _ => vec![
            A2HDecisionControl {
                action_id: "APPROVE_ONCE".to_owned(),
                label: "Approve Override".to_owned(),
                resolves_to_intent: ResolvesToIntent::Commit,
                preset_payload_override: None,
            },
            A2HDecisionControl {
                action_id: "REJECT_PROPOSAL".to_owned(),
                label: "Reject Proposal".to_owned(),
                resolves_to_intent: ResolvesToIntent::Reject,
                preset_payload_override: None,
            },
        ],
    }
}

/// Synthesizes a deterministic `A2HPresentationSpec` card from policy breaches.
/// Sender-supplied `a2h_presentation` controls are never trusted (`PORTUS-SEC-006`).
#[must_use]
pub fn synthesize_escalation_card(
    packet: &IntentPacket,
    role: &RoleContract,
    breach_reasons: &[String],
) -> A2HPresentationSpec {
    A2HPresentationSpec {
        urgency: classify_urgency(packet, role, breach_reasons),
        headline: schema_headline(packet, role, breach_reasons),
        decision_controls: Some(schema_decision_controls(packet, role)),
    }
}
