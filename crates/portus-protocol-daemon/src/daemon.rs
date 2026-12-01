//! `StateDaemon` composition root: 7-stage packet pipeline, escalation/quorum service,
//! bearer capability verification, and signed admin audit.

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use portus_protocol_core::canonical::canonicalize_json;
use portus_protocol_core::capability::{
    CapabilityVerificationOptions, CapabilityVerificationResult, verify_capability_token_chain,
    verify_capability_token_detailed,
};
pub use portus_protocol_core::contracts::{DeckQuorumStatus, DeckTtlStatus, HydratedDeckCard};
use portus_protocol_core::contracts::{
    A2HUrgency, ActorNode, ActorType, AdminAction, AdminActionKind, GatekeeperMetadata,
    IntentPacket, IntentVerb, PacketPayload, PacketSender, PacketTarget, PatchOperation,
    PeerTrustStatus, ResolutionEnvelope, ResolvesToIntent, RoleContract, StateContext, TrustProof,
    TrustProofType,
};
use portus_protocol_core::did::{did_to_public_key, key_matches_did, public_key_hex_to_did};
use portus_protocol_core::signer::{
    sign_intent_packet, sign_role_contract, verify_admin_action_value, verify_canonical_payload,
    verify_intent_packet_value, verify_resolution_envelope_value, verify_role_contract_value,
};
use portus_protocol_core::validation::{
    is_valid_did, is_valid_org_uri, is_valid_peer_endpoint_url, parse_duration_to_seconds,
    validate_intent_packet_value,
};
use portus_protocol_policy::{
    CapabilityNarrowBounds, PolicyEvaluationContext, PolicyEvaluationResult,
    evaluate_packet_against_role_policy,
};
use portus_protocol_storage::{
    ActorRepository, AdminAuditRecord, AdminAuditRepository, DatabaseManager, IdentityRepository,
    IntentLedgerEntry, KeyHistoryRecord, KeyKind, PeerTrustRecord, PeerTrustRepository,
    QuorumApprovalRecord, RoleRepository, StateLedgerRepository, StateObjectRecord,
    StateObjectStatus,
};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::errors::DaemonError;
use crate::events::{DaemonEvent, DaemonEventBus};

const MAX_ENVELOPE_AGE_SECONDS: i64 = 300;
const MAX_ADMIN_ACTION_AGE_SECONDS: i64 = 300;

/// Configuration options for constructing a `StateDaemon`.
#[derive(Clone)]
pub struct StateDaemonOptions {
    pub enforce_signatures: bool,
    pub org_root_public_key: Option<String>,
    pub org_root_private_key: Option<SigningKey>,
    pub trusted_bridge_dids: HashSet<String>,
    pub trusted_peer_dids: HashSet<String>,
    pub packet_timestamp_window_seconds: i64,
    /// Optional grace window (in seconds) after a key's `valid_to` during which in-flight
    /// packets signed before `valid_to` are still accepted in live `process_packet()`.
    /// Defaults to `0` (fail-closed: rotated-out keys are immediately rejected).
    pub rotated_key_grace_seconds: u64,
    pub event_bus: Option<DaemonEventBus>,
}

impl Default for StateDaemonOptions {
    fn default() -> Self {
        Self {
            enforce_signatures: true,
            org_root_public_key: None,
            org_root_private_key: None,
            trusted_bridge_dids: HashSet::new(),
            trusted_peer_dids: HashSet::new(),
            packet_timestamp_window_seconds: 0,
            rotated_key_grace_seconds: 0,
            event_bus: None,
        }
    }
}

impl std::fmt::Debug for StateDaemonOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateDaemonOptions")
            .field("enforce_signatures", &self.enforce_signatures)
            .field("org_root_public_key", &self.org_root_public_key)
            .field("has_org_root_private_key", &self.org_root_private_key.is_some())
            .field("packet_timestamp_window_seconds", &self.packet_timestamp_window_seconds)
            .field("rotated_key_grace_seconds", &self.rotated_key_grace_seconds)
            .finish_non_exhaustive()
    }
}

/// Internal options passed when invoking the packet pipeline.
#[derive(Debug, Default, Clone)]
pub struct PacketProcessingOptions {
    pub target_status_override: Option<StateObjectStatus>,
    pub internal_quorum_resolution: bool,
    pub verified_resolution_human_did: Option<String>,
    pub now_iso: Option<String>,
    pub quorum_action: Option<portus_protocol_storage::QuorumTxAction>,
}

/// Result of processing a packet or resolving an escalation.
#[derive(Debug, Clone)]
pub struct ProcessPacketResult {
    pub accepted: bool,
    pub enforced_packet: IntentPacket,
    pub policy_result: PolicyEvaluationResult,
    pub state_object: StateObjectRecord,
    pub ledger_entry: IntentLedgerEntry,
    pub quorum_required: Option<u32>,
    pub approvals_collected: Option<usize>,
    pub approved_by_dids: Vec<String>,
    pub quorum_met: Option<bool>,
}

/// Parameters for resolving an escalated state via direct signing or zero-custody `ResolutionEnvelope`.
#[derive(Clone)]
pub struct ResolveEscalationParams {
    pub state_uri: String,
    pub human_did: String,
    pub human_private_key: Option<SigningKey>,
    pub resolution_envelope: Option<ResolutionEnvelope>,
    pub relayer_did: Option<String>,
    pub relayer_private_key: Option<SigningKey>,
    pub action_id: String,
    pub resolves_to_intent: Option<ResolvesToIntent>,
    pub payload_override: Option<Map<String, Value>>,
    pub patch_op: Option<PatchOperation>,
    pub now_iso: Option<String>,
}

impl std::fmt::Debug for ResolveEscalationParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolveEscalationParams")
            .field("state_uri", &self.state_uri)
            .field("human_did", &self.human_did)
            .field("action_id", &self.action_id)
            .field("resolves_to_intent", &self.resolves_to_intent)
            .finish_non_exhaustive()
    }
}

/// Result of verifying an HTTP/WebSocket `Authorization: Bearer <capability_token>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerCapabilityAuthResult {
    pub valid: bool,
    pub actor_did: Option<String>,
    pub role_uri: Option<String>,
    pub reason: Option<String>,
}

/// Query filters for `GET /v1/deck` and `StateDaemon::list_hydrated_deck`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeckFilter {
    pub human_did: Option<String>,
    pub intermediary_agent_did: Option<String>,
    pub role_uri: Option<String>,
    pub urgency: Option<A2HUrgency>,
}

/// Derived read-only health classification for a `RoleContract`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoleHealthStatus {
    Healthy,
    NeedsRotation,
    QuorumUnreachable,
}

/// Derived read-only role health summary reflecting active vs. deactivated/rotated actors.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoleHealth {
    pub status: RoleHealthStatus,
    pub primary_agent_active: bool,
    pub active_human_dids: Vec<String>,
    pub inactive_human_dids: Vec<String>,
}

/// Additive wire projection of `RoleContract` plus its derived `RoleHealth`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RoleWithHealth {
    #[serde(flatten)]
    pub role: RoleContract,
    pub health: RoleHealth,
}

/// Transactional Portus State Daemon composition root.
#[derive(Clone)]
pub struct StateDaemon {
    pub db: DatabaseManager,
    pub actors: ActorRepository,
    pub identity: IdentityRepository,
    pub roles: RoleRepository,
    pub ledger: StateLedgerRepository,
    pub peer_trust: PeerTrustRepository,
    pub admin_audit: AdminAuditRepository,
    pub schemas: portus_protocol_storage::SchemaRepository,
    pub events: DaemonEventBus,
    enforce_signatures: bool,
    org_root_public_key: Option<String>,
    org_root_did: Option<String>,
    org_root_private_key: Option<SigningKey>,
    trusted_bridge_dids: HashSet<String>,
    trusted_peer_dids: HashSet<String>,
    packet_timestamp_window_seconds: i64,
    rotated_key_grace_seconds: u64,
}

impl std::fmt::Debug for StateDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateDaemon")
            .field("enforce_signatures", &self.enforce_signatures)
            .field("org_root_did", &self.org_root_did)
            .finish_non_exhaustive()
    }
}

fn resolve_policy_ttl_seconds(policy: &portus_protocol_core::contracts::RolePolicy) -> Option<u64> {
    if let Some(ttl_str) = policy.escalation_ttl.as_deref()
        && let Ok(Some(secs)) = parse_duration_to_seconds(ttl_str)
    {
        return Some(secs);
    }
    policy.escalation_ttl_seconds.filter(|&s| s > 0)
}

fn parse_rfc3339_utc(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

impl StateDaemon {
    /// Constructs a new `StateDaemon` over `db`.
    #[must_use]
    pub fn new(db: DatabaseManager, options: StateDaemonOptions) -> Self {
        let mut trusted_bridge_dids = options.trusted_bridge_dids;
        let org_root_did = options.org_root_public_key.as_deref().and_then(|pk| {
            if pk.starts_with("did:key:") {
                Some(pk.to_owned())
            } else {
                public_key_hex_to_did(pk).ok()
            }
        });
        if let Some(ref did) = org_root_did {
            trusted_bridge_dids.insert(did.clone());
        }

        Self {
            actors: ActorRepository::new(db.clone()),
            identity: IdentityRepository::new(db.clone()),
            roles: RoleRepository::new(db.clone()),
            ledger: StateLedgerRepository::new(db.clone()),
            peer_trust: PeerTrustRepository::new(db.clone()),
            admin_audit: AdminAuditRepository::new(db.clone()),
            schemas: portus_protocol_storage::SchemaRepository::new(db.clone()),
            events: options.event_bus.unwrap_or_default(),
            db,
            enforce_signatures: options.enforce_signatures,
            org_root_public_key: options.org_root_public_key,
            org_root_did,
            org_root_private_key: options.org_root_private_key,
            trusted_bridge_dids,
            trusted_peer_dids: options.trusted_peer_dids,
            packet_timestamp_window_seconds: options.packet_timestamp_window_seconds,
            rotated_key_grace_seconds: options.rotated_key_grace_seconds,
        }
    }

    /// Returns the configured organization root DID, if any.
    #[must_use]
    pub fn org_root_did(&self) -> Option<&str> {
        self.org_root_did.as_deref()
    }

    /// Returns the configured organization root public key (hex or DID), if any.
    #[must_use]
    pub fn org_root_public_key(&self) -> Option<&str> {
        self.org_root_public_key.as_deref()
    }

    /// Returns the sorted list of trusted `LEGACY_BRIDGE` DIDs configured on this daemon.
    #[must_use]
    pub fn trusted_bridge_dids(&self) -> Vec<String> {
        let mut out: Vec<String> = self.trusted_bridge_dids.iter().cloned().collect();
        out.sort();
        out
    }

    /// Processes an `IntentPacket` through the 7-stage deterministic pipeline.
    ///
    /// # Errors
    /// Returns `DaemonError` mapped to a normative `PortusErrorCode`.
    pub fn process_packet(
        &self,
        packet: &IntentPacket,
        options: &PacketProcessingOptions,
    ) -> Result<ProcessPacketResult, DaemonError> {
        // Stage 1: Validate wire structure
        let packet_val = serde_json::to_value(packet)
            .map_err(|e| DaemonError::Validation(format!("Invalid IntentPacket: {e}")))?;
        let validation = validate_intent_packet_value(&packet_val);
        if !validation.valid {
            return Err(DaemonError::Validation(format!(
                "Invalid IntentPacket rejected by daemon: {}",
                validation.summary()
            )));
        }
        if let Some(custom_schema) = self.schemas.get_schema(&packet.payload.schema_uri)? {
            let data_val = Value::Object(packet.payload.data.clone());
            let schema_check = portus_protocol_core::json_schema::validate_against_json_schema(
                &data_val,
                &custom_schema.json_schema,
                "payload.data",
            );
            if !schema_check.valid {
                return Err(DaemonError::Validation(format!(
                    "Payload failed declarative schema '{}': {}",
                    packet.payload.schema_uri,
                    schema_check.summary()
                )));
            }
        }

        // Stage 2: Verify cryptographic signature
        if self.enforce_signatures {
            self.verify_sender_signature(packet, &packet_val, options.now_iso.as_deref())?;
        }

        // Stage 3: Resolve governing role (and block local mutation of mirrored states)
        if self
            .ledger
            .get_mirrored_state(&packet.state_context.state_uri)?
            .is_some()
        {
            return Err(DaemonError::Policy(format!(
                "State '{}' is a read-only mirrored state owned by a remote peer and cannot be mutated locally.",
                packet.state_context.state_uri
            )));
        }
        let existing_state = self
            .ledger
            .get_state_object(&packet.state_context.state_uri)?;
        let role = self.resolve_governing_role(packet, existing_state.as_ref())?;

        // Stage 4: Authenticate sender, trust proof, UCAN `prf` chain, and revocations
        let narrow_bounds = self.authenticate_sender(
            packet,
            &role,
            existing_state.as_ref().map(|s| s.status),
            options,
        )?;

        // Stage 5: Deterministic 7-rule policy gatekeeper
        let policy_ctx = PolicyEvaluationContext {
            is_external_counterparty: None,
            capability_narrow_bounds: narrow_bounds,
            verified_resolution_human_did: options.verified_resolution_human_did.clone(),
        };
        let policy_result = evaluate_packet_against_role_policy(packet, &role, &policy_ctx);
        if packet.intent == IntentVerb::Query && !policy_result.within_bounds {
            return Err(DaemonError::Query(format!(
                "QUERY rejected: {}",
                policy_result.breach_reasons.join("; ")
            )));
        }
        if packet.intent == IntentVerb::Reject && !policy_result.within_bounds {
            return Err(DaemonError::Policy(format!(
                "REJECT rejected: {}",
                policy_result.breach_reasons.join("; ")
            )));
        }
        let enforced_packet = policy_result.enforced_packet.clone();

        // Stage 6: Apply ACID state transition & replay check
        if self.ledger.has_packet_id(&enforced_packet.packet_id)? {
            return Err(DaemonError::Replay(format!(
                "Duplicate packet_id '{}' rejected.",
                enforced_packet.packet_id
            )));
        }
        let (state_object, ledger_entry) = self.ledger.apply_packet_transaction_with_quorum(
            &enforced_packet,
            packet,
            &role.role_uri,
            options.target_status_override,
            options.quorum_action.as_ref(),
        )?;

        // Stage 7: Emit typed broadcast events
        self.emit_packet_events(&enforced_packet, &state_object, &ledger_entry, &role);

        Ok(ProcessPacketResult {
            accepted: true,
            enforced_packet,
            policy_result,
            state_object,
            ledger_entry,
            quorum_required: None,
            approvals_collected: None,
            approved_by_dids: Vec::new(),
            quorum_met: None,
        })
    }

    fn verify_sender_signature(
        &self,
        packet: &IntentPacket,
        packet_val: &Value,
        now_iso: Option<&str>,
    ) -> Result<(), DaemonError> {
        let sender_actor = self.actors.get_actor_by_did(&packet.sender.actor_did)?;
        if let Some(ref actor) = sender_actor
            && !actor.active
        {
            return Err(DaemonError::Authentication(format!(
                "Sender actor '{}' is deactivated.",
                packet.sender.actor_did
            )));
        }

        if let Some(ref actor) = sender_actor
            && verify_intent_packet_value(packet_val, Some(&actor.public_key_ed25519))
        {
            return Ok(());
        }
        if sender_actor.is_none()
            && verify_intent_packet_value(packet_val, Some(&packet.sender.actor_did))
        {
            return Ok(());
        }

        // Fall back to historical keys in `key_history` valid at `packet.timestamp`,
        // enforcing `rotated_key_grace_seconds` (default 0 = rotated-out keys rejected immediately).
        let now_dt = now_iso.and_then(parse_rfc3339_utc).unwrap_or_else(Utc::now);
        #[allow(clippy::cast_possible_wrap)]
        let grace = Duration::seconds(self.rotated_key_grace_seconds as i64);
        if let Some(pkt_time) = parse_rfc3339_utc(&packet.timestamp) {
            for rec in self.identity.get_keys_for_did(&packet.sender.actor_did)? {
                let Some(valid_from) = parse_rfc3339_utc(&rec.valid_from) else {
                    continue;
                };
                let valid_to = rec.valid_to.as_deref().and_then(parse_rfc3339_utc);
                if pkt_time < valid_from || valid_to.is_some_and(|vt| pkt_time >= vt) {
                    continue;
                }
                if let Some(vt) = valid_to
                    && now_dt >= vt + grace
                {
                    continue;
                }
                if verify_intent_packet_value(packet_val, Some(&rec.public_key_hex)) {
                    return Ok(());
                }
            }
        }

        Err(DaemonError::Signature(format!(
            "Cryptographic signature verification failed for packet '{}' from '{}'.",
            packet.packet_id, packet.sender.actor_did
        )))
    }

    fn get_verified_role(&self, role_uri: &str) -> Result<RoleContract, DaemonError> {
        let role = self
            .roles
            .get_role_by_uri(role_uri)?
            .ok_or_else(|| DaemonError::RoleNotFound(format!("Role '{role_uri}' not found.")))?;
        if self.enforce_signatures
            && let Some(ref root_pk) = self.org_root_public_key
        {
            let role_val = serde_json::to_value(&role)
                .map_err(|e| DaemonError::Internal(e.to_string()))?;
            if !verify_role_contract_value(&role_val, root_pk) {
                return Err(DaemonError::Signature(format!(
                    "RoleContract '{role_uri}' failed organization root signature verification."
                )));
            }
        }
        Ok(role)
    }

    fn resolve_governing_role(
        &self,
        packet: &IntentPacket,
        existing_state: Option<&StateObjectRecord>,
    ) -> Result<RoleContract, DaemonError> {
        if let Some(st) = existing_state {
            return self.get_verified_role(&st.owner_role_uri);
        }
        if let Some(ref target_role) = packet.target.role_uri
            && let Some(role) = self.roles.get_role_by_uri(target_role)?
        {
            return self.get_verified_role(&role.role_uri);
        }
        self.get_verified_role(&packet.sender.on_behalf_of_role)
    }

    fn assert_not_revoked(
        &self,
        actor_did: &str,
        at_iso: &str,
        role_uri: &str,
        capability_token: Option<&str>,
    ) -> Result<(), DaemonError> {
        let revocations = self.identity.get_revocations_at(actor_did, at_iso)?;
        if revocations.is_empty() {
            return Ok(());
        }

        if self.enforce_signatures
            && let Some(ref root_pk) = self.org_root_public_key
        {
            for rev in &revocations {
                let body = json!({
                    "type": "REVOCATION",
                    "subject_did": rev.subject_did,
                    "scope": rev.scope,
                    "scope_ref": rev.scope_ref,
                    "effective_at": rev.effective_at,
                    "reason": rev.reason,
                });
                if !verify_canonical_payload(&body, &rev.signature, root_pk) {
                    return Err(DaemonError::Revoked(format!(
                        "Revocation record for '{actor_did}' has an invalid organization signature."
                    )));
                }
            }
        }

        let cap_hash = capability_token.map(sha256_hex);
        if revocations.iter().any(|r| {
            r.scope == "ALL" || (r.scope == "ROLE" && r.scope_ref.as_deref() == Some(role_uri))
        }) {
            return Err(DaemonError::Revoked(format!(
                "Actor '{actor_did}' is revoked for role '{role_uri}' at '{at_iso}'."
            )));
        }

        if let Some(ref ch) = cap_hash
            && revocations
                .iter()
                .any(|r| r.scope == "CAPABILITY" && r.scope_ref.as_deref() == Some(ch.as_str()))
        {
            return Err(DaemonError::Revoked(format!(
                "Capability presented by '{actor_did}' is revoked at '{at_iso}'."
            )));
        }

        Ok(())
    }

    fn assert_capability_chain_not_revoked(
        &self,
        cap: &CapabilityVerificationResult,
        at_iso: &str,
        role_uri: &str,
    ) -> Result<(), DaemonError> {
        for (i, claim) in cap.chain_claims.iter().enumerate() {
            let raw_tok = cap.chain_tokens.get(i).map(String::as_str);
            self.assert_not_revoked(&claim.sub, at_iso, role_uri, raw_tok)?;
            if i > 0 {
                if let Some(delegator) = self.actors.get_actor_by_did(&claim.sub)?
                    && !delegator.active
                {
                    return Err(DaemonError::Authentication(format!(
                        "Intermediate capability delegator '{}' is deactivated.",
                        claim.sub
                    )));
                }
                self.assert_not_revoked(&claim.iss, at_iso, role_uri, None)?;
            }
        }
        Ok(())
    }

    fn extract_narrow_bounds(cap: &CapabilityVerificationResult) -> Option<CapabilityNarrowBounds> {
        let nb = cap.matched_attenuation.as_ref()?.nb.as_ref()?;
        let max_amount_usd = nb.get("max_amount_usd").and_then(Value::as_f64);
        let max_shift_minutes = nb.get("max_shift_minutes").and_then(Value::as_f64);
        if max_amount_usd.is_none() && max_shift_minutes.is_none() {
            None
        } else {
            Some(CapabilityNarrowBounds {
                max_amount_usd,
                max_shift_minutes,
            })
        }
    }

    #[allow(clippy::too_many_lines)]
    fn authenticate_sender(
        &self,
        packet: &IntentPacket,
        role: &RoleContract,
        existing_status: Option<StateObjectStatus>,
        options: &PacketProcessingOptions,
    ) -> Result<Option<CapabilityNarrowBounds>, DaemonError> {
        let auth_now_iso = Utc::now().to_rfc3339();
        self.assert_not_revoked(
            &packet.sender.actor_did,
            &auth_now_iso,
            &role.role_uri,
            Some(&packet.sender.capability_token),
        )?;

        // Guard against direct RESOLVE bypassing quorum or TTL (`PORTUS-SEC-007/008`)
        if packet.intent == IntentVerb::Resolve && !options.internal_quorum_resolution {
            if existing_status != Some(StateObjectStatus::Escalated) {
                return Err(DaemonError::Authentication(format!(
                    "Direct RESOLVE for '{}' requires an ESCALATED state; use POST /v1/deck/resolve.",
                    packet.state_context.state_uri
                )));
            }
            if role.quorum_required > 1 || resolve_policy_ttl_seconds(&role.policy).is_some() {
                return Err(DaemonError::Authentication(format!(
                    "State '{}' is governed by role '{}' with multi-human quorum (quorum_required={}) or escalation_ttl; resolve via resolveEscalation.",
                    packet.state_context.state_uri, role.role_uri, role.quorum_required
                )));
            }
        }

        if packet.intent == IntentVerb::Resolve
            && options.internal_quorum_resolution
            && let Some(ref verified_human) = options.verified_resolution_human_did
        {
            if !role
                .escalation_human_dids
                .iter()
                .any(|d| d == verified_human)
            {
                return Err(DaemonError::Authentication(format!(
                    "Verified resolution human '{verified_human}' is not an authorized escalation signer for '{}'.",
                    role.role_uri
                )));
            }
            self.assert_not_revoked(verified_human, &auth_now_iso, &role.role_uri, None)?;
            return Ok(None);
        }

        if !self.enforce_signatures {
            return Ok(None);
        }

        let trust_type = packet.gatekeeper.trust_proof.as_ref().map(|t| t.proof_type);
        if self.packet_timestamp_window_seconds > 0
            && matches!(
                trust_type,
                Some(TrustProofType::KnownPeer | TrustProofType::IntroToken)
            )
        {
            let valid_window = parse_rfc3339_utc(&packet.timestamp).is_some_and(|pkt_dt| {
                (Utc::now() - pkt_dt).num_seconds().abs() <= self.packet_timestamp_window_seconds
            });
            if !valid_window {
                return Err(DaemonError::Authentication(format!(
                    "Packet timestamp for '{}' is outside the allowed {}s peer clock-skew window.",
                    packet.packet_id, self.packet_timestamp_window_seconds
                )));
            }
        }

        if packet.sender.capability_token == "HUMAN_DIRECT" {
            let human = self.actors.get_actor_by_did(&packet.sender.actor_did)?;
            let authorized = human.is_some_and(|h| {
                h.actor_type == ActorType::Human
                    && h.active
                    && role
                        .escalation_human_dids
                        .iter()
                        .any(|d| d == &packet.sender.actor_did)
            });
            if !authorized {
                return Err(DaemonError::Authentication(format!(
                    "Actor '{}' is not an active human escalation signer for '{}' and may not use 'HUMAN_DIRECT'.",
                    packet.sender.actor_did, role.role_uri
                )));
            }
            return Ok(None);
        }

        if trust_type == Some(TrustProofType::LegacyBridge) {
            if !self.trusted_bridge_dids.contains(&packet.sender.actor_did) {
                return Err(DaemonError::Trust(format!(
                    "Untrusted LEGACY_BRIDGE signer '{}'.",
                    packet.sender.actor_did
                )));
            }
            return Ok(None);
        }

        let claims_peer_trust = matches!(
            trust_type,
            Some(TrustProofType::KnownPeer | TrustProofType::IntroToken)
        );
        let peer_record = self.peer_trust.get_peer(&packet.sender.actor_did)?;
        if claims_peer_trust
            && let Some(ref rec) = peer_record
            && rec.status != PeerTrustStatus::Trusted
        {
            return Err(DaemonError::Trust(format!(
                "Peer '{}' trust is {:?}.",
                packet.sender.actor_did, rec.status
            )));
        }

        let is_trusted_peer = if let Some(ref rec) = peer_record {
            rec.status == PeerTrustStatus::Trusted
                && rec.expires_at.as_deref().is_none_or(|exp| {
                    match (parse_rfc3339_utc(exp), parse_rfc3339_utc(&auth_now_iso)) {
                        (Some(exp_dt), Some(now_dt)) => exp_dt > now_dt,
                        _ => exp > auth_now_iso.as_str(),
                    }
                })
        } else {
            self.trusted_peer_dids.contains(&packet.sender.actor_did)
        };

        let cap_opts = CapabilityVerificationOptions {
            expected_subject_did: Some(&packet.sender.actor_did),
            expected_audience_did: None,
            now_epoch_seconds: None,
        };

        if claims_peer_trust || is_trusted_peer {
            if !is_trusted_peer {
                let Some(ref root_pk) = self.org_root_public_key else {
                    return Err(DaemonError::Trust(format!(
                        "Peer '{}' is not trusted.",
                        packet.sender.actor_did
                    )));
                };
                let cap = verify_capability_token_detailed(
                    &packet.sender.capability_token,
                    &role.role_uri,
                    &packet.state_context.state_uri,
                    packet.intent,
                    Some(root_pk),
                    &cap_opts,
                );
                if !cap.valid {
                    return Err(DaemonError::Trust(format!(
                        "Peer '{}' is not trusted and has no valid owner-issued capability.",
                        packet.sender.actor_did
                    )));
                }
                self.assert_capability_chain_not_revoked(&cap, &auth_now_iso, &role.role_uri)?;
                return Ok(Self::extract_narrow_bounds(&cap));
            }

            if !claims_peer_trust {
                return Err(DaemonError::Trust(format!(
                    "Trusted peer '{}' must present a KNOWN_PEER or INTRO_TOKEN trust proof.",
                    packet.sender.actor_did
                )));
            }

            if packet.intent == IntentVerb::Commit {
                let Some(ref root_pk) = self.org_root_public_key else {
                    return Err(DaemonError::Capability(
                        "Cannot verify remote COMMIT authority: daemon has no orgRootPublicKey configured."
                            .to_owned(),
                    ));
                };
                let cap = verify_capability_token_detailed(
                    &packet.sender.capability_token,
                    &role.role_uri,
                    &packet.state_context.state_uri,
                    IntentVerb::Commit,
                    Some(root_pk),
                    &cap_opts,
                );
                if !cap.valid {
                    return Err(DaemonError::Capability(format!(
                        "Remote peer COMMIT from '{}' requires an owner-issued COMMIT capability: {}",
                        packet.sender.actor_did,
                        cap.reason.unwrap_or_default()
                    )));
                }
                self.assert_capability_chain_not_revoked(&cap, &auth_now_iso, &role.role_uri)?;
                return Ok(Self::extract_narrow_bounds(&cap));
            }

            if !matches!(packet.intent, IntentVerb::Propose | IntentVerb::Query) {
                return Err(DaemonError::Authentication(format!(
                    "Trusted peer '{}' may submit only PROPOSE or QUERY without owner authority.",
                    packet.sender.actor_did
                )));
            }
            return Ok(None);
        }

        let Some(ref root_pk) = self.org_root_public_key else {
            return Err(DaemonError::Authentication(
                "Cannot verify agent capability tokens: daemon has no orgRootPublicKey configured."
                    .to_owned(),
            ));
        };

        let cap = verify_capability_token_detailed(
            &packet.sender.capability_token,
            &role.role_uri,
            &packet.state_context.state_uri,
            packet.intent,
            Some(root_pk),
            &cap_opts,
        );
        if !cap.valid {
            return Err(DaemonError::Capability(format!(
                "Capability token rejected for '{}' on '{}' (governing role '{}'): {}",
                packet.sender.actor_did,
                packet.sender.on_behalf_of_role,
                role.role_uri,
                cap.reason.unwrap_or_default()
            )));
        }
        self.assert_capability_chain_not_revoked(&cap, &auth_now_iso, &role.role_uri)?;
        Ok(Self::extract_narrow_bounds(&cap))
    }

    fn emit_packet_events(
        &self,
        enforced: &IntentPacket,
        state: &StateObjectRecord,
        entry: &IntentLedgerEntry,
        role: &RoleContract,
    ) {
        let p = Box::new(enforced.clone());
        let s = Box::new(state.clone());
        let e = Box::new(entry.clone());
        let r = Box::new(role.clone());

        match enforced.intent {
            IntentVerb::Escalate => self.events.emit(DaemonEvent::PacketEscalated {
                packet: p,
                state_object: s,
                ledger_entry: e,
                role: r,
            }),
            IntentVerb::Resolve => {
                self.events.emit(DaemonEvent::StateResolved {
                    packet: p.clone(),
                    state_object: s.clone(),
                    ledger_entry: e.clone(),
                    role: r.clone(),
                });
                if state.status == StateObjectStatus::Committed {
                    self.events.emit(DaemonEvent::PacketCommitted {
                        packet: p,
                        state_object: s,
                        ledger_entry: e,
                        role: r,
                    });
                } else if state.status == StateObjectStatus::Rejected {
                    self.events.emit(DaemonEvent::PacketRejected {
                        packet: p,
                        state_object: s,
                        ledger_entry: e,
                        role: r,
                    });
                }
            }
            IntentVerb::Commit => self.events.emit(DaemonEvent::PacketCommitted {
                packet: p,
                state_object: s,
                ledger_entry: e,
                role: r,
            }),
            IntentVerb::Propose => self.events.emit(DaemonEvent::PacketPropose {
                packet: p,
                state_object: s,
                ledger_entry: e,
                role: r,
            }),
            IntentVerb::Reject => self.events.emit(DaemonEvent::PacketRejected {
                packet: p,
                state_object: s,
                ledger_entry: e,
                role: r,
            }),
            IntentVerb::Query => {}
        }
    }

    /// Expires any `ESCALATED` states whose `escalation_ttl` has elapsed by `now_iso`.
    ///
    /// # Errors
    /// Returns `DaemonError` on storage failure.
    pub fn expire_stale_escalations(&self, now_iso: &str) -> Result<Vec<String>, DaemonError> {
        let Some(now_dt) = parse_rfc3339_utc(now_iso) else {
            return Ok(Vec::new());
        };
        let escalated = self
            .ledger
            .list_state_objects(Some(StateObjectStatus::Escalated))?;
        let mut expired = Vec::new();
        for st in escalated {
            let Some(role) = self.roles.get_role_by_uri(&st.owner_role_uri)? else {
                continue;
            };
            let Some(ttl_secs) = resolve_policy_ttl_seconds(&role.policy) else {
                continue;
            };
            let cycle = self.ledger.get_active_escalation_cycle_info(&st.state_uri)?;
            let escalated_at = cycle
                .as_ref()
                .map_or(st.updated_at.as_str(), |c| c.escalated_at.as_str());
            let Some(base_dt) = parse_rfc3339_utc(escalated_at) else {
                continue;
            };
            #[allow(clippy::cast_possible_wrap)]
            let expires_at = base_dt + Duration::seconds(ttl_secs as i64);
            if now_dt >= expires_at {
                let root_pkt_id = cycle
                    .as_ref()
                    .map_or(st.last_packet_id.as_str(), |c| {
                        c.root_escalation_packet_id.as_str()
                    });
                self.cancel_expired_escalation(
                    &st,
                    &role,
                    root_pkt_id,
                    &expires_at.to_rfc3339(),
                    now_iso,
                )?;
                expired.push(st.state_uri);
            }
        }
        Ok(expired)
    }

    /// Spawns a background `tokio` task that periodically expires stale `ESCALATED` states and
    /// emits `DaemonEvent::PacketRejected` proactively.
    #[must_use]
    pub fn spawn_ttl_sweeper(
        &self,
        interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let daemon = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval.max(std::time::Duration::from_secs(1)));
            // Skip immediate first tick so startup does not double-sweep.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let now_iso = Utc::now().to_rfc3339();
                let _ = daemon.expire_stale_escalations(&now_iso);
            }
        })
    }

    /// Lists escalated states on the Attention Deck hydrated with A2H presentation, breach reasons,
    /// governing human DIDs, quorum progress, and TTL status, applying optional `filter`.
    ///
    /// # Errors
    /// Returns `DaemonError` on storage failure.
    pub fn list_hydrated_deck(
        &self,
        filter: &DeckFilter,
        now_iso: Option<&str>,
    ) -> Result<Vec<HydratedDeckCard>, DaemonError> {
        let now_str = now_iso.map_or_else(|| Utc::now().to_rfc3339(), ToOwned::to_owned);
        let _ = self.expire_stale_escalations(&now_str);
        let escalated = self
            .ledger
            .list_state_objects(Some(StateObjectStatus::Escalated))?;
        let mut cards = Vec::with_capacity(escalated.len());
        for st in escalated {
            if let Some(ref role_filter) = filter.role_uri
                && &st.owner_role_uri != role_filter
            {
                continue;
            }
            let card = self.hydrate_deck_card(st, &now_str)?;
            if let Some(ref human_filter) = filter.human_did
                && !card.escalation_human_dids.iter().any(|d| d == human_filter)
            {
                continue;
            }
            if let Some(ref inter_filter) = filter.intermediary_agent_did
                && card.intermediary_agent_did.as_deref() != Some(inter_filter.as_str())
            {
                continue;
            }
            if let Some(urgency_filter) = filter.urgency
                && card.a2h_presentation.as_ref().map(|p| p.urgency) != Some(urgency_filter)
            {
                continue;
            }
            cards.push(card);
        }
        Ok(cards)
    }

    /// Fetches a single hydrated Attention Deck card if the state exists and is `ESCALATED`.
    ///
    /// # Errors
    /// Returns `DaemonError` on storage failure.
    pub fn get_hydrated_deck_card(
        &self,
        state_uri: &str,
        now_iso: Option<&str>,
    ) -> Result<Option<HydratedDeckCard>, DaemonError> {
        let now_str = now_iso.map_or_else(|| Utc::now().to_rfc3339(), ToOwned::to_owned);
        let _ = self.expire_stale_escalations(&now_str);
        let Some(st) = self.ledger.get_state_object(state_uri)? else {
            return Ok(None);
        };
        if st.status != StateObjectStatus::Escalated {
            return Ok(None);
        }
        self.hydrate_deck_card(st, &now_str).map(Some)
    }

    fn hydrate_deck_card(
        &self,
        state: StateObjectRecord,
        now_iso: &str,
    ) -> Result<HydratedDeckCard, DaemonError> {
        let role = self.roles.get_role_by_uri(&state.owner_role_uri)?;
        let cycle = self.ledger.get_active_escalation_cycle_info(&state.state_uri)?;
        let history = self.ledger.get_ledger_history(&state.state_uri)?;

        let root_escalation_packet_id = cycle
            .as_ref()
            .map_or_else(|| state.last_packet_id.clone(), |c| c.root_escalation_packet_id.clone());
        let escalated_at = cycle
            .as_ref()
            .map_or_else(|| state.updated_at.clone(), |c| c.escalated_at.clone());

        let a2h_presentation = history
            .last()
            .and_then(|e| e.a2h_presentation.clone())
            .or_else(|| cycle.as_ref().and_then(|c| c.a2h_presentation.clone()));

        let breach_reasons = history
            .iter()
            .rev()
            .find(|e| e.packet_id == root_escalation_packet_id)
            .or_else(|| history.last())
            .and_then(|e| e.gatekeeper.breach_reasons.clone())
            .unwrap_or_default();

        let approvals: Vec<QuorumApprovalRecord> = self
            .ledger
            .get_quorum_approvals(&state.state_uri, &root_escalation_packet_id)?
            .into_iter()
            .filter(|a| a.resolves_to_intent == ResolvesToIntent::Commit)
            .collect();
        let locked_action_id = approvals.first().map(|a| a.action_id.clone());
        let approved_by_dids: Vec<String> = approvals.into_iter().map(|a| a.human_did).collect();

        let (escalation_human_dids, intermediary_agent_did, quorum_required, ttl_secs) =
            if let Some(ref r) = role {
                (
                    r.escalation_human_dids.clone(),
                    r.policy.intermediary_agent_did.clone(),
                    r.quorum_required,
                    resolve_policy_ttl_seconds(&r.policy),
                )
            } else {
                (Vec::new(), None, 1, None)
            };

        let (expires_at, remaining_seconds) = if let Some(secs) = ttl_secs
            && let (Some(base_dt), Some(now_dt)) =
                (parse_rfc3339_utc(&escalated_at), parse_rfc3339_utc(now_iso))
        {
            #[allow(clippy::cast_possible_wrap)]
            let exp_dt = base_dt + Duration::seconds(secs as i64);
            let rem = (exp_dt - now_dt).num_seconds().max(0);
            (Some(exp_dt.to_rfc3339()), Some(rem))
        } else {
            (None, None)
        };

        Ok(HydratedDeckCard {
            state,
            a2h_presentation,
            breach_reasons,
            escalation_human_dids,
            intermediary_agent_did,
            quorum: DeckQuorumStatus {
                required: quorum_required,
                collected: approved_by_dids.len(),
                approved_by_dids,
                locked_action_id,
            },
            ttl: DeckTtlStatus {
                escalated_at,
                expires_at,
                remaining_seconds,
            },
        })
    }

    fn cancel_expired_escalation(
        &self,
        state_obj: &StateObjectRecord,
        role: &RoleContract,
        root_escalation_packet_id: &str,
        expires_at_iso: &str,
        now_iso: &str,
    ) -> Result<(), DaemonError> {
        let fallback_human = role
            .escalation_human_dids
            .first()
            .unwrap_or(&role.primary_agent_did);

        let expire_pkt = IntentPacket {
            packet_id: format!("pkt_ttl_expired_{}", Uuid::new_v4()),
            protocol_version: "0.1.0".to_owned(),
            timestamp: now_iso.to_owned(),
            sender: PacketSender {
                actor_did: fallback_human.clone(),
                on_behalf_of_role: role.role_uri.clone(),
                capability_token: "SYSTEM_TTL_EXPIRATION".to_owned(),
            },
            target: PacketTarget {
                role_uri: Some(role.role_uri.clone()),
                actor_did: None,
            },
            state_context: StateContext {
                state_uri: state_obj.state_uri.clone(),
                parent_packet_id: Some(state_obj.last_packet_id.clone()),
                state_version: state_obj.current_version + 1,
                hop_count: 0,
            },
            intent: IntentVerb::Reject,
            resolves_to_intent: None,
            payload: PacketPayload {
                schema_uri: state_obj.schema_uri.clone(),
                patch_op: PatchOperation::Replace,
                data: state_obj.materialized_state.clone(),
            },
            gatekeeper: GatekeeperMetadata {
                within_role_policy: false,
                breach_reasons: Some(vec![format!(
                    "Escalation TTL expired at {expires_at_iso}; proposal cancelled."
                )]),
                trust_proof: Some(TrustProof {
                    proof_type: TrustProofType::OrgInternal,
                    proof_token: None,
                }),
            },
            a2h_presentation: None,
            signature: "sig_system_ttl_expired".to_owned(),
        };

        let quorum_action = portus_protocol_storage::QuorumTxAction::ClearAndRecord {
            state_uri: state_obj.state_uri.clone(),
            escalation_packet_id: root_escalation_packet_id.to_owned(),
            record: QuorumApprovalRecord {
                state_uri: state_obj.state_uri.clone(),
                escalation_packet_id: root_escalation_packet_id.to_owned(),
                human_did: fallback_human.clone(),
                action_id: "TTL_EXPIRED".to_owned(),
                action_label: "Expired TTL".to_owned(),
                resolves_to_intent: ResolvesToIntent::Reject,
                resolve_packet_id: expire_pkt.packet_id.clone(),
                signature: expire_pkt.signature.clone(),
                approved_at: now_iso.to_owned(),
            },
        };
        let (st, entry) = self.ledger.apply_packet_transaction_with_quorum(
            &expire_pkt,
            &expire_pkt,
            &role.role_uri,
            Some(StateObjectStatus::Rejected),
            Some(&quorum_action),
        )?;

        self.events.emit(DaemonEvent::PacketRejected {
            packet: Box::new(expire_pkt),
            state_object: Box::new(st),
            ledger_entry: Box::new(entry),
            role: Box::new(role.clone()),
        });
        Ok(())
    }

    /// Resolves an escalated state via direct human signing or a zero-custody `ResolutionEnvelope`,
    /// enforcing quorum action binding, replay receipts, and TTL expiration.
    ///
    /// # Errors
    /// Returns `DaemonError` (`PORTUS-E-AUTH`, `PORTUS-E-QUORUM`, `PORTUS-E-TTL`, `PORTUS-E-REPLAY`, etc.).
    #[allow(clippy::too_many_lines)]
    pub fn resolve_escalation(
        &self,
        params: &ResolveEscalationParams,
    ) -> Result<ProcessPacketResult, DaemonError> {
        let now_iso = params
            .now_iso
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339());

        // Defense-in-depth: verify external ResolutionEnvelope fields, timestamp window, and
        // Ed25519 signature BEFORE any state/role/TTL lookup or mutation to eliminate
        // pre-signature enumeration oracles and unauthenticated TTL writes.
        let preverified_envelope = if params.human_private_key.is_none() {
            let env = params.resolution_envelope.as_ref().ok_or_else(|| {
                DaemonError::Authentication(format!(
                    "Resolving '{}' requires either human_private_key or a signed resolution_envelope.",
                    params.state_uri
                ))
            })?;
            if env.state_uri != params.state_uri
                || env.human_did != params.human_did
                || env.action_id != params.action_id
            {
                return Err(DaemonError::Validation(
                    "ResolutionEnvelope fields do not match the requested resolution parameters."
                        .to_owned(),
                ));
            }
            if let (Some(req_intent), Some(env_intent)) =
                (params.resolves_to_intent, env.resolves_to_intent)
                && req_intent != env_intent
            {
                return Err(DaemonError::Validation(
                    "ResolutionEnvelope resolves_to_intent does not match request parameter."
                        .to_owned(),
                ));
            }
            if let Some(ref req_ov) = params.payload_override
                && env.payload_override.as_ref() != Some(req_ov)
            {
                return Err(DaemonError::Validation(
                    "ResolutionEnvelope payload_override does not match request parameter."
                        .to_owned(),
                ));
            }
            let (Some(env_dt), Some(now_dt)) =
                (parse_rfc3339_utc(&env.timestamp), parse_rfc3339_utc(&now_iso))
            else {
                return Err(DaemonError::Validation(
                    "Invalid ResolutionEnvelope timestamp.".to_owned(),
                ));
            };
            if (now_dt - env_dt).num_seconds().abs() > MAX_ENVELOPE_AGE_SECONDS {
                return Err(DaemonError::Authentication(
                    "ResolutionEnvelope timestamp is outside the allowed 5-minute window."
                        .to_owned(),
                ));
            }
            let env_val = serde_json::to_value(env)
                .map_err(|e| DaemonError::Validation(e.to_string()))?;
            let human_pk = self
                .actors
                .get_actor_by_did(&env.human_did)?
                .map_or_else(|| env.human_did.clone(), |a| a.public_key_ed25519);
            if !verify_resolution_envelope_value(&env_val, &human_pk) {
                return Err(DaemonError::Signature(format!(
                    "ResolutionEnvelope signature verification failed for '{}'.",
                    env.human_did
                )));
            }
            Some((env, env_val, env_dt, now_dt))
        } else {
            None
        };

        let human = self.actors.get_actor_by_did(&params.human_did)?;
        if !human.is_some_and(|h| h.actor_type == ActorType::Human && h.active) {
            return Err(DaemonError::Authentication(format!(
                "Actor '{}' is not an active human and may not resolve an escalation.",
                params.human_did
            )));
        }

        let existing_state = self
            .ledger
            .get_state_object(&params.state_uri)?
            .ok_or_else(|| {
                DaemonError::NotFound(format!("State object '{}' not found.", params.state_uri))
            })?;
        if existing_state.status != StateObjectStatus::Escalated {
            return Err(DaemonError::Conflict(format!(
                "State object '{}' is in status '{}', expected 'ESCALATED'.",
                params.state_uri,
                existing_state.status.as_str()
            )));
        }

        let role = self.get_verified_role(&existing_state.owner_role_uri)?;
        self.assert_not_revoked(&params.human_did, &now_iso, &role.role_uri, Some("HUMAN_DIRECT"))?;

        let cycle = self
            .ledger
            .get_active_escalation_cycle_info(&params.state_uri)?;
        let root_escalation_packet_id = cycle
            .as_ref()
            .map_or_else(
                || existing_state.last_packet_id.clone(),
                |c| c.root_escalation_packet_id.clone(),
            );
        let root_escalated_at = cycle
            .as_ref()
            .map_or_else(|| existing_state.updated_at.clone(), |c| c.escalated_at.clone());

        if !role
            .escalation_human_dids
            .iter()
            .any(|d| d == &params.human_did)
        {
            return Err(DaemonError::Authentication(format!(
                "Human '{}' is not an authorized escalation human for role '{}'.",
                params.human_did, role.role_uri
            )));
        }

        if let Some(ttl_secs) = resolve_policy_ttl_seconds(&role.policy)
            && let (Some(base_dt), Some(now_dt)) =
                (parse_rfc3339_utc(&root_escalated_at), parse_rfc3339_utc(&now_iso))
        {
            #[allow(clippy::cast_possible_wrap)]
            let expires_at = base_dt + Duration::seconds(ttl_secs as i64);
            if now_dt >= expires_at {
                let expires_iso = expires_at.to_rfc3339();
                self.cancel_expired_escalation(
                    &existing_state,
                    &role,
                    &root_escalation_packet_id,
                    &expires_iso,
                    &now_iso,
                )?;
                return Err(DaemonError::EscalationExpired {
                    state_uri: params.state_uri.clone(),
                    expires_at: expires_iso,
                });
            }
        }

        // When resolving via a signed ResolutionEnvelope, payload_override is already
        // verified to match the signed envelope above.
        let effective_payload_override = if let Some((env, _, _, _)) = &preverified_envelope {
            env.payload_override.clone()
        } else {
            params.payload_override.clone()
        };

        let history = self.ledger.get_ledger_history(&params.state_uri)?;
        let active_presentation = history
            .last()
            .and_then(|e| e.a2h_presentation.clone())
            .or_else(|| cycle.and_then(|c| c.a2h_presentation));
        let matched_control = active_presentation
            .as_ref()
            .and_then(|p| p.decision_controls.as_ref())
            .and_then(|ctrls| ctrls.iter().find(|c| c.action_id == params.action_id))
            .cloned();

        let resolves_to_intent = if params.human_private_key.is_none()
            && let Some(ref env) = params.resolution_envelope
        {
            env.resolves_to_intent
                .or_else(|| matched_control.as_ref().map(|c| c.resolves_to_intent))
                .unwrap_or_else(|| {
                    if params.action_id.to_ascii_uppercase().contains("REJECT") {
                        ResolvesToIntent::Reject
                    } else {
                        ResolvesToIntent::Commit
                    }
                })
        } else {
            params
                .resolves_to_intent
                .or_else(|| matched_control.as_ref().map(|c| c.resolves_to_intent))
                .unwrap_or_else(|| {
                    if params.action_id.to_ascii_uppercase().contains("REJECT") {
                        ResolvesToIntent::Reject
                    } else {
                        ResolvesToIntent::Commit
                    }
                })
        };
        let action_label = matched_control
            .as_ref()
            .map_or_else(|| params.action_id.clone(), |c| c.label.clone());

        let existing_approvals: Vec<QuorumApprovalRecord> = self
            .ledger
            .get_quorum_approvals(&params.state_uri, &root_escalation_packet_id)?
            .into_iter()
            .filter(|a| a.resolves_to_intent == ResolvesToIntent::Commit)
            .collect();

        if resolves_to_intent == ResolvesToIntent::Commit {
            if existing_approvals
                .iter()
                .any(|a| a.human_did == params.human_did)
            {
                return Err(DaemonError::Quorum(format!(
                    "Human '{}' has already signed an approval for '{}'.",
                    params.human_did, params.state_uri
                )));
            }
            if let Some(first) = existing_approvals.first()
                && first.action_id != params.action_id
            {
                return Err(DaemonError::Quorum(format!(
                    "Quorum action mismatch on '{}': first signer approved '{}', cannot mix with '{}'.",
                    params.state_uri, first.action_id, params.action_id
                )));
            }
            if role.quorum_required > 1
                && effective_payload_override
                    .as_ref()
                    .is_some_and(|m| !m.is_empty())
            {
                return Err(DaemonError::Quorum(format!(
                    "Custom payloadOverride is not permitted on multi-human COMMIT quorum (quorum_required={}).",
                    role.quorum_required
                )));
            }
        }

        let approvals_after = if resolves_to_intent == ResolvesToIntent::Commit {
            existing_approvals.len() + 1
        } else {
            existing_approvals.len()
        };
        let quorum_met = if resolves_to_intent == ResolvesToIntent::Commit {
            approvals_after >= role.quorum_required as usize
        } else {
            true
        };

        let target_status = match resolves_to_intent {
            ResolvesToIntent::Commit => {
                if quorum_met {
                    StateObjectStatus::Committed
                } else {
                    StateObjectStatus::Escalated
                }
            }
            ResolvesToIntent::Reject => StateObjectStatus::Rejected,
            ResolvesToIntent::Propose => StateObjectStatus::Negotiating,
        };

        let mut merged_data = existing_state.materialized_state.clone();
        if let Some(ref ctrl) = matched_control
            && let Some(ref preset) = ctrl.preset_payload_override
        {
            for (k, v) in preset {
                merged_data.insert(k.clone(), v.clone());
            }
        }
        if let Some(ref ov) = effective_payload_override {
            for (k, v) in ov {
                merged_data.insert(k.clone(), v.clone());
            }
        }

        let patch_op = params.patch_op.unwrap_or_else(|| {
            if matched_control
                .as_ref()
                .and_then(|c| c.preset_payload_override.as_ref())
                .is_some()
                || effective_payload_override.is_some()
            {
                PatchOperation::Merge
            } else {
                PatchOperation::Replace
            }
        });

        let (signed_packet, approval_sig, verified_human_did) =
            if let Some(ref human_key) = params.human_private_key {
                let unsigned = IntentPacket {
                    packet_id: format!("pkt_resolve_{}", Uuid::new_v4()),
                    protocol_version: "0.1.0".to_owned(),
                    timestamp: now_iso.clone(),
                    sender: PacketSender {
                        actor_did: params.human_did.clone(),
                        on_behalf_of_role: role.role_uri.clone(),
                        capability_token: "HUMAN_DIRECT".to_owned(),
                    },
                    target: PacketTarget {
                        role_uri: Some(role.role_uri.clone()),
                        actor_did: None,
                    },
                    state_context: StateContext {
                        state_uri: existing_state.state_uri.clone(),
                        parent_packet_id: Some(existing_state.last_packet_id.clone()),
                        state_version: existing_state.current_version + 1,
                        hop_count: 0,
                    },
                    intent: IntentVerb::Resolve,
                    resolves_to_intent: Some(resolves_to_intent),
                    payload: PacketPayload {
                        schema_uri: existing_state.schema_uri.clone(),
                        patch_op,
                        data: merged_data,
                    },
                    gatekeeper: GatekeeperMetadata {
                        within_role_policy: true,
                        breach_reasons: None,
                        trust_proof: Some(TrustProof {
                            proof_type: TrustProofType::OrgInternal,
                            proof_token: None,
                        }),
                    },
                    a2h_presentation: if target_status == StateObjectStatus::Escalated {
                        active_presentation
                    } else {
                        None
                    },
                    signature: String::new(),
                };
                let signed = sign_intent_packet(&unsigned, human_key)
                    .map_err(|e| DaemonError::Validation(e.to_string()))?;
                let sig = signed.signature.clone();
                (signed, sig, None)
            } else {
                let (env, env_val, env_dt, now_dt) = preverified_envelope.ok_or_else(|| {
                    DaemonError::Authentication(format!(
                        "Resolving '{}' requires either human_private_key or a signed resolution_envelope.",
                        params.state_uri
                    ))
                })?;

                // Single-use replay receipt (covers future-skewed timestamps through full validity window)
                let env_canon = canonicalize_json(&env_val)
                    .map_err(|e| DaemonError::Validation(e.to_string()))?;
                let env_hash = sha256_hex(&env_canon);
                let receipt_exp =
                    (now_dt.max(env_dt) + Duration::seconds(MAX_ENVELOPE_AGE_SECONDS)).to_rfc3339();
                if !self
                    .admin_audit
                    .consume_resolution_envelope_receipt(&env_hash, &receipt_exp, &now_iso)?
                {
                    return Err(DaemonError::Replay(
                        "ResolutionEnvelope replay rejected: signature already consumed."
                            .to_owned(),
                    ));
                }

                let signer_did = params
                    .relayer_did
                    .as_deref()
                    .or(self.org_root_did.as_deref())
                    .ok_or_else(|| {
                        DaemonError::Internal(
                            "Cannot record externally signed resolution: no relayer or orgRootDid configured."
                                .to_owned(),
                        )
                    })?
                    .to_owned();
                let signer_key = params
                    .relayer_private_key
                    .as_ref()
                    .or(self.org_root_private_key.as_ref())
                    .ok_or_else(|| {
                        DaemonError::Internal(
                            "Cannot record externally signed resolution: no relayer or orgRootPrivateKey configured."
                                .to_owned(),
                        )
                    })?;

                let unsigned = IntentPacket {
                    packet_id: format!("pkt_resolve_{}", Uuid::new_v4()),
                    protocol_version: "0.1.0".to_owned(),
                    timestamp: now_iso.clone(),
                    sender: PacketSender {
                        actor_did: signer_did,
                        on_behalf_of_role: role.role_uri.clone(),
                        capability_token: "RESOLUTION_ENVELOPE_VERIFIED".to_owned(),
                    },
                    target: PacketTarget {
                        role_uri: Some(role.role_uri.clone()),
                        actor_did: None,
                    },
                    state_context: StateContext {
                        state_uri: existing_state.state_uri.clone(),
                        parent_packet_id: Some(existing_state.last_packet_id.clone()),
                        state_version: existing_state.current_version + 1,
                        hop_count: 0,
                    },
                    intent: IntentVerb::Resolve,
                    resolves_to_intent: Some(resolves_to_intent),
                    payload: PacketPayload {
                        schema_uri: existing_state.schema_uri.clone(),
                        patch_op,
                        data: merged_data,
                    },
                    gatekeeper: GatekeeperMetadata {
                        within_role_policy: true,
                        breach_reasons: None,
                        trust_proof: Some(TrustProof {
                            proof_type: TrustProofType::OrgInternal,
                            proof_token: Some(env.signature.clone()),
                        }),
                    },
                    a2h_presentation: if target_status == StateObjectStatus::Escalated {
                        active_presentation
                    } else {
                        None
                    },
                    signature: String::new(),
                };
                let signed = sign_intent_packet(&unsigned, signer_key)
                    .map_err(|e| DaemonError::Validation(e.to_string()))?;
                (signed, env.signature.clone(), Some(env.human_did.clone()))
            };

        let approval_record = QuorumApprovalRecord {
            state_uri: existing_state.state_uri.clone(),
            escalation_packet_id: root_escalation_packet_id,
            human_did: params.human_did.clone(),
            action_id: params.action_id.clone(),
            action_label,
            resolves_to_intent,
            resolve_packet_id: signed_packet.packet_id.clone(),
            signature: approval_sig,
            approved_at: now_iso.clone(),
        };

        let mut processed = self.process_packet(
            &signed_packet,
            &PacketProcessingOptions {
                target_status_override: Some(target_status),
                internal_quorum_resolution: true,
                verified_resolution_human_did: verified_human_did,
                now_iso: Some(now_iso),
                quorum_action: Some(portus_protocol_storage::QuorumTxAction::Record(approval_record)),
            },
        )?;

        let mut approved_by_dids: Vec<String> = existing_approvals
            .into_iter()
            .map(|a| a.human_did)
            .collect();
        if resolves_to_intent == ResolvesToIntent::Commit {
            approved_by_dids.push(params.human_did.clone());
        }

        if target_status == StateObjectStatus::Escalated {
            self.events.emit(DaemonEvent::QuorumProgress {
                state_uri: existing_state.state_uri,
                role_uri: role.role_uri,
                quorum_required: role.quorum_required,
                approvals_collected: approved_by_dids.len(),
                approved_by_dids: approved_by_dids.clone(),
                latest_signer_did: params.human_did.clone(),
            });
        }

        processed.quorum_required = Some(role.quorum_required);
        processed.approvals_collected = Some(approved_by_dids.len());
        processed.approved_by_dids = approved_by_dids;
        processed.quorum_met = Some(target_status != StateObjectStatus::Escalated);
        Ok(processed)
    }

    /// Verifies an HTTP/WebSocket `Authorization: Bearer <capability_token>` against the node's
    /// org root public key, bounded `prf` chain, active actor status, and live revocations.
    #[must_use]
    pub fn verify_bearer_capability(
        &self,
        token: &str,
        now_iso: Option<&str>,
    ) -> BearerCapabilityAuthResult {
        let Some(ref root_pk) = self.org_root_public_key else {
            return BearerCapabilityAuthResult {
                valid: false,
                actor_did: None,
                role_uri: None,
                reason: Some(
                    "Cannot verify bearer capability token: daemon has no orgRootPublicKey configured."
                        .to_owned(),
                ),
            };
        };

        let now_str = now_iso.map_or_else(|| Utc::now().to_rfc3339(), ToOwned::to_owned);
        let now_epoch = parse_rfc3339_utc(&now_str)
            .map_or_else(|| Utc::now().timestamp(), |dt| dt.timestamp());

        let opts = CapabilityVerificationOptions {
            expected_subject_did: None,
            expected_audience_did: None,
            now_epoch_seconds: Some(now_epoch),
        };
        let cap = verify_capability_token_chain(token, root_pk, &opts);
        let Some(ref claim) = cap.claim else {
            return BearerCapabilityAuthResult {
                valid: false,
                actor_did: None,
                role_uri: None,
                reason: Some(cap.reason.unwrap_or_else(|| "Invalid capability token.".to_owned())),
            };
        };
        if !cap.valid {
            return BearerCapabilityAuthResult {
                valid: false,
                actor_did: None,
                role_uri: None,
                reason: cap.reason,
            };
        }

        if let Ok(Some(actor)) = self.actors.get_actor_by_did(&claim.sub)
            && !actor.active
        {
            return BearerCapabilityAuthResult {
                valid: false,
                actor_did: None,
                role_uri: None,
                reason: Some(format!("Actor '{}' is deactivated.", claim.sub)),
            };
        }

        if let Err(err) = self.assert_capability_chain_not_revoked(&cap, &now_str, &claim.role_uri)
        {
            return BearerCapabilityAuthResult {
                valid: false,
                actor_did: None,
                role_uri: None,
                reason: Some(err.to_string()),
            };
        }

        BearerCapabilityAuthResult {
            valid: true,
            actor_did: Some(claim.sub.clone()),
            role_uri: Some(claim.role_uri.clone()),
            reason: None,
        }
    }

    /// Verifies a signed `AdminAction` (5-minute window, single-use replay receipt, signature)
    /// and persists an `admin_audit` record.
    ///
    /// # Errors
    /// Returns `DaemonError` if validation, timestamp window, signature, or replay check fails.
    #[allow(clippy::too_many_lines)]
    pub fn verify_and_record_admin_action(
        &self,
        action: &AdminAction,
        request_id: &str,
        now_iso: Option<&str>,
    ) -> Result<(), DaemonError> {
        let now_str = now_iso.map_or_else(|| Utc::now().to_rfc3339(), ToOwned::to_owned);
        let now_dt = parse_rfc3339_utc(&now_str).unwrap_or_else(Utc::now);
        let action_str = serde_json::to_value(action.action)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "UNKNOWN".to_owned());

        let record_denied = |reason: &str| {
            let _ = self.admin_audit.record_audit(&AdminAuditRecord {
                audit_id: format!("audit_{}", Uuid::new_v4()),
                actor_did: action.actor_did.clone(),
                action: action_str.clone(),
                target: action.target.clone(),
                request_id: request_id.to_owned(),
                timestamp: now_str.clone(),
                result: "DENIED".to_owned(),
                signature: Some(action.signature.clone()),
                details: serde_json::json!({ "reason": reason }),
            });
        };

        let action_val =
            serde_json::to_value(action).map_err(|e| DaemonError::Validation(e.to_string()))?;

        let Some(action_dt) = parse_rfc3339_utc(&action.timestamp) else {
            record_denied("Invalid AdminAction timestamp.");
            return Err(DaemonError::Validation("Invalid AdminAction timestamp.".to_owned()));
        };
        if (now_dt - action_dt).num_seconds().abs() > MAX_ADMIN_ACTION_AGE_SECONDS {
            record_denied("AdminAction timestamp outside 5-minute window.");
            return Err(DaemonError::Authentication(
                "AdminAction timestamp is outside the allowed 5-minute window.".to_owned(),
            ));
        }

        let is_root = self.org_root_did.as_deref() == Some(action.actor_did.as_str());
        let actor_pk = if is_root {
            action.actor_did.clone()
        } else {
            if matches!(
                action.action,
                AdminActionKind::PeerTrust | AdminActionKind::KeyRotate
            ) {
                record_denied("Action requires organization root authority.");
                return Err(DaemonError::Authentication(format!(
                    "Admin action '{action_str}' requires organization root authority ('{}' is not org root).",
                    action.actor_did
                )));
            }
            let Some(actor) = self.actors.get_actor_by_did(&action.actor_did)? else {
                record_denied("Admin actor is not registered.");
                return Err(DaemonError::Authentication(format!(
                    "Admin actor '{}' is not registered.",
                    action.actor_did
                )));
            };
            if actor.actor_type != ActorType::Human || !actor.active {
                record_denied("Admin actor is not an active human.");
                return Err(DaemonError::Authentication(format!(
                    "Admin actor '{}' is not an active human.",
                    action.actor_did
                )));
            }
            if let Err(err) = self.assert_not_revoked(&action.actor_did, &now_str, &action.target, None)
            {
                record_denied(&err.to_string());
                return Err(err);
            }
            // For ROLE_UPDATE, non-root humans must be an existing escalation human on the target role.
            let target_role = match self.get_verified_role(&action.target) {
                Ok(r) => r,
                Err(err) => {
                    record_denied(&err.to_string());
                    return Err(err);
                }
            };
            if !target_role
                .escalation_human_dids
                .iter()
                .any(|d| d == &action.actor_did)
            {
                record_denied("Human actor is not an authorized escalation human for target role.");
                return Err(DaemonError::Authentication(format!(
                    "Admin actor '{}' is not an authorized escalation human for role '{}'.",
                    action.actor_did, action.target
                )));
            }
            actor.public_key_ed25519
        };

        if !verify_admin_action_value(&action_val, &actor_pk) {
            record_denied("AdminAction signature verification failed.");
            return Err(DaemonError::Signature(
                "AdminAction signature verification failed.".to_owned(),
            ));
        }

        let sig_hash = sha256_hex(&action.signature);
        let expires_at =
            (now_dt.max(action_dt) + Duration::seconds(MAX_ADMIN_ACTION_AGE_SECONDS)).to_rfc3339();
        if !self
            .admin_audit
            .consume_admin_action_receipt(&sig_hash, &expires_at, &now_str)?
        {
            record_denied("AdminAction replay detected.");
            return Err(DaemonError::Replay(
                "AdminAction replay rejected: signature already consumed.".to_owned(),
            ));
        }

        self.admin_audit.record_audit(&AdminAuditRecord {
            audit_id: format!("audit_{}", Uuid::new_v4()),
            actor_did: action.actor_did.clone(),
            action: action_str,
            target: action.target.clone(),
            request_id: request_id.to_owned(),
            timestamp: now_str,
            result: "ALLOWED".to_owned(),
            signature: Some(action.signature.clone()),
            details: Value::Object(action.payload.clone()),
        })?;
        Ok(())
    }

    /// Computes the derived read-only `RoleHealth` for a `RoleContract` without mutating it.
    ///
    /// # Errors
    /// Returns `DaemonError` on storage failure.
    pub fn compute_role_health(&self, role: &RoleContract) -> Result<RoleHealth, DaemonError> {
        let primary_agent_active = self
            .actors
            .get_actor_by_did(&role.primary_agent_did)?
            .is_some_and(|a| a.active);
        let mut active_human_dids = Vec::with_capacity(role.escalation_human_dids.len());
        let mut inactive_human_dids = Vec::new();
        for did in &role.escalation_human_dids {
            let is_active = self
                .actors
                .get_actor_by_did(did)?
                .is_some_and(|a| a.actor_type == ActorType::Human && a.active);
            if is_active {
                active_human_dids.push(did.clone());
            } else {
                inactive_human_dids.push(did.clone());
            }
        }
        let status = if active_human_dids.len() < role.quorum_required as usize {
            RoleHealthStatus::QuorumUnreachable
        } else if !primary_agent_active || !inactive_human_dids.is_empty() {
            RoleHealthStatus::NeedsRotation
        } else {
            RoleHealthStatus::Healthy
        };
        Ok(RoleHealth {
            status,
            primary_agent_active,
            active_human_dids,
            inactive_human_dids,
        })
    }

    /// Lists all `RoleContract`s paired with their derived read-only `RoleHealth`.
    ///
    /// # Errors
    /// Returns `DaemonError` on storage failure.
    pub fn list_roles_with_health(&self) -> Result<Vec<RoleWithHealth>, DaemonError> {
        let roles = self.roles.list_roles()?;
        let mut out = Vec::with_capacity(roles.len());
        for role in roles {
            let health = self.compute_role_health(&role)?;
            out.push(RoleWithHealth { role, health });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_lines)]
    fn prevalidate_admin_action_payload(&self, action: &AdminAction) -> Result<(), DaemonError> {
        match action.action {
            AdminActionKind::RoleUpdate => {
                let humans = action
                    .payload
                    .get("escalation_human_dids")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        DaemonError::Validation(
                            "ROLE_UPDATE payload requires 'escalation_human_dids' array."
                                .to_owned(),
                        )
                    })?;
                if humans.is_empty() {
                    return Err(DaemonError::Validation(
                        "ROLE_UPDATE 'escalation_human_dids' must not be empty.".to_owned(),
                    ));
                }
                for v in humans {
                    if v.as_str().is_none() {
                        return Err(DaemonError::Validation(
                            "All 'escalation_human_dids' entries must be strings.".to_owned(),
                        ));
                    }
                }
                if let Some(v) = action.payload.get("quorum_required")
                    && !v.is_null()
                    && v.as_u64().and_then(|q| u32::try_from(q).ok()).is_none()
                {
                    return Err(DaemonError::Validation(
                        "'quorum_required' must be a positive integer.".to_owned(),
                    ));
                }
                if let Some(v) = action.payload.get("escalation_ttl") {
                    match v {
                        Value::Null => {}
                        Value::String(s) => {
                            parse_duration_to_seconds(s).map_err(|e| {
                                DaemonError::Validation(format!("Invalid escalation_ttl '{s}': {e}"))
                            })?;
                        }
                        _ => {
                            return Err(DaemonError::Validation(
                                "'escalation_ttl' must be a duration string or null.".to_owned(),
                            ));
                        }
                    }
                }
                Ok(())
            }
            AdminActionKind::PeerTrust => {
                if !is_valid_did(&action.target) {
                    return Err(DaemonError::Validation(format!(
                        "PEER_TRUST target '{}' must be a valid did:key.",
                        action.target
                    )));
                }
                let op = action
                    .payload
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("UPSERT")
                    .to_ascii_uppercase();
                match op.as_str() {
                    "REVOKE" | "REMOVE" => Ok(()),
                    "UPSERT" | "TRUST" => {
                        let existing = self.peer_trust.get_peer(&action.target)?;
                        let org_namespace = action
                            .payload
                            .get("org_namespace")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                            .or_else(|| existing.as_ref().map(|e| e.org_namespace.clone()))
                            .ok_or_else(|| {
                                DaemonError::Validation(
                                    "PEER_TRUST UPSERT requires 'org_namespace'.".to_owned(),
                                )
                            })?;
                        if !is_valid_org_uri(&org_namespace) {
                            return Err(DaemonError::Validation(format!(
                                "Invalid org_namespace '{org_namespace}'."
                            )));
                        }
                        if let Some(ep_val) = action.payload.get("endpoint") {
                            match ep_val {
                                Value::Null => {}
                                Value::String(ep) => {
                                    if !is_valid_peer_endpoint_url(ep) {
                                        return Err(DaemonError::Validation(format!(
                                            "Blocked peer endpoint URL '{ep}' by PORTUS-SEC-003."
                                        )));
                                    }
                                }
                                _ => {
                                    return Err(DaemonError::Validation(
                                        "'endpoint' must be a URL string or null.".to_owned(),
                                    ));
                                }
                            }
                        }
                        Ok(())
                    }
                    other => Err(DaemonError::Validation(format!(
                        "Unsupported PEER_TRUST operation '{other}'. Expected UPSERT, TRUST, REVOKE, or REMOVE."
                    ))),
                }
            }
            AdminActionKind::KeyRotate => {
                if !is_valid_did(&action.target) {
                    return Err(DaemonError::Validation(format!(
                        "KEY_ROTATE target '{}' must be a valid did:key.",
                        action.target
                    )));
                }
                let new_did = action
                    .payload
                    .get("new_did")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        DaemonError::Validation("KEY_ROTATE payload requires 'new_did'.".to_owned())
                    })?;
                if !is_valid_did(new_did) || new_did == action.target {
                    return Err(DaemonError::Validation(format!(
                        "Invalid KEY_ROTATE 'new_did' '{new_did}'."
                    )));
                }
                if let Some(vf) = action.payload.get("valid_from").and_then(Value::as_str)
                    && parse_rfc3339_utc(vf).is_none()
                {
                    return Err(DaemonError::Validation(format!(
                        "Invalid KEY_ROTATE 'valid_from' RFC 3339 timestamp '{vf}'."
                    )));
                }
                Ok(())
            }
        }
    }

    /// Verifies, audits, and executes a signed `AdminAction` (`ROLE_UPDATE`, `PEER_TRUST`, or
    /// `KEY_ROTATE`).
    ///
    /// # Errors
    /// Returns `DaemonError` if verification, authorization, payload validation, or persistence fails.
    #[allow(clippy::too_many_lines)]
    pub fn execute_admin_action(
        &self,
        action: &AdminAction,
        request_id: &str,
        now_iso: Option<&str>,
    ) -> Result<Value, DaemonError> {
        let now_str = now_iso.map_or_else(|| Utc::now().to_rfc3339(), ToOwned::to_owned);
        // Validate payload structure BEFORE recording ALLOWED / consuming replay receipt
        // (`FINDING-HITL-02`) so malformed payloads never leave a false ALLOWED audit record.
        self.prevalidate_admin_action_payload(action)?;
        self.verify_and_record_admin_action(action, request_id, Some(&now_str))?;

        match action.action {
            AdminActionKind::RoleUpdate => {
                let new_humans: Vec<String> = action
                    .payload
                    .get("escalation_human_dids")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        DaemonError::Validation(
                            "ROLE_UPDATE payload requires 'escalation_human_dids' array."
                                .to_owned(),
                        )
                    })?
                    .iter()
                    .map(|v| {
                        v.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                            DaemonError::Validation(
                                "All 'escalation_human_dids' entries must be strings.".to_owned(),
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let quorum_required = match action.payload.get("quorum_required") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let q = v.as_u64().ok_or_else(|| {
                            DaemonError::Validation(
                                "'quorum_required' must be a positive integer.".to_owned(),
                            )
                        })?;
                        let q32 = u32::try_from(q).map_err(|_| {
                            DaemonError::Validation("'quorum_required' out of range.".to_owned())
                        })?;
                        Some(q32)
                    }
                };
                let escalation_ttl = match action.payload.get("escalation_ttl") {
                    None => None,
                    Some(Value::Null) => Some(None),
                    Some(Value::String(s)) => Some(Some(s.clone())),
                    Some(_) => {
                        return Err(DaemonError::Validation(
                            "'escalation_ttl' must be a duration string or null.".to_owned(),
                        ));
                    }
                };
                let updated = self.hot_swap_role_humans_with_ttl(
                    &action.target,
                    new_humans,
                    quorum_required,
                    escalation_ttl,
                    Some(&now_str),
                )?;
                Ok(json!({
                    "action": "ROLE_UPDATE",
                    "role": updated,
                }))
            }
            AdminActionKind::PeerTrust => {
                if !is_valid_did(&action.target) {
                    return Err(DaemonError::Validation(format!(
                        "PEER_TRUST target '{}' must be a valid did:key.",
                        action.target
                    )));
                }
                let op = action
                    .payload
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("UPSERT")
                    .to_ascii_uppercase();
                match op.as_str() {
                    "REVOKE" => {
                        self.peer_trust.revoke_peer(&action.target)?;
                        Ok(json!({
                            "action": "PEER_TRUST",
                            "operation": "REVOKE",
                            "peer_did": action.target,
                            "status": "REVOKED",
                        }))
                    }
                    "REMOVE" => {
                        self.peer_trust.remove_peer(&action.target)?;
                        Ok(json!({
                            "action": "PEER_TRUST",
                            "operation": "REMOVE",
                            "peer_did": action.target,
                            "removed": true,
                        }))
                    }
                    "UPSERT" | "TRUST" => {
                        let existing = self.peer_trust.get_peer(&action.target)?;
                        let org_namespace = action
                            .payload
                            .get("org_namespace")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                            .or_else(|| existing.as_ref().map(|e| e.org_namespace.clone()))
                            .ok_or_else(|| {
                                DaemonError::Validation(
                                    "PEER_TRUST UPSERT requires 'org_namespace'.".to_owned(),
                                )
                            })?;
                        if !is_valid_org_uri(&org_namespace) {
                            return Err(DaemonError::Validation(format!(
                                "Invalid org_namespace '{org_namespace}'."
                            )));
                        }
                        let pk_bytes = did_to_public_key(&action.target).map_err(|_| {
                            DaemonError::Validation(format!(
                                "Cannot decode public key from peer_did '{}'.",
                                action.target
                            ))
                        })?;
                        let root_public_key = hex::encode(pk_bytes);
                        if let Some(explicit_pk) =
                            action.payload.get("root_public_key").and_then(Value::as_str)
                            && !key_matches_did(explicit_pk, &action.target)
                        {
                            return Err(DaemonError::Validation(
                                "PEER_TRUST 'root_public_key' does not match target peer_did."
                                    .to_owned(),
                            ));
                        }
                        let endpoint = match action.payload.get("endpoint") {
                            Some(Value::String(ep)) => {
                                if !is_valid_peer_endpoint_url(ep) {
                                    return Err(DaemonError::Validation(format!(
                                        "Blocked peer endpoint URL '{ep}' by PORTUS-SEC-003."
                                    )));
                                }
                                Some(ep.clone())
                            }
                            Some(Value::Null) => None,
                            None => existing.as_ref().and_then(|e| e.endpoint.clone()),
                            Some(_) => {
                                return Err(DaemonError::Validation(
                                    "'endpoint' must be a URL string or null.".to_owned(),
                                ));
                            }
                        };
                        let role_uris = match action.payload.get("role_uris") {
                            Some(Value::Array(arr)) => arr
                                .iter()
                                .map(|v| {
                                    v.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                                        DaemonError::Validation(
                                            "All 'role_uris' entries must be strings.".to_owned(),
                                        )
                                    })
                                })
                                .collect::<Result<Vec<_>, _>>()?,
                            None => existing.as_ref().map_or_else(Vec::new, |e| e.role_uris.clone()),
                            Some(_) => {
                                return Err(DaemonError::Validation(
                                    "'role_uris' must be an array of strings.".to_owned(),
                                ));
                            }
                        };
                        let status = match action
                            .payload
                            .get("status")
                            .and_then(Value::as_str)
                            .unwrap_or("TRUSTED")
                            .to_ascii_uppercase()
                            .as_str()
                        {
                            "TRUSTED" => PeerTrustStatus::Trusted,
                            "PENDING" => PeerTrustStatus::Pending,
                            "REVOKED" => PeerTrustStatus::Revoked,
                            other => {
                                return Err(DaemonError::Validation(format!(
                                    "Invalid peer trust status '{other}'."
                                )));
                            }
                        };
                        let mirror_grant = action
                            .payload
                            .get("mirror_grant")
                            .and_then(Value::as_bool)
                            .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.mirror_grant));
                        let expires_at = match action.payload.get("expires_at") {
                            Some(Value::String(s)) => Some(s.clone()),
                            Some(Value::Null) => None,
                            None => existing.as_ref().and_then(|e| e.expires_at.clone()),
                            Some(_) => {
                                return Err(DaemonError::Validation(
                                    "'expires_at' must be an RFC 3339 string or null.".to_owned(),
                                ));
                            }
                        };
                        let rec = PeerTrustRecord {
                            peer_did: action.target.clone(),
                            org_namespace,
                            root_public_key,
                            role_uris,
                            endpoint,
                            status,
                            trusted_at: if status == PeerTrustStatus::Trusted {
                                Some(now_str)
                            } else {
                                existing.and_then(|e| e.trusted_at)
                            },
                            expires_at,
                            introduction_id: Some(action.actor_did.clone()),
                            mirror_grant,
                        };
                        self.peer_trust.upsert_peer(&rec)?;
                        Ok(json!({
                            "action": "PEER_TRUST",
                            "operation": op,
                            "peer": rec,
                        }))
                    }
                    other => Err(DaemonError::Validation(format!(
                        "Unsupported PEER_TRUST operation '{other}'. Expected UPSERT, TRUST, REVOKE, or REMOVE."
                    ))),
                }
            }
            AdminActionKind::KeyRotate => {
                if !is_valid_did(&action.target) {
                    return Err(DaemonError::Validation(format!(
                        "KEY_ROTATE target '{}' must be a valid did:key.",
                        action.target
                    )));
                }
                let new_did = action
                    .payload
                    .get("new_did")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        DaemonError::Validation("KEY_ROTATE payload requires 'new_did'.".to_owned())
                    })?;
                if !is_valid_did(new_did) {
                    return Err(DaemonError::Validation(format!(
                        "Invalid KEY_ROTATE 'new_did' '{new_did}'."
                    )));
                }
                if new_did == action.target {
                    return Err(DaemonError::Validation(
                        "KEY_ROTATE 'new_did' must differ from target 'old_did'.".to_owned(),
                    ));
                }
                let pk_bytes = did_to_public_key(new_did).map_err(|_| {
                    DaemonError::Validation(format!("Cannot decode public key from '{new_did}'."))
                })?;
                let new_pk_hex = hex::encode(pk_bytes);
                if let Some(explicit_pk) = action
                    .payload
                    .get("new_public_key_hex")
                    .and_then(Value::as_str)
                    && !key_matches_did(explicit_pk, new_did)
                {
                    return Err(DaemonError::Validation(
                        "KEY_ROTATE 'new_public_key_hex' does not match 'new_did'.".to_owned(),
                    ));
                }
                let valid_from = action
                    .payload
                    .get("valid_from")
                    .and_then(Value::as_str)
                    .unwrap_or(&now_str)
                    .to_owned();
                if parse_rfc3339_utc(&valid_from).is_none() {
                    return Err(DaemonError::Validation(format!(
                        "Invalid KEY_ROTATE 'valid_from' RFC 3339 timestamp '{valid_from}'."
                    )));
                }
                let rotation_sig = action
                    .payload
                    .get("rotation_signature")
                    .and_then(Value::as_str)
                    .map_or_else(|| Some(action.signature.clone()), |s| Some(s.to_owned()));

                let old_actor = self.actors.get_actor_by_did(&action.target)?.ok_or_else(|| {
                    DaemonError::NotFound(format!(
                        "Actor '{}' not found for KEY_ROTATE.",
                        action.target
                    ))
                })?;
                if self.actors.get_actor_by_did(new_did)?.is_some() {
                    return Err(DaemonError::Conflict(format!(
                        "KEY_ROTATE 'new_did' '{new_did}' is already registered as an actor."
                    )));
                }

                // Close existing key_history entries for old_did and deactivate old actor
                let old_keys = self.identity.get_keys_for_did(&action.target)?;
                for mut k in old_keys {
                    if k.valid_to.is_none() {
                        k.valid_to = Some(valid_from.clone());
                        k.rotation_signature.clone_from(&rotation_sig);
                        self.identity.record_key_history(&k)?;
                    }
                }
                self.actors.set_actor_active(&action.target, false)?;

                let new_actor = ActorNode {
                    did: new_did.to_owned(),
                    actor_type: old_actor.actor_type,
                    display_name: old_actor.display_name,
                    public_key_ed25519: new_pk_hex.clone(),
                    routing_endpoint: old_actor.routing_endpoint,
                    is_local: old_actor.is_local,
                    active: true,
                    created_at: valid_from.clone(),
                };
                self.actors.upsert_actor(&new_actor)?;

                let key_id = action
                    .payload
                    .get("key_id")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("rot_{}", Uuid::new_v4()), ToOwned::to_owned);
                let kind = match new_actor.actor_type {
                    ActorType::Human => KeyKind::Human,
                    ActorType::Agent => KeyKind::Agent,
                };
                self.identity.record_key_history(&KeyHistoryRecord {
                    key_id,
                    did: new_did.to_owned(),
                    kind,
                    public_key_hex: new_pk_hex,
                    valid_from,
                    valid_to: None,
                    rotation_signature: rotation_sig,
                })?;

                let affected_role_uris: Vec<String> = self
                    .roles
                    .list_roles()?
                    .into_iter()
                    .filter(|r| {
                        r.primary_agent_did == action.target
                            || r.escalation_human_dids.iter().any(|d| d == &action.target)
                    })
                    .map(|r| r.role_uri)
                    .collect();

                Ok(json!({
                    "action": "KEY_ROTATE",
                    "old_did": action.target,
                    "new_actor": new_actor,
                    "affected_role_uris": affected_role_uris,
                }))
            }
        }
    }

    /// Hot-swaps the human escalation pool (`escalation_human_dids` and `quorum_required`) on a
    /// `RoleContract` (Tier 2 PTO hot-swap), re-signing with `org_root_private_key` if configured.
    ///
    /// # Errors
    /// Returns `DaemonError` if the role does not exist or validation/signing fails.
    pub fn hot_swap_role_humans(
        &self,
        role_uri: &str,
        new_human_dids: Vec<String>,
        quorum_required: Option<u32>,
        now_iso: Option<&str>,
    ) -> Result<RoleContract, DaemonError> {
        self.hot_swap_role_humans_with_ttl(role_uri, new_human_dids, quorum_required, None, now_iso)
    }

    /// Hot-swaps the human escalation pool (`escalation_human_dids`, `quorum_required`, and
    /// optionally `escalation_ttl`) on a `RoleContract`, re-signing with `org_root_private_key`.
    ///
    /// # Errors
    /// Returns `DaemonError` if the role does not exist or validation/signing fails.
    pub fn hot_swap_role_humans_with_ttl(
        &self,
        role_uri: &str,
        new_human_dids: Vec<String>,
        quorum_required: Option<u32>,
        escalation_ttl: Option<Option<String>>,
        now_iso: Option<&str>,
    ) -> Result<RoleContract, DaemonError> {
        if new_human_dids.is_empty() {
            return Err(DaemonError::Validation(
                "hot_swap_role_humans requires at least one escalation human DID.".to_owned(),
            ));
        }
        let mut seen = HashSet::with_capacity(new_human_dids.len());
        for did in &new_human_dids {
            if !seen.insert(did.as_str()) {
                return Err(DaemonError::Validation(format!(
                    "Duplicate escalation human DID '{did}'."
                )));
            }
            let actor = self.actors.get_actor_by_did(did)?.ok_or_else(|| {
                DaemonError::Validation(format!("Escalation human '{did}' is not registered."))
            })?;
            if actor.actor_type != ActorType::Human || !actor.active {
                return Err(DaemonError::Validation(format!(
                    "Escalation actor '{did}' must be an active HUMAN."
                )));
            }
        }

        let mut role = self.get_verified_role(role_uri)?;
        let effective_quorum = quorum_required.unwrap_or(role.quorum_required);
        if effective_quorum < 1 || (effective_quorum as usize) > new_human_dids.len() {
            return Err(DaemonError::Validation(format!(
                "Invalid quorum_required ({effective_quorum}) for {} escalation human(s).",
                new_human_dids.len()
            )));
        }

        if let Some(ttl_update) = escalation_ttl {
            match ttl_update {
                None => {
                    role.policy.escalation_ttl = None;
                    role.policy.escalation_ttl_seconds = None;
                }
                Some(ref ttl_str) => {
                    let parsed = parse_duration_to_seconds(ttl_str).map_err(|e| {
                        DaemonError::Validation(format!("Invalid escalation_ttl '{ttl_str}': {e}"))
                    })?;
                    role.policy.escalation_ttl = Some(ttl_str.clone());
                    role.policy.escalation_ttl_seconds = parsed;
                }
            }
        }

        role.escalation_human_dids = new_human_dids;
        role.quorum_required = effective_quorum;
        role.updated_at = now_iso.map_or_else(|| Utc::now().to_rfc3339(), ToOwned::to_owned);

        let updated = if let Some(ref root_key) = self.org_root_private_key {
            sign_role_contract(&role, root_key)
                .map_err(|e| DaemonError::Validation(e.to_string()))?
        } else if self.enforce_signatures {
            return Err(DaemonError::Authentication(
                "Cannot re-sign RoleContract during hot_swap_role_humans: org_root_private_key is not configured."
                    .to_owned(),
            ));
        } else {
            role
        };
        self.roles.upsert_role(&updated)?;
        self.events.emit(DaemonEvent::RoleUpdated {
            role: Box::new(updated.clone()),
        });
        Ok(updated)
    }
}
