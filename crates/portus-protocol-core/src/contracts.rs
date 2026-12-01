//! Normative Portus Protocol `v0.1.0` wire contract types.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Normative core payload schema URIs.
pub const SCHEMA_FINANCIAL_COMMITMENT: &str = "schema://core/financial-commitment/v1";
pub const SCHEMA_SCHEDULE_SLOT: &str = "schema://core/schedule-slot/v1";
pub const SCHEMA_DELIVERABLE_HANDOFF: &str = "schema://core/deliverable-handoff/v1";
pub const SCHEMA_TASK_NEGOTIATION: &str = "schema://core/task-negotiation/v1";

/// Semantic intent verbs carried on `IntentPacket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum IntentVerb {
    Propose,
    Commit,
    Escalate,
    Resolve,
    Reject,
    Query,
}

impl IntentVerb {
    /// All valid `IntentVerb` variants.
    pub const ALL: [Self; 6] = [
        Self::Propose,
        Self::Commit,
        Self::Escalate,
        Self::Resolve,
        Self::Reject,
        Self::Query,
    ];

    /// Parses an `IntentVerb` from its uppercase wire string.
    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "PROPOSE" => Some(Self::Propose),
            "COMMIT" => Some(Self::Commit),
            "ESCALATE" => Some(Self::Escalate),
            "RESOLVE" => Some(Self::Resolve),
            "REJECT" => Some(Self::Reject),
            "QUERY" => Some(Self::Query),
            _ => None,
        }
    }

    /// Returns the uppercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Propose => "PROPOSE",
            Self::Commit => "COMMIT",
            Self::Escalate => "ESCALATE",
            Self::Resolve => "RESOLVE",
            Self::Reject => "REJECT",
            Self::Query => "QUERY",
        }
    }
}

impl std::fmt::Display for IntentVerb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolution outcome carried on `RESOLVE` packets, `ResolutionEnvelope`, and `A2HDecisionControl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ResolvesToIntent {
    Commit,
    Propose,
    Reject,
}

impl ResolvesToIntent {
    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "COMMIT" => Some(Self::Commit),
            "PROPOSE" => Some(Self::Propose),
            "REJECT" => Some(Self::Reject),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "COMMIT",
            Self::Propose => "PROPOSE",
            Self::Reject => "REJECT",
        }
    }
}

/// Actor classification (`HUMAN` or `AGENT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ActorType {
    Human,
    Agent,
}

/// Registered actor identity on a Portus node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorNode {
    pub did: String,
    pub actor_type: ActorType,
    pub display_name: String,
    pub public_key_ed25519: String,
    pub routing_endpoint: String,
    pub is_local: bool,
    pub active: bool,
    pub created_at: String,
}

/// Deterministic role policy boundaries evaluated by the gatekeeper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RolePolicy {
    pub allowed_namespaces: Vec<String>,
    pub allowed_intents: Vec<IntentVerb>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_autonomous_spend_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_schedule_shift_minutes: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_autonomous_hops: Option<u32>,
    pub require_human_on_external_commit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_cel_expression: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalation_ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalation_ttl_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intermediary_agent_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advertise: Option<bool>,
}

/// Signed organization role contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleContract {
    pub role_uri: String,
    pub org_namespace: String,
    pub primary_agent_did: String,
    pub escalation_human_dids: Vec<String>,
    pub quorum_required: u32,
    pub policy: RolePolicy,
    pub updated_at: String,
    pub org_root_signature: String,
}

/// Scoped resource/intent grant inside a UCAN `CapabilityClaim`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityAttenuation {
    pub with: String,
    pub can: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb: Option<Map<String, Value>>,
}

/// Signed UCAN capability claim with optional bounded `prf` delegation chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilityClaim {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub role_uri: String,
    pub att: Vec<CapabilityAttenuation>,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prf: Option<Vec<String>>,
    pub sig: String,
}

/// State delta patch operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PatchOperation {
    Merge,
    Replace,
    Append,
}

/// Trust proof classification attached by the gatekeeper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustProofType {
    OrgInternal,
    KnownPeer,
    IntroToken,
    LegacyBridge,
}

/// Attention firewall urgency level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum A2HUrgency {
    CriticalInterrupt,
    NextBreak,
    AmbientDigest,
}

/// Interactive human decision control on an escalation card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A2HDecisionControl {
    pub action_id: String,
    pub label: String,
    pub resolves_to_intent: ResolvesToIntent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_payload_override: Option<Map<String, Value>>,
}

/// Attention firewall presentation metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A2HPresentationSpec {
    pub urgency: A2HUrgency,
    pub headline: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_controls: Option<Vec<A2HDecisionControl>>,
}

/// Sender routing and authority fields on `IntentPacket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketSender {
    pub actor_did: String,
    pub on_behalf_of_role: String,
    pub capability_token: String,
}

/// Target routing fields on `IntentPacket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketTarget {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_did: Option<String>,
}

/// Optimistic concurrency and threadless state context on `IntentPacket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateContext {
    pub state_uri: String,
    pub parent_packet_id: Option<String>,
    pub state_version: u64,
    pub hop_count: u32,
}

/// Typed payload envelope on `IntentPacket`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketPayload {
    pub schema_uri: String,
    pub patch_op: PatchOperation,
    pub data: Map<String, Value>,
}

/// Gatekeeper trust proof attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustProof {
    #[serde(rename = "type")]
    pub proof_type: TrustProofType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_token: Option<String>,
}

/// Deterministic gatekeeper metadata on `IntentPacket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatekeeperMetadata {
    pub within_role_policy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breach_reasons: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_proof: Option<TrustProof>,
}

/// Normative signed `IntentPacket` wire envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentPacket {
    pub packet_id: String,
    pub protocol_version: String,
    pub timestamp: String,
    pub sender: PacketSender,
    pub target: PacketTarget,
    pub state_context: StateContext,
    pub intent: IntentVerb,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolves_to_intent: Option<ResolvesToIntent>,
    pub payload: PacketPayload,
    pub gatekeeper: GatekeeperMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a2h_presentation: Option<A2HPresentationSpec>,
    pub signature: String,
}

/// Peer trust lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PeerTrustStatus {
    Pending,
    Trusted,
    Revoked,
}

/// Publicly advertised role manifest (`FINDING-03`: intentionally omits `quorum_required`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvertisedRoleManifest {
    pub role_uri: String,
    pub primary_agent_did: String,
    pub allowed_intents: Vec<IntentVerb>,
    pub allowed_namespaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_schemas: Option<Vec<String>>,
}

/// Publicly advertised payload schema manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvertisedSchemaManifest {
    pub schema_uri: String,
    pub name: String,
    pub sha256: String,
    pub declarative: bool,
}

/// Signed cryptographic introduction token for cross-org federation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionToken {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub org_namespace: String,
    pub role_uris: Vec<String>,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prf: Option<Vec<String>>,
    pub sig: String,
}

/// Key history entry on `NodeIdentityDocument`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeKeyHistoryEntry {
    pub did: String,
    pub public_key_hex: String,
    pub valid_from: String,
    pub valid_to: Option<String>,
}

/// Signed node identity document returned by `GET /v1/node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentityDocument {
    pub node_did: String,
    pub org_namespace: String,
    pub protocol_version: String,
    pub root_public_key: String,
    pub key_history: Vec<NodeKeyHistoryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_features: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advertised_roles: Option<Vec<AdvertisedRoleManifest>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schemas: Option<Vec<AdvertisedSchemaManifest>>,
    pub signature: String,
}

/// Signed zero-custody human resolution envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolutionEnvelope {
    pub state_uri: String,
    pub human_did: String,
    pub action_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolves_to_intent: Option<ResolvesToIntent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_override: Option<Map<String, Value>>,
    pub timestamp: String,
    pub signature: String,
}

/// Signed administrative action kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdminActionKind {
    RoleUpdate,
    PeerTrust,
    KeyRotate,
}

/// Signed administrative action with 5-minute replay window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminAction {
    pub actor_did: String,
    pub action: AdminActionKind,
    pub target: String,
    pub payload: Map<String, Value>,
    pub timestamp: String,
    pub signature: String,
}

/// Signed root key rotation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRotationRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub old_root_did: String,
    pub new_root_did: String,
    pub new_root_public_key_hex: String,
    pub valid_from: String,
    pub signature: String,
}

/// Signed actor key rotation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorRotationRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub old_did: String,
    pub new_did: String,
    pub new_public_key_hex: String,
    pub valid_from: String,
    pub signature: String,
}

/// Scope of a signed revocation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RevocationScope {
    All,
    Role,
    Capability,
}

/// Signed revocation record for actors, roles, or capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub revocation_id: String,
    pub scope: RevocationScope,
    pub target: String,
    pub issuer_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub revoked_at: String,
    pub signature: String,
}

/// Untrusted store-and-forward relay envelope type (`ADR-023`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelayEnvelopeType {
    Packet,
    MirrorPage,
    Introduction,
}

/// Default and maximum bounds for untrusted relay operations (`ADR-023`).
pub const DEFAULT_RELAY_TTL_SECONDS: u64 = 3_600;
pub const MAX_RELAY_TTL_SECONDS: u64 = 86_400;
pub const DEFAULT_RELAY_PULL_LIMIT: u32 = 50;
pub const MAX_RELAY_PULL_LIMIT: u32 = 100;
pub const MAX_RELAY_PULL_CLOCK_SKEW_SECONDS: i64 = 60;

/// Stored relay envelope returned by `POST /v1/relay/pull`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayEnvelope {
    pub envelope_id: String,
    pub recipient_did: String,
    pub envelope_type: RelayEnvelopeType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_did: Option<String>,
    pub payload: Map<String, Value>,
    pub enqueued_at: String,
    pub expires_at: String,
}

/// Enqueue request submitted to `POST /v1/relay/enqueue`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayEnqueueRequest {
    pub recipient_did: String,
    pub envelope_type: RelayEnvelopeType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_did: Option<String>,
    pub payload: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// Signed pull request submitted to `POST /v1/relay/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPullRequest {
    pub recipient_did: String,
    pub timestamp: String,
    pub nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack_ids: Option<Vec<String>>,
    pub signature: String,
}

/// Response returned by `POST /v1/relay/pull`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayPullResponse {
    pub recipient_did: String,
    pub envelopes: Vec<RelayEnvelope>,
    pub remaining: usize,
    pub acked_count: usize,
}

/// Lifecycle status of a `state_objects` or `mirrored_states` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum StateObjectStatus {
    Negotiating,
    Escalated,
    Committed,
    Rejected,
}

impl StateObjectStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Negotiating => "NEGOTIATING",
            Self::Escalated => "ESCALATED",
            Self::Committed => "COMMITTED",
            Self::Rejected => "REJECTED",
        }
    }

    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "NEGOTIATING" => Some(Self::Negotiating),
            "ESCALATED" => Some(Self::Escalated),
            "COMMITTED" => Some(Self::Committed),
            "REJECTED" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Materialized state object wire record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateObjectRecord {
    pub state_uri: String,
    pub org_namespace: String,
    pub schema_uri: String,
    pub owner_role_uri: String,
    pub current_version: u64,
    pub status: StateObjectStatus,
    pub materialized_state: Map<String, Value>,
    pub last_packet_id: String,
    pub updated_at: String,
}

/// Quorum progress metadata for an escalated Attention Deck card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeckQuorumStatus {
    pub required: u32,
    pub collected: usize,
    pub approved_by_dids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_action_id: Option<String>,
}

/// Escalation TTL status metadata for an Attention Deck card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeckTtlStatus {
    pub escalated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_seconds: Option<i64>,
}

/// Additive hydrated Attention Deck card combining `StateObjectRecord` with A2H presentation,
/// policy breach reasons, governing escalation humans, quorum progress, and TTL status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HydratedDeckCard {
    #[serde(flatten)]
    pub state: StateObjectRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a2h_presentation: Option<A2HPresentationSpec>,
    pub breach_reasons: Vec<String>,
    pub escalation_human_dids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intermediary_agent_did: Option<String>,
    pub quorum: DeckQuorumStatus,
    pub ttl: DeckTtlStatus,
}
