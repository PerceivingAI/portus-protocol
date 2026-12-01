//! `StateLedgerRepository`: ACID state transitions, optimistic concurrency, quorum approvals,
//! and verified cross-org mirrored states/ledgers.

use portus_protocol_core::canonical::canonicalize_json;
use portus_protocol_core::contracts::{
    A2HPresentationSpec, GatekeeperMetadata, IntentPacket, IntentVerb, PacketPayload,
    PatchOperation, ResolvesToIntent,
};
use portus_protocol_core::validation::extract_org_from_state_uri;
use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::db::{DatabaseManager, StorageError};

/// Lifecycle status of a `state_objects` or `mirrored_states` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Materialized state object row.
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

/// Read-only mirrored state record owned by a remote peer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirroredStateRecord {
    pub state_uri: String,
    pub org_namespace: String,
    pub schema_uri: String,
    pub owner_role_uri: String,
    pub peer_did: String,
    pub current_version: u64,
    pub status: StateObjectStatus,
    pub materialized_state: Map<String, Value>,
    pub last_packet_id: String,
    pub state_digest: String,
    pub mirrored_at: String,
}

/// Immutable ledger entry stored in `intent_ledger` or `mirrored_ledger`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentLedgerEntry {
    pub packet_id: String,
    pub state_uri: String,
    pub parent_packet_id: Option<String>,
    pub state_version: u64,
    pub sender_actor_did: String,
    pub sender_role_uri: String,
    pub target_role_uri: Option<String>,
    pub intent: IntentVerb,
    pub payload: PacketPayload,
    pub gatekeeper: GatekeeperMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a2h_presentation: Option<A2HPresentationSpec>,
    pub signature: String,
    pub timestamp: String,
    /// Original sender-signed `IntentPacket` before policy enforcement downgrades.
    pub packet: IntentPacket,
}

/// Lightweight state head summary with canonical SHA-256 `state_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateHead {
    pub state_uri: String,
    pub current_version: u64,
    pub last_packet_id: String,
    pub state_digest: String,
}

/// Multi-human quorum approval record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumApprovalRecord {
    pub state_uri: String,
    pub escalation_packet_id: String,
    pub human_did: String,
    pub action_id: String,
    pub action_label: String,
    pub resolves_to_intent: ResolvesToIntent,
    pub resolve_packet_id: String,
    pub signature: String,
    pub approved_at: String,
}

/// Active escalation cycle anchor information.
#[derive(Debug, Clone)]
pub struct EscalationCycleInfo {
    pub root_escalation_packet_id: String,
    pub escalated_at: String,
    pub a2h_presentation: Option<A2HPresentationSpec>,
}

fn is_forbidden_key(k: &str) -> bool {
    matches!(k, "__proto__" | "constructor" | "prototype")
}

fn sanitize_value(v: &Value) -> Value {
    match v {
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_value).collect()),
        Value::Object(map) => Value::Object(strip_forbidden_keys(map)),
        other => other.clone(),
    }
}

fn strip_forbidden_keys(obj: &Map<String, Value>) -> Map<String, Value> {
    let mut clean = Map::new();
    for (k, v) in obj {
        if is_forbidden_key(k) {
            continue;
        }
        clean.insert(k.clone(), sanitize_value(v));
    }
    clean
}

/// Applies a `PatchOperation` (`REPLACE`, `MERGE`, or `APPEND`) while stripping forbidden keys.
#[must_use]
pub fn apply_state_patch(
    existing: Option<&Map<String, Value>>,
    patch_op: PatchOperation,
    delta: &Map<String, Value>,
) -> Map<String, Value> {
    let Some(prev) = existing else {
        return strip_forbidden_keys(delta);
    };
    match patch_op {
        PatchOperation::Replace => strip_forbidden_keys(delta),
        PatchOperation::Merge => {
            let mut merged = strip_forbidden_keys(prev);
            for (k, val) in delta {
                if is_forbidden_key(k) {
                    continue;
                }
                if let (Some(Value::Object(prev_sub)), Value::Object(delta_sub)) =
                    (merged.get(k), val)
                {
                    let nested = apply_state_patch(Some(prev_sub), PatchOperation::Merge, delta_sub);
                    merged.insert(k.clone(), Value::Object(nested));
                } else {
                    merged.insert(k.clone(), sanitize_value(val));
                }
            }
            merged
        }
        PatchOperation::Append => {
            let mut updated = strip_forbidden_keys(prev);
            for (k, val) in delta {
                if is_forbidden_key(k) {
                    continue;
                }
                match (updated.get(k), val) {
                    (Some(Value::Array(curr)), Value::Array(add)) => {
                        let mut combined = curr.clone();
                        combined.extend(add.iter().map(sanitize_value));
                        updated.insert(k.clone(), Value::Array(combined));
                    }
                    (Some(Value::Array(curr)), other) => {
                        let mut combined = curr.clone();
                        combined.push(sanitize_value(other));
                        updated.insert(k.clone(), Value::Array(combined));
                    }
                    _ => {
                        updated.insert(k.clone(), sanitize_value(val));
                    }
                }
            }
            updated
        }
    }
}

/// Computes the canonical RFC 8785 SHA-256 `state_digest` of a materialized state object.
///
/// # Errors
/// Returns `StorageError` if JCS canonicalization fails.
pub fn compute_state_digest(materialized_state: &Map<String, Value>) -> Result<String, StorageError> {
    let canon = canonicalize_json(&Value::Object(materialized_state.clone()))
        .map_err(|e| StorageError::Conflict(e.to_string()))?;
    Ok(hex::encode(Sha256::digest(canon.as_bytes())))
}

const fn map_intent_to_status(
    intent: IntentVerb,
    resolves_to_intent: Option<ResolvesToIntent>,
    override_status: Option<StateObjectStatus>,
) -> StateObjectStatus {
    if let Some(ov) = override_status {
        return ov;
    }
    match intent {
        IntentVerb::Propose | IntentVerb::Query => StateObjectStatus::Negotiating,
        IntentVerb::Escalate => StateObjectStatus::Escalated,
        IntentVerb::Commit => StateObjectStatus::Committed,
        IntentVerb::Resolve => match resolves_to_intent {
            Some(ResolvesToIntent::Reject) => StateObjectStatus::Rejected,
            Some(ResolvesToIntent::Propose) => StateObjectStatus::Negotiating,
            Some(ResolvesToIntent::Commit) | None => StateObjectStatus::Committed,
        },
        IntentVerb::Reject => StateObjectStatus::Rejected,
    }
}

type StateObjectRow = (
    String,
    String,
    String,
    String,
    u64,
    String,
    String,
    String,
    String,
);

type MirroredStateRow = (
    String,
    String,
    String,
    String,
    String,
    u64,
    String,
    String,
    String,
    String,
    String,
);

/// Atomic quorum table mutation executed inside `apply_packet_transaction_with_quorum`'s
/// `BEGIN IMMEDIATE` transaction.
#[derive(Debug, Clone)]
pub enum QuorumTxAction {
    /// Insert a single human quorum approval record.
    Record(QuorumApprovalRecord),
    /// Clear prior approvals for an escalation cycle and insert a terminal record (e.g. `TTL_EXPIRED`).
    ClearAndRecord {
        state_uri: String,
        escalation_packet_id: String,
        record: QuorumApprovalRecord,
    },
}

/// Repository managing `state_objects`, `intent_ledger`, `escalation_quorum_approvals`,
/// `mirrored_states`, and `mirrored_ledger`.
#[derive(Debug, Clone)]
pub struct StateLedgerRepository {
    db: DatabaseManager,
}

impl StateLedgerRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Returns true iff `packet_id` already exists in `intent_ledger`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn has_packet_id(&self, packet_id: &str) -> Result<bool, StorageError> {
        self.db.with_conn(|conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM intent_ledger WHERE packet_id = ?1",
                    params![packet_id],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Executes an ACID state transition (`BEGIN IMMEDIATE`) enforcing optimistic concurrency,
    /// causal parent pointer linkage, `QUERY` non-mutation, and immutable `packet_json` archival.
    ///
    /// # Errors
    /// Returns `StorageError` on concurrency conflict, parent mismatch, query error, or DB error.
    pub fn apply_packet_transaction(
        &self,
        enforced_packet: &IntentPacket,
        original_packet: &IntentPacket,
        owner_role_uri: &str,
        target_status: Option<StateObjectStatus>,
    ) -> Result<(StateObjectRecord, IntentLedgerEntry), StorageError> {
        self.apply_packet_transaction_with_quorum(
            enforced_packet,
            original_packet,
            owner_role_uri,
            target_status,
            None,
        )
    }

    /// Executes an ACID state transition (`BEGIN IMMEDIATE`) together with an optional atomic
    /// `QuorumTxAction` inside the same `SQLite` transaction.
    ///
    /// # Errors
    /// Returns `StorageError` on concurrency conflict, parent mismatch, replay, query error, or DB error.
    #[allow(clippy::too_many_lines)]
    pub fn apply_packet_transaction_with_quorum(
        &self,
        enforced_packet: &IntentPacket,
        original_packet: &IntentPacket,
        owner_role_uri: &str,
        target_status: Option<StateObjectStatus>,
        quorum_action: Option<&QuorumTxAction>,
    ) -> Result<(StateObjectRecord, IntentLedgerEntry), StorageError> {
        let state_uri = &enforced_packet.state_context.state_uri;
        let org_namespace = extract_org_from_state_uri(state_uri).ok_or_else(|| {
            StorageError::Conflict(format!("Invalid state_uri '{state_uri}'."))
        })?;

        self.db.transaction(|tx| {
            let duplicate: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM intent_ledger WHERE packet_id = ?1",
                    params![enforced_packet.packet_id],
                    |r| r.get(0),
                )
                .optional()?;
            if duplicate.is_some() {
                return Err(StorageError::Replay(format!(
                    "Duplicate packet_id '{}' already recorded in intent_ledger.",
                    enforced_packet.packet_id
                )));
            }

            let existing: Option<(String, String, u64, String, String, String)> = tx
                .query_row(
                    "SELECT schema_uri, owner_role_uri, current_version, status, materialized_state_json, last_packet_id
                     FROM state_objects WHERE state_uri = ?1",
                    params![state_uri],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;

            let current_version = existing.as_ref().map_or(0, |e| e.2);
            let expected_version = current_version + 1;
            let received_version = enforced_packet.state_context.state_version;

            if received_version != expected_version {
                return Err(StorageError::OptimisticConcurrency {
                    state_uri: state_uri.clone(),
                    expected_version,
                    received_version,
                });
            }

            match (&existing, &enforced_packet.state_context.parent_packet_id) {
                (None, Some(_)) => {
                    return Err(StorageError::OptimisticConcurrency {
                        state_uri: state_uri.clone(),
                        expected_version,
                        received_version,
                    });
                }
                (Some(ex), parent) if parent.as_deref() != Some(ex.5.as_str()) => {
                    return Err(StorageError::CausalParentMismatch {
                        state_uri: state_uri.clone(),
                        expected_parent: ex.5.clone(),
                        received_parent: parent.clone().unwrap_or_else(|| "null".to_owned()),
                    });
                }
                _ => {}
            }

            if existing.is_none() && enforced_packet.intent == IntentVerb::Query {
                return Err(StorageError::Query(format!(
                    "QUERY rejected: state object '{state_uri}' does not exist."
                )));
            }

            let previous_state: Option<Map<String, Value>> = match &existing {
                Some(ex) => Some(serde_json::from_str(&ex.4)?),
                None => None,
            };

            let is_non_mutating_resolve_reject = enforced_packet.intent == IntentVerb::Resolve
                && enforced_packet.resolves_to_intent == Some(ResolvesToIntent::Reject);

            let next_state = if (matches!(
                enforced_packet.intent,
                IntentVerb::Reject | IntentVerb::Query
            ) || is_non_mutating_resolve_reject)
                && let Some(prev) = &previous_state
            {
                prev.clone()
            } else {
                apply_state_patch(
                    previous_state.as_ref(),
                    enforced_packet.payload.patch_op,
                    &enforced_packet.payload.data,
                )
            };

            let next_status = if enforced_packet.intent == IntentVerb::Query {
                existing
                    .as_ref()
                    .and_then(|ex| StateObjectStatus::from_wire(&ex.3))
                    .unwrap_or(StateObjectStatus::Negotiating)
            } else {
                map_intent_to_status(
                    enforced_packet.intent,
                    enforced_packet.resolves_to_intent,
                    target_status,
                )
            };

            let schema_uri = if (matches!(
                enforced_packet.intent,
                IntentVerb::Query | IntentVerb::Reject
            ) || is_non_mutating_resolve_reject)
                && let Some(ex) = &existing
            {
                ex.0.clone()
            } else {
                enforced_packet.payload.schema_uri.clone()
            };

            let effective_owner_role = existing
                .as_ref()
                .map_or_else(|| owner_role_uri.to_owned(), |ex| ex.1.clone());

            let next_state_json = serde_json::to_string(&next_state)?;
            tx.execute(
                "INSERT INTO state_objects (state_uri, org_namespace, schema_uri, owner_role_uri, current_version, status, materialized_state_json, last_packet_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(state_uri) DO UPDATE SET
                   schema_uri = excluded.schema_uri,
                   owner_role_uri = excluded.owner_role_uri,
                   current_version = excluded.current_version,
                   status = excluded.status,
                   materialized_state_json = excluded.materialized_state_json,
                   last_packet_id = excluded.last_packet_id,
                   updated_at = excluded.updated_at",
                params![
                    state_uri,
                    org_namespace,
                    schema_uri,
                    effective_owner_role,
                    expected_version,
                    next_status.as_str(),
                    next_state_json,
                    enforced_packet.packet_id,
                    enforced_packet.timestamp,
                ],
            )?;

            let payload_json = serde_json::to_string(&enforced_packet.payload)?;
            let gatekeeper_json = serde_json::to_string(&enforced_packet.gatekeeper)?;
            let a2h_json = enforced_packet
                .a2h_presentation
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let original_packet_json = serde_json::to_string(original_packet)?;

            tx.execute(
                "INSERT INTO intent_ledger (packet_id, state_uri, parent_packet_id, state_version, sender_actor_did, sender_role_uri, target_role_uri, intent, payload_json, gatekeeper_json, a2h_presentation_json, signature, timestamp, packet_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    enforced_packet.packet_id,
                    state_uri,
                    enforced_packet.state_context.parent_packet_id,
                    expected_version,
                    enforced_packet.sender.actor_did,
                    enforced_packet.sender.on_behalf_of_role,
                    enforced_packet.target.role_uri,
                    enforced_packet.intent.as_str(),
                    payload_json,
                    gatekeeper_json,
                    a2h_json,
                    enforced_packet.signature,
                    enforced_packet.timestamp,
                    original_packet_json,
                ],
            )?;

            if let Some(action) = quorum_action {
                match action {
                    QuorumTxAction::Record(rec) => {
                        tx.execute(
                            "INSERT INTO escalation_quorum_approvals (state_uri, escalation_packet_id, human_did, action_id, action_label, resolves_to_intent, resolve_packet_id, signature, approved_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            params![
                                rec.state_uri,
                                rec.escalation_packet_id,
                                rec.human_did,
                                rec.action_id,
                                rec.action_label,
                                rec.resolves_to_intent.as_str(),
                                rec.resolve_packet_id,
                                rec.signature,
                                rec.approved_at,
                            ],
                        )?;
                    }
                    QuorumTxAction::ClearAndRecord {
                        state_uri: q_uri,
                        escalation_packet_id,
                        record: rec,
                    } => {
                        tx.execute(
                            "DELETE FROM escalation_quorum_approvals WHERE state_uri = ?1 AND escalation_packet_id = ?2",
                            params![q_uri, escalation_packet_id],
                        )?;
                        tx.execute(
                            "INSERT INTO escalation_quorum_approvals (state_uri, escalation_packet_id, human_did, action_id, action_label, resolves_to_intent, resolve_packet_id, signature, approved_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            params![
                                rec.state_uri,
                                rec.escalation_packet_id,
                                rec.human_did,
                                rec.action_id,
                                rec.action_label,
                                rec.resolves_to_intent.as_str(),
                                rec.resolve_packet_id,
                                rec.signature,
                                rec.approved_at,
                            ],
                        )?;
                    }
                }
            }

            let state_obj = StateObjectRecord {
                state_uri: state_uri.clone(),
                org_namespace,
                schema_uri,
                owner_role_uri: effective_owner_role,
                current_version: expected_version,
                status: next_status,
                materialized_state: next_state,
                last_packet_id: enforced_packet.packet_id.clone(),
                updated_at: enforced_packet.timestamp.clone(),
            };

            let ledger_entry = IntentLedgerEntry {
                packet_id: enforced_packet.packet_id.clone(),
                state_uri: state_uri.clone(),
                parent_packet_id: enforced_packet.state_context.parent_packet_id.clone(),
                state_version: expected_version,
                sender_actor_did: enforced_packet.sender.actor_did.clone(),
                sender_role_uri: enforced_packet.sender.on_behalf_of_role.clone(),
                target_role_uri: enforced_packet.target.role_uri.clone(),
                intent: enforced_packet.intent,
                payload: enforced_packet.payload.clone(),
                gatekeeper: enforced_packet.gatekeeper.clone(),
                a2h_presentation: enforced_packet.a2h_presentation.clone(),
                signature: enforced_packet.signature.clone(),
                timestamp: enforced_packet.timestamp.clone(),
                packet: original_packet.clone(),
            };

            Ok((state_obj, ledger_entry))
        })
    }

    /// Fetches a `StateObjectRecord` by `state_uri`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_state_object(
        &self,
        state_uri: &str,
    ) -> Result<Option<StateObjectRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let row: Option<StateObjectRow> =
                conn.query_row(
                    "SELECT state_uri, org_namespace, schema_uri, owner_role_uri, current_version, status, materialized_state_json, last_packet_id, updated_at
                     FROM state_objects WHERE state_uri = ?1",
                    params![state_uri],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                        ))
                    },
                )
                .optional()?;
            let Some((uri, org, schema, owner, ver, status_str, mat_json, last_pkt, updated)) = row
            else {
                return Ok(None);
            };
            let status =
                StateObjectStatus::from_wire(&status_str).unwrap_or(StateObjectStatus::Negotiating);
            let materialized_state: Map<String, Value> = serde_json::from_str(&mat_json)?;
            Ok(Some(StateObjectRecord {
                state_uri: uri,
                org_namespace: org,
                schema_uri: schema,
                owner_role_uri: owner,
                current_version: ver,
                status,
                materialized_state,
                last_packet_id: last_pkt,
                updated_at: updated,
            }))
        })
    }

    /// Lists state objects optionally filtered by status.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn list_state_objects(
        &self,
        status_filter: Option<StateObjectStatus>,
    ) -> Result<Vec<StateObjectRecord>, StorageError> {
        let uris: Vec<String> = self.db.with_conn(|conn| {
            if let Some(st) = status_filter {
                let mut stmt = conn.prepare(
                    "SELECT state_uri FROM state_objects WHERE status = ?1 ORDER BY updated_at DESC",
                )?;
                let rows = stmt.query_map(params![st.as_str()], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            } else {
                let mut stmt = conn
                    .prepare("SELECT state_uri FROM state_objects ORDER BY updated_at DESC")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            }
        })?;
        let mut out = Vec::with_capacity(uris.len());
        for uri in uris {
            if let Some(obj) = self.get_state_object(&uri)? {
                out.push(obj);
            }
        }
        Ok(out)
    }

    /// Computes the lightweight `StateHead` with canonical SHA-256 `state_digest`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or canonicalization error.
    pub fn get_state_head(&self, state_uri: &str) -> Result<Option<StateHead>, StorageError> {
        let Some(state) = self.get_state_object(state_uri)? else {
            return Ok(None);
        };
        let state_digest = compute_state_digest(&state.materialized_state)?;
        Ok(Some(StateHead {
            state_uri: state.state_uri,
            current_version: state.current_version,
            last_packet_id: state.last_packet_id,
            state_digest,
        }))
    }

    /// Returns the ordered causal `intent_ledger` history for `state_uri`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_ledger_history(
        &self,
        state_uri: &str,
    ) -> Result<Vec<IntentLedgerEntry>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT packet_id, state_uri, parent_packet_id, state_version, sender_actor_did, sender_role_uri, target_role_uri, intent, payload_json, gatekeeper_json, a2h_presentation_json, signature, timestamp, packet_json
                 FROM intent_ledger WHERE state_uri = ?1 ORDER BY state_version ASC",
            )?;
            let rows = stmt.query_map(params![state_uri], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (
                    pid,
                    suri,
                    parent,
                    ver,
                    s_did,
                    s_role,
                    t_role,
                    intent_s,
                    pay_j,
                    gk_j,
                    a2h_j,
                    sig,
                    ts,
                    pkt_j,
                ) = row?;
                let intent = IntentVerb::from_wire(&intent_s).unwrap_or(IntentVerb::Propose);
                let payload: PacketPayload = serde_json::from_str(&pay_j)?;
                let gatekeeper: GatekeeperMetadata = serde_json::from_str(&gk_j)?;
                let a2h_presentation: Option<A2HPresentationSpec> =
                    a2h_j.as_deref().map(serde_json::from_str).transpose()?;
                let packet: IntentPacket = serde_json::from_str(&pkt_j)?;
                out.push(IntentLedgerEntry {
                    packet_id: pid,
                    state_uri: suri,
                    parent_packet_id: parent,
                    state_version: ver,
                    sender_actor_did: s_did,
                    sender_role_uri: s_role,
                    target_role_uri: t_role,
                    intent,
                    payload,
                    gatekeeper,
                    a2h_presentation,
                    signature: sig,
                    timestamp: ts,
                    packet,
                });
            }
            Ok(out)
        })
    }

    /// Returns the root `ESCALATE` packet anchoring the currently active escalation cycle.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_active_escalation_cycle_info(
        &self,
        state_uri: &str,
    ) -> Result<Option<EscalationCycleInfo>, StorageError> {
        let history = self.get_ledger_history(state_uri)?;
        let last_esc = history
            .iter()
            .rev()
            .find(|e| e.intent == IntentVerb::Escalate);
        Ok(last_esc.map(|e| EscalationCycleInfo {
            root_escalation_packet_id: e.packet_id.clone(),
            escalated_at: e.timestamp.clone(),
            a2h_presentation: e.a2h_presentation.clone(),
        }))
    }

    /// Records a multi-human quorum approval receipt.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn record_quorum_approval(&self, rec: &QuorumApprovalRecord) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO escalation_quorum_approvals (state_uri, escalation_packet_id, human_did, action_id, action_label, resolves_to_intent, resolve_packet_id, signature, approved_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    rec.state_uri,
                    rec.escalation_packet_id,
                    rec.human_did,
                    rec.action_id,
                    rec.action_label,
                    rec.resolves_to_intent.as_str(),
                    rec.resolve_packet_id,
                    rec.signature,
                    rec.approved_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Lists all quorum approvals recorded for `(state_uri, escalation_packet_id)`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn get_quorum_approvals(
        &self,
        state_uri: &str,
        escalation_packet_id: &str,
    ) -> Result<Vec<QuorumApprovalRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT state_uri, escalation_packet_id, human_did, action_id, action_label, resolves_to_intent, resolve_packet_id, signature, approved_at
                 FROM escalation_quorum_approvals
                 WHERE state_uri = ?1 AND escalation_packet_id = ?2
                 ORDER BY approved_at ASC",
            )?;
            let rows = stmt.query_map(params![state_uri, escalation_packet_id], |r| {
                let rti_s: String = r.get(5)?;
                Ok(QuorumApprovalRecord {
                    state_uri: r.get(0)?,
                    escalation_packet_id: r.get(1)?,
                    human_did: r.get(2)?,
                    action_id: r.get(3)?,
                    action_label: r.get(4)?,
                    resolves_to_intent: ResolvesToIntent::from_wire(&rti_s)
                        .unwrap_or(ResolvesToIntent::Commit),
                    resolve_packet_id: r.get(6)?,
                    signature: r.get(7)?,
                    approved_at: r.get(8)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Clears quorum approvals for an expired escalation cycle.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn clear_quorum_approvals(
        &self,
        state_uri: &str,
        escalation_packet_id: &str,
    ) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "DELETE FROM escalation_quorum_approvals WHERE state_uri = ?1 AND escalation_packet_id = ?2",
                params![state_uri, escalation_packet_id],
            )?;
            Ok(())
        })
    }

    /// Fetches a read-only `MirroredStateRecord` by `state_uri`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_mirrored_state(
        &self,
        state_uri: &str,
    ) -> Result<Option<MirroredStateRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let row: Option<MirroredStateRow> = conn
                .query_row(
                    "SELECT state_uri, org_namespace, schema_uri, owner_role_uri, peer_did, current_version, status, materialized_state_json, last_packet_id, state_digest, mirrored_at
                     FROM mirrored_states WHERE state_uri = ?1",
                    params![state_uri],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                            r.get(9)?,
                            r.get(10)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                uri,
                org,
                schema,
                owner,
                peer_did,
                ver,
                status_str,
                mat_json,
                last_pkt,
                digest,
                mirrored_at,
            )) = row
            else {
                return Ok(None);
            };
            let status =
                StateObjectStatus::from_wire(&status_str).unwrap_or(StateObjectStatus::Committed);
            let materialized_state: Map<String, Value> = serde_json::from_str(&mat_json)?;
            Ok(Some(MirroredStateRecord {
                state_uri: uri,
                org_namespace: org,
                schema_uri: schema,
                owner_role_uri: owner,
                peer_did,
                current_version: ver,
                status,
                materialized_state,
                last_packet_id: last_pkt,
                state_digest: digest,
                mirrored_at,
            }))
        })
    }

    /// Upserts a verified mirrored state and its ledger packets, guarding against cross-state
    /// `packet_id` collisions on `mirrored_ledger`.
    ///
    /// # Errors
    /// Returns `StorageError::Conflict` if a `packet_id` already belongs to a different `state_uri`.
    pub fn upsert_mirrored_state_and_ledger(
        &self,
        state: &MirroredStateRecord,
        packets: &[IntentPacket],
    ) -> Result<(), StorageError> {
        let mat_json = serde_json::to_string(&state.materialized_state)?;
        self.db.transaction(|tx| {
            // Cross-state packet_id collision guard
            for pkt in packets {
                let existing_uri: Option<String> = tx
                    .query_row(
                        "SELECT state_uri FROM mirrored_ledger WHERE packet_id = ?1",
                        params![pkt.packet_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(other_uri) = existing_uri
                    && other_uri != state.state_uri
                {
                    return Err(StorageError::Conflict(format!(
                        "Cross-state packet_id collision in mirrored_ledger: '{}' belongs to '{}', not '{}'.",
                        pkt.packet_id, other_uri, state.state_uri
                    )));
                }
            }

            tx.execute(
                "INSERT INTO mirrored_states (state_uri, org_namespace, schema_uri, owner_role_uri, peer_did, current_version, status, materialized_state_json, last_packet_id, state_digest, mirrored_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(state_uri) DO UPDATE SET
                   current_version = excluded.current_version,
                   status = excluded.status,
                   materialized_state_json = excluded.materialized_state_json,
                   last_packet_id = excluded.last_packet_id,
                   state_digest = excluded.state_digest,
                   mirrored_at = excluded.mirrored_at",
                params![
                    state.state_uri,
                    state.org_namespace,
                    state.schema_uri,
                    state.owner_role_uri,
                    state.peer_did,
                    state.current_version,
                    state.status.as_str(),
                    mat_json,
                    state.last_packet_id,
                    state.state_digest,
                    state.mirrored_at,
                ],
            )?;

            for pkt in packets {
                let pay_j = serde_json::to_string(&pkt.payload)?;
                let gk_j = serde_json::to_string(&pkt.gatekeeper)?;
                let a2h_j = pkt
                    .a2h_presentation
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                let pkt_j = serde_json::to_string(pkt)?;
                tx.execute(
                    "INSERT OR IGNORE INTO mirrored_ledger (packet_id, state_uri, parent_packet_id, state_version, sender_actor_did, sender_role_uri, target_role_uri, intent, payload_json, gatekeeper_json, a2h_presentation_json, signature, timestamp, packet_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        pkt.packet_id,
                        state.state_uri,
                        pkt.state_context.parent_packet_id,
                        pkt.state_context.state_version,
                        pkt.sender.actor_did,
                        pkt.sender.on_behalf_of_role,
                        pkt.target.role_uri,
                        pkt.intent.as_str(),
                        pay_j,
                        gk_j,
                        a2h_j,
                        pkt.signature,
                        pkt.timestamp,
                        pkt_j,
                    ],
                )?;
            }
            Ok(())
        })
    }
}
