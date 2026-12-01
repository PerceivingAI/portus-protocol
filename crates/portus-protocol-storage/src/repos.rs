//! Storage repositories: `ActorRepository`, `RoleRepository`, `IdentityRepository`,
//! `PeerTrustRepository`, and `AdminAuditRepository`.

use chrono::{DateTime, SecondsFormat, Utc};
use portus_protocol_core::contracts::{
    ActorNode, ActorType, PeerTrustStatus, RoleContract, RolePolicy,
};
use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::{DatabaseManager, StorageError};
use crate::keyring::KeyKind;

fn normalize_utc_rfc3339(ts: &str) -> String {
    DateTime::parse_from_rfc3339(ts).map_or_else(
        |_| ts.to_owned(),
        |dt| dt.with_timezone(&Utc).to_rfc3339_opts(SecondsFormat::Millis, true),
    )
}

fn parse_utc(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Repository for `actors`.
#[derive(Debug, Clone)]
pub struct ActorRepository {
    db: DatabaseManager,
}

impl ActorRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Inserts or updates an `ActorNode`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn upsert_actor(&self, actor: &ActorNode) -> Result<(), StorageError> {
        let actor_type = match actor.actor_type {
            ActorType::Human => "HUMAN",
            ActorType::Agent => "AGENT",
        };
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO actors (did, actor_type, display_name, public_key_ed25519, routing_endpoint, is_local, active, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(did) DO UPDATE SET
                   actor_type = excluded.actor_type,
                   display_name = excluded.display_name,
                   public_key_ed25519 = excluded.public_key_ed25519,
                   routing_endpoint = excluded.routing_endpoint,
                   is_local = excluded.is_local,
                   active = excluded.active",
                params![
                    actor.did,
                    actor_type,
                    actor.display_name,
                    actor.public_key_ed25519,
                    actor.routing_endpoint,
                    i32::from(actor.is_local),
                    i32::from(actor.active),
                    actor.created_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches an `ActorNode` by its `did:key`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn get_actor_by_did(&self, did: &str) -> Result<Option<ActorNode>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT did, actor_type, display_name, public_key_ed25519, routing_endpoint, is_local, active, created_at
                 FROM actors WHERE did = ?1",
            )?;
            let row = stmt
                .query_row(params![did], |r| {
                    let t: String = r.get(1)?;
                    Ok(ActorNode {
                        did: r.get(0)?,
                        actor_type: if t == "HUMAN" {
                            ActorType::Human
                        } else {
                            ActorType::Agent
                        },
                        display_name: r.get(2)?,
                        public_key_ed25519: r.get(3)?,
                        routing_endpoint: r.get(4)?,
                        is_local: r.get::<_, i32>(5)? != 0,
                        active: r.get::<_, i32>(6)? != 0,
                        created_at: r.get(7)?,
                    })
                })
                .optional()?;
            Ok(row)
        })
    }

    /// Lists all registered actors.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn list_actors(&self) -> Result<Vec<ActorNode>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT did, actor_type, display_name, public_key_ed25519, routing_endpoint, is_local, active, created_at
                 FROM actors ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let t: String = r.get(1)?;
                Ok(ActorNode {
                    did: r.get(0)?,
                    actor_type: if t == "HUMAN" {
                        ActorType::Human
                    } else {
                        ActorType::Agent
                    },
                    display_name: r.get(2)?,
                    public_key_ed25519: r.get(3)?,
                    routing_endpoint: r.get(4)?,
                    is_local: r.get::<_, i32>(5)? != 0,
                    active: r.get::<_, i32>(6)? != 0,
                    created_at: r.get(7)?,
                })
            })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            Ok(out)
        })
    }

    /// Sets an actor's active status (used for deactivation / PTO / key lifecycle).
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn set_actor_active(&self, did: &str, active: bool) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE actors SET active = ?1 WHERE did = ?2",
                params![i32::from(active), did],
            )?;
            Ok(())
        })
    }
}

/// Repository for `roles` and `role_escalation_humans`.
#[derive(Debug, Clone)]
pub struct RoleRepository {
    db: DatabaseManager,
}

impl RoleRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Inserts or updates a `RoleContract` and its ordered `escalation_human_dids` pool atomically.
    ///
    /// # Errors
    /// Returns `StorageError` on serialization or database failure.
    pub fn upsert_role(&self, role: &RoleContract) -> Result<(), StorageError> {
        let policy_json = serde_json::to_string(&role.policy)?;
        self.db.transaction(|tx| {
            tx.execute(
                "INSERT INTO roles (role_uri, org_namespace, primary_agent_did, quorum_required, policy_json, org_root_signature, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(role_uri) DO UPDATE SET
                   org_namespace = excluded.org_namespace,
                   primary_agent_did = excluded.primary_agent_did,
                   quorum_required = excluded.quorum_required,
                   policy_json = excluded.policy_json,
                   org_root_signature = excluded.org_root_signature,
                   updated_at = excluded.updated_at",
                params![
                    role.role_uri,
                    role.org_namespace,
                    role.primary_agent_did,
                    role.quorum_required,
                    policy_json,
                    role.org_root_signature,
                    role.updated_at,
                ],
            )?;
            tx.execute(
                "DELETE FROM role_escalation_humans WHERE role_uri = ?1",
                params![role.role_uri],
            )?;
            for (idx, human_did) in role.escalation_human_dids.iter().enumerate() {
                let priority = i64::try_from(idx + 1).unwrap_or(1);
                tx.execute(
                    "INSERT INTO role_escalation_humans (role_uri, human_did, priority_order)
                     VALUES (?1, ?2, ?3)",
                    params![role.role_uri, human_did, priority],
                )?;
            }
            Ok(())
        })
    }

    /// Fetches a `RoleContract` by `role_uri`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_role_by_uri(&self, role_uri: &str) -> Result<Option<RoleContract>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT role_uri, org_namespace, primary_agent_did, quorum_required, policy_json, org_root_signature, updated_at
                 FROM roles WHERE role_uri = ?1",
            )?;
            let row: Option<(String, String, String, u32, String, String, String)> = stmt
                .query_row(params![role_uri], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })
                .optional()?;
            let Some((uri, org, primary_agent, quorum, policy_json, sig, updated_at)) = row else {
                return Ok(None);
            };
            let policy: RolePolicy = serde_json::from_str(&policy_json)?;
            let mut h_stmt = conn.prepare(
                "SELECT human_did FROM role_escalation_humans WHERE role_uri = ?1 ORDER BY priority_order ASC",
            )?;
            let humans_iter = h_stmt.query_map(params![&uri], |r| r.get::<_, String>(0))?;
            let mut humans = Vec::new();
            for h in humans_iter {
                humans.push(h?);
            }
            Ok(Some(RoleContract {
                role_uri: uri,
                org_namespace: org,
                primary_agent_did: primary_agent,
                escalation_human_dids: humans,
                quorum_required: quorum,
                policy,
                updated_at,
                org_root_signature: sig,
            }))
        })
    }

    /// Lists all `RoleContract`s in the database.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn list_roles(&self) -> Result<Vec<RoleContract>, StorageError> {
        let uris: Vec<String> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT role_uri FROM roles ORDER BY role_uri ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;
        let mut roles = Vec::with_capacity(uris.len());
        for uri in uris {
            if let Some(role) = self.get_role_by_uri(&uri)? {
                roles.push(role);
            }
        }
        Ok(roles)
    }
}

/// Key history record stored in `key_history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyHistoryRecord {
    pub key_id: String,
    pub did: String,
    pub kind: KeyKind,
    pub public_key_hex: String,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub rotation_signature: Option<String>,
}

/// Stored revocation record in `revocations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRevocation {
    pub subject_did: String,
    pub scope: String,
    pub scope_ref: Option<String>,
    pub effective_at: String,
    pub reason: String,
    pub signature: String,
}

/// Repository for `node_meta`, `key_history`, and `revocations`.
#[derive(Debug, Clone)]
pub struct IdentityRepository {
    db: DatabaseManager,
}

impl IdentityRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Sets a key/value entry in `node_meta`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO node_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
            Ok(())
        })
    }

    /// Gets a value from `node_meta`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StorageError> {
        self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM node_meta WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(StorageError::from)
        })
    }

    /// Records a key history entry.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn record_key_history(&self, rec: &KeyHistoryRecord) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO key_history (key_id, did, kind, public_key_hex, valid_from, valid_to, rotation_signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(key_id, valid_from) DO UPDATE SET
                   valid_to = excluded.valid_to,
                   rotation_signature = excluded.rotation_signature",
                params![
                    rec.key_id,
                    rec.did,
                    rec.kind.as_str(),
                    rec.public_key_hex,
                    rec.valid_from,
                    rec.valid_to,
                    rec.rotation_signature,
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches all key history entries for `did`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn get_keys_for_did(&self, did: &str) -> Result<Vec<KeyHistoryRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT key_id, did, kind, public_key_hex, valid_from, valid_to, rotation_signature
                 FROM key_history WHERE did = ?1 ORDER BY valid_from ASC",
            )?;
            let rows = stmt.query_map(params![did], |r| {
                let kind_str: String = r.get(2)?;
                let kind = match kind_str.as_str() {
                    "ROOT" => KeyKind::Root,
                    "HUMAN" => KeyKind::Human,
                    "BRIDGE" => KeyKind::Bridge,
                    _ => KeyKind::Agent,
                };
                Ok(KeyHistoryRecord {
                    key_id: r.get(0)?,
                    did: r.get(1)?,
                    kind,
                    public_key_hex: r.get(3)?,
                    valid_from: r.get(4)?,
                    valid_to: r.get(5)?,
                    rotation_signature: r.get(6)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Records a signed revocation entry.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn record_revocation(&self, rev: &StoredRevocation) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO revocations (subject_did, scope, scope_ref, effective_at, reason, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(subject_did, scope, effective_at) DO UPDATE SET
                   scope_ref = excluded.scope_ref,
                   reason = excluded.reason,
                   signature = excluded.signature",
                params![
                    rev.subject_did,
                    rev.scope,
                    rev.scope_ref,
                    rev.effective_at,
                    rev.reason,
                    rev.signature,
                ],
            )?;
            Ok(())
        })
    }

    /// Returns all revocations for `subject_did` effective at or before `at_iso`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn get_revocations_at(
        &self,
        subject_did: &str,
        at_iso: &str,
    ) -> Result<Vec<StoredRevocation>, StorageError> {
        let at_dt = parse_utc(at_iso);
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT subject_did, scope, scope_ref, effective_at, reason, signature
                 FROM revocations
                 WHERE subject_did = ?1
                 ORDER BY effective_at ASC",
            )?;
            let rows = stmt.query_map(params![subject_did], |r| {
                Ok(StoredRevocation {
                    subject_did: r.get(0)?,
                    scope: r.get(1)?,
                    scope_ref: r.get(2)?,
                    effective_at: r.get(3)?,
                    reason: r.get(4)?,
                    signature: r.get(5)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                let rec = row?;
                let effective = match (at_dt, parse_utc(&rec.effective_at)) {
                    (Some(at), Some(eff)) => eff <= at,
                    _ => rec.effective_at.as_str() <= at_iso,
                };
                if effective {
                    out.push(rec);
                }
            }
            Ok(out)
        })
    }
}

/// Stored peer trust record in `peer_trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTrustRecord {
    pub peer_did: String,
    pub org_namespace: String,
    pub root_public_key: String,
    pub role_uris: Vec<String>,
    pub endpoint: Option<String>,
    pub status: PeerTrustStatus,
    pub trusted_at: Option<String>,
    pub expires_at: Option<String>,
    pub introduction_id: Option<String>,
    pub mirror_grant: bool,
}

/// Repository for `peer_trust`.
#[derive(Debug, Clone)]
pub struct PeerTrustRepository {
    db: DatabaseManager,
}

impl PeerTrustRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Inserts or updates a peer trust record.
    ///
    /// # Errors
    /// Returns `StorageError` on serialization or database failure.
    pub fn upsert_peer(&self, peer: &PeerTrustRecord) -> Result<(), StorageError> {
        let status = match peer.status {
            PeerTrustStatus::Pending => "PENDING",
            PeerTrustStatus::Trusted => "TRUSTED",
            PeerTrustStatus::Revoked => "REVOKED",
        };
        let roles_json = serde_json::to_string(&peer.role_uris)?;
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO peer_trust (peer_did, org_namespace, root_public_key, role_uris_json, endpoint, status, trusted_at, expires_at, introduction_id, mirror_grant)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(peer_did) DO UPDATE SET
                   org_namespace = excluded.org_namespace,
                   root_public_key = excluded.root_public_key,
                   role_uris_json = excluded.role_uris_json,
                   endpoint = excluded.endpoint,
                   status = excluded.status,
                   trusted_at = excluded.trusted_at,
                   expires_at = excluded.expires_at,
                   introduction_id = excluded.introduction_id,
                   mirror_grant = excluded.mirror_grant",
                params![
                    peer.peer_did,
                    peer.org_namespace,
                    peer.root_public_key,
                    roles_json,
                    peer.endpoint,
                    status,
                    peer.trusted_at,
                    peer.expires_at,
                    peer.introduction_id,
                    i32::from(peer.mirror_grant),
                ],
            )?;
            Ok(())
        })
    }

    /// Fetches a peer trust record by `peer_did`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_peer(&self, peer_did: &str) -> Result<Option<PeerTrustRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT peer_did, org_namespace, root_public_key, role_uris_json, endpoint, status, trusted_at, expires_at, introduction_id, mirror_grant
                 FROM peer_trust WHERE peer_did = ?1",
            )?;
            let row = stmt
                .query_row(params![peer_did], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, i32>(9)? != 0,
                    ))
                })
                .optional()?;
            let Some((
                did,
                org,
                pk,
                roles_json,
                endpoint,
                status_str,
                trusted_at,
                expires_at,
                intro_id,
                mirror_grant,
            )) = row
            else {
                return Ok(None);
            };
            let status = match status_str.as_str() {
                "TRUSTED" => PeerTrustStatus::Trusted,
                "REVOKED" => PeerTrustStatus::Revoked,
                _ => PeerTrustStatus::Pending,
            };
            let role_uris: Vec<String> = serde_json::from_str(&roles_json)?;
            Ok(Some(PeerTrustRecord {
                peer_did: did,
                org_namespace: org,
                root_public_key: pk,
                role_uris,
                endpoint,
                status,
                trusted_at,
                expires_at,
                introduction_id: intro_id,
                mirror_grant,
            }))
        })
    }

    /// Returns true iff `peer_did` is currently `TRUSTED` and not expired at `now_iso`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn is_trusted_peer(&self, peer_did: &str, now_iso: &str) -> Result<bool, StorageError> {
        let Some(rec) = self.get_peer(peer_did)? else {
            return Ok(false);
        };
        if rec.status != PeerTrustStatus::Trusted {
            return Ok(false);
        }
        let now_dt = parse_utc(now_iso);
        Ok(rec.expires_at.as_deref().is_none_or(|exp| {
            match (parse_utc(exp), now_dt) {
                (Some(exp_dt), Some(now)) => exp_dt > now,
                _ => exp > now_iso,
            }
        }))
    }

    /// Lists all peer trust records.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn list_peers(&self) -> Result<Vec<PeerTrustRecord>, StorageError> {
        let dids: Vec<String> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT peer_did FROM peer_trust ORDER BY peer_did ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;
        let mut peers = Vec::with_capacity(dids.len());
        for did in dids {
            if let Some(p) = self.get_peer(&did)? {
                peers.push(p);
            }
        }
        Ok(peers)
    }

    /// Revokes a peer by `peer_did`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn revoke_peer(&self, peer_did: &str) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE peer_trust SET status = 'REVOKED' WHERE peer_did = ?1",
                params![peer_did],
            )?;
            Ok(())
        })
    }

    /// Deletes a peer trust record by `peer_did`.
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn remove_peer(&self, peer_did: &str) -> Result<(), StorageError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "DELETE FROM peer_trust WHERE peer_did = ?1",
                params![peer_did],
            )?;
            Ok(())
        })
    }
}

/// Stored admin audit record in `admin_audit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminAuditRecord {
    pub audit_id: String,
    pub actor_did: String,
    pub action: String,
    pub target: String,
    pub request_id: String,
    pub timestamp: String,
    pub result: String,
    pub signature: Option<String>,
    pub details: Value,
}

/// Repository for `admin_audit`, `admin_action_receipts`, and `resolution_envelope_receipts`.
#[derive(Debug, Clone)]
pub struct AdminAuditRepository {
    db: DatabaseManager,
}

impl AdminAuditRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Appends an entry to `admin_audit`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn record_audit(&self, rec: &AdminAuditRecord) -> Result<(), StorageError> {
        let details_json = serde_json::to_string(&rec.details)?;
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO admin_audit (audit_id, actor_did, action, target, request_id, timestamp, result, signature, details_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    rec.audit_id,
                    rec.actor_did,
                    rec.action,
                    rec.target,
                    rec.request_id,
                    rec.timestamp,
                    rec.result,
                    rec.signature,
                    details_json,
                ],
            )?;
            Ok(())
        })
    }

    /// Lists admin audit entries ordered newest-first.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn list_audit(&self, limit: usize) -> Result<Vec<AdminAuditRecord>, StorageError> {
        let lim = i64::try_from(limit).unwrap_or(100);
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT audit_id, actor_did, action, target, request_id, timestamp, result, signature, details_json
                 FROM admin_audit ORDER BY timestamp DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, actor, action, target, req_id, ts, res, sig, details_json) = row?;
                let details: Value = serde_json::from_str(&details_json)?;
                out.push(AdminAuditRecord {
                    audit_id: id,
                    actor_did: actor,
                    action,
                    target,
                    request_id: req_id,
                    timestamp: ts,
                    result: res,
                    signature: sig,
                    details,
                });
            }
            Ok(out)
        })
    }

    /// Records a single-use `AdminAction` signature hash receipt; returns `false` if already seen (replay).
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn consume_admin_action_receipt(
        &self,
        signature_hash: &str,
        expires_at: &str,
        now_iso: &str,
    ) -> Result<bool, StorageError> {
        let norm_now = normalize_utc_rfc3339(now_iso);
        let norm_exp = normalize_utc_rfc3339(expires_at);
        self.db.transaction(|tx| {
            tx.execute(
                "DELETE FROM admin_action_receipts WHERE expires_at <= ?1",
                params![norm_now],
            )?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO admin_action_receipts (signature_hash, expires_at) VALUES (?1, ?2)",
                params![signature_hash, norm_exp],
            )?;
            Ok(inserted > 0)
        })
    }

    /// Records a single-use `ResolutionEnvelope` hash receipt; returns `false` if already seen (replay).
    ///
    /// # Errors
    /// Returns `StorageError` on database failure.
    pub fn consume_resolution_envelope_receipt(
        &self,
        envelope_hash: &str,
        expires_at: &str,
        now_iso: &str,
    ) -> Result<bool, StorageError> {
        let norm_now = normalize_utc_rfc3339(now_iso);
        let norm_exp = normalize_utc_rfc3339(expires_at);
        self.db.transaction(|tx| {
            tx.execute(
                "DELETE FROM resolution_envelope_receipts WHERE expires_at <= ?1",
                params![norm_now],
            )?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO resolution_envelope_receipts (envelope_hash, expires_at) VALUES (?1, ?2)",
                params![envelope_hash, norm_exp],
            )?;
            Ok(inserted > 0)
        })
    }
}

/// Declarative custom payload JSON Schema persisted in `custom_schemas`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomSchemaRecord {
    pub schema_uri: String,
    pub name: String,
    pub json_schema: Value,
    pub schema_digest: String,
    pub created_at: String,
}

/// Repository for `custom_schemas`.
#[derive(Debug, Clone)]
pub struct SchemaRepository {
    db: DatabaseManager,
}

impl SchemaRepository {
    #[must_use]
    pub const fn new(db: DatabaseManager) -> Self {
        Self { db }
    }

    /// Inserts or updates a declarative custom JSON Schema record.
    ///
    /// # Errors
    /// Returns `StorageError` on canonicalization, serialization, or database failure.
    pub fn upsert_schema(
        &self,
        schema_uri: &str,
        name: &str,
        json_schema: &Value,
        created_at: &str,
    ) -> Result<CustomSchemaRecord, StorageError> {
        use sha2::{Digest as _, Sha256};
        let canonical = portus_protocol_core::canonical::canonicalize_json(json_schema)
            .map_err(|e| StorageError::Conflict(e.to_string()))?;
        let digest = hex::encode(Sha256::digest(canonical.as_bytes()));
        let json_str = serde_json::to_string(json_schema)?;
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO custom_schemas (schema_uri, name, json_schema_json, schema_digest, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(schema_uri) DO UPDATE SET
                   name = excluded.name,
                   json_schema_json = excluded.json_schema_json,
                   schema_digest = excluded.schema_digest",
                params![schema_uri, name, json_str, digest, created_at],
            )?;
            Ok(())
        })?;
        Ok(CustomSchemaRecord {
            schema_uri: schema_uri.to_owned(),
            name: name.to_owned(),
            json_schema: json_schema.clone(),
            schema_digest: digest,
            created_at: created_at.to_owned(),
        })
    }

    /// Retrieves a single custom schema by `schema_uri`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn get_schema(&self, schema_uri: &str) -> Result<Option<CustomSchemaRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let row: Option<(String, String, String, String, String)> = conn
                .query_row(
                    "SELECT schema_uri, name, json_schema_json, schema_digest, created_at
                     FROM custom_schemas WHERE schema_uri = ?1",
                    params![schema_uri],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((uri, name, json_str, digest, created_at)) = row else {
                return Ok(None);
            };
            Ok(Some(CustomSchemaRecord {
                schema_uri: uri,
                name,
                json_schema: serde_json::from_str(&json_str)?,
                schema_digest: digest,
                created_at,
            }))
        })
    }

    /// Lists all registered custom schemas ordered by `schema_uri`.
    ///
    /// # Errors
    /// Returns `StorageError` on database or JSON error.
    pub fn list_schemas(&self) -> Result<Vec<CustomSchemaRecord>, StorageError> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT schema_uri, name, json_schema_json, schema_digest, created_at
                 FROM custom_schemas ORDER BY schema_uri ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (uri, name, json_str, digest, created_at) = r?;
                out.push(CustomSchemaRecord {
                    schema_uri: uri,
                    name,
                    json_schema: serde_json::from_str(&json_str)?,
                    schema_digest: digest,
                    created_at,
                });
            }
            Ok(out)
        })
    }
}
